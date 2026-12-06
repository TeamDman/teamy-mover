//! Reverse client over an already authenticated bounded Vox connection.
//!
//! This receives bodies into caller-supplied, already qualified staging sinks.
//! It cannot create or qualify those sinks, prove the caller's guard holds the
//! transaction lock and directory handles, publish, or authorize a transfer.
//! Callers must enforce the reviewed OS process limit before runtime startup.

use super::manifest::parse_approved_manifest;
use super::reverse_session::REVERSE_PROTOCOL;
use super::reverse_session::ReverseSession;
use super::reverse_wire::ReverseBinding;
use super::reverse_wire::ReverseFrame;
use super::reverse_wire::ReverseWireClient;
use super::vox_transport::BoundedConnection;
use eyre::Result;
use eyre::ensure;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use tokio::time::Instant;

const IDLE: Duration = Duration::from_secs(30);
const LIFETIME: Duration = Duration::from_mins(15);
const DIRECTION: &str = "windows-to-linux";
const PROCESS_CEILING: u64 = 256 * 1024 * 1024;

/// The original transaction guard and verified output handles, neither a
/// qualification nor a publication permit. Output IDs are opaque manifest IDs.
pub struct Received<W, G> {
    pub guard: G,
    pub outputs: Vec<(String, W)>,
}

impl<W, G> fmt::Debug for Received<W, G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Received").finish_non_exhaustive()
    }
}

struct State<W, G> {
    session: ReverseSession<W>,
    guard: G,
    remaining: BTreeMap<String, W>,
    outputs: Vec<(String, W)>,
}

// A failed, cancelled or uncertain operation has no proven transport teardown.
// Retain the complete state (guard and all sinks) until process termination.
struct Quarantine<G>(Option<G>);

impl<G> Quarantine<G> {
    fn take(mut self) -> G {
        self.0.take().expect("transaction guard is present")
    }
}

impl<G> std::ops::Deref for Quarantine<G> {
    type Target = G;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("quarantined state is present")
    }
}

impl<G> std::ops::DerefMut for Quarantine<G> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().expect("quarantined state is present")
    }
}

impl<G> Drop for Quarantine<G> {
    fn drop(&mut self) {
        if let Some(guard) = self.0.take() {
            std::mem::forget(guard);
        }
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn remaining(deadline: Instant, expires: u64) -> Result<Duration> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let remaining = Duration::from_secs(expires)
        .checked_sub(elapsed)
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| eyre::eyre!("reverse approval expired"))?;
    let monotonic = deadline.saturating_duration_since(Instant::now());
    ensure!(!monotonic.is_zero(), "reverse transaction timed out");
    Ok(monotonic.min(remaining))
}

fn budget(deadline: Instant, expires: u64) -> Result<Duration> {
    Ok(remaining(deadline, expires)?.min(IDLE))
}

// The complete state, including the caller's retained transaction guard and
// every staging handle, moves into the worker. If its future is cancelled or
// times out, Tokio cannot cancel blocking I/O: the detached worker retains the
// guard and handles until it actually returns. Callers must ensure `G` owns the
// stable OS lock and all qualified ancestry needed to make this meaningful.
async fn io_step<W, G, F>(
    state: Quarantine<State<W, G>>,
    deadline: Instant,
    expires: u64,
    operation: F,
) -> Result<Quarantine<State<W, G>>>
where
    W: Write + Send + 'static,
    G: Send + 'static,
    F: FnOnce(&mut State<W, G>, u64) -> Result<()> + Send + 'static,
{
    let window = budget(deadline, expires)?;
    let worker = tokio::task::spawn_blocking(move || {
        let mut state = state;
        budget(deadline, expires)?;
        operation(&mut state, now()?)?;
        budget(deadline, expires)?;
        Ok::<_, eyre::Report>(state)
    });
    let state = tokio::time::timeout(window, worker)
        .await
        .map_err(|_error| eyre::eyre!("staging I/O timed out; worker retains its guard"))???;
    Ok(state)
}

/// Receive one approved set through a previously authenticated connection.
///
/// `guard` must own the OS-backed transaction lock and all qualified retained
/// staging/destination ancestry throughout this call and any detached blocking
/// worker. Each sink must be a distinct exclusively created approved staging
/// file. This function cannot establish either condition. Its successful result
/// means only that bytes and terminal messages matched; it does not publish.
///
/// The stream must carry exactly one ordered completion marker after its data,
/// then close cleanly. The RPC success must match that marker; independently
/// scheduled RPC completion is held pending until the stream is drained.
///
/// # Errors
/// Rejects approval, bindings, expiry, duplicate/missing sinks, stream failure,
/// premature/lost/error terminal, source digest mismatch, I/O or deadline.
#[cfg(test)]
pub(crate) fn receive_verified<'a, W, G>(
    connection: &'a BoundedConnection,
    manifest_bytes: &'a [u8],
    approved_digest: &'a str,
    transaction_id: &'a str,
    protocol: &'a str,
    sinks: Vec<(String, W)>,
    guard: G,
) -> impl std::future::Future<Output = Result<Received<W, G>>> + 'a
where
    W: Write + Send + 'static,
    G: Send + 'static,
{
    let resources = Quarantine(Some((sinks, guard)));
    async move {
        Ok(receive_with_resources(
            connection,
            manifest_bytes,
            approved_digest,
            transaction_id,
            protocol,
            resources,
        )
        .await?
        .take())
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "keep stream ordering and guard ownership in one state machine"
)]
async fn receive_with_resources<W, G>(
    connection: &BoundedConnection,
    manifest_bytes: &[u8],
    approved_digest: &str,
    transaction_id: &str,
    protocol: &str,
    resources: Quarantine<(Vec<(String, W)>, G)>,
) -> Result<Quarantine<Received<W, G>>>
where
    W: Write + Send + 'static,
    G: Send + 'static,
{
    let deadline = Instant::now() + LIFETIME;
    ensure!(protocol == REVERSE_PROTOCOL, "wrong approved protocol");
    let manifest =
        parse_approved_manifest(manifest_bytes, approved_digest, transaction_id, now()?)?;
    let expires = manifest.expires_unix();
    let ids: Vec<String> = manifest.files().map(|file| file.id().to_owned()).collect();
    let expected: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    let mut supplied = BTreeSet::new();
    for (id, _) in &resources.0.as_ref().expect("resources present").0 {
        ensure!(expected.contains(id.as_str()), "unexpected staging sink");
        ensure!(supplied.insert(id.as_str()), "duplicate staging sink");
    }
    ensure!(supplied.len() == ids.len(), "missing staging sink");
    let session = ReverseSession::new(
        manifest_bytes,
        approved_digest,
        transaction_id,
        protocol,
        now()?,
    )?;
    let (sinks, guard) = resources.take();
    let remaining = sinks.into_iter().collect();
    let mut state = Quarantine(Some(State {
        session,
        guard,
        remaining,
        outputs: Vec::new(),
    }));
    let binding = ReverseBinding {
        protocol: protocol.to_owned(),
        transaction_id: transaction_id.to_owned(),
        manifest_sha256: approved_digest.to_owned(),
    };
    let lane: ReverseWireClient =
        tokio::time::timeout(budget(deadline, expires)?, connection.open_lane()).await??;
    tokio::time::timeout(budget(deadline, expires)?, lane.begin(binding.clone()))
        .await?
        .map_err(|_error| eyre::eyre!("reverse begin rejected"))?;
    state
        .session
        .begin(protocol, transaction_id, approved_digest, now()?)?;
    for id in ids {
        let timestamp = now()?;
        let sink = state
            .remaining
            .remove(&id)
            .ok_or_else(|| eyre::eyre!("missing staging sink"))?;
        state.session.begin_file(&id, sink, timestamp)?;
        let (tx, mut rx) = vox::channel::<ReverseFrame>();
        let response = lane.download(binding.clone(), id.clone(), tx);
        tokio::pin!(response);
        let mut rpc_terminal = None;
        let mut stream_terminal = None;
        loop {
            let window = budget(deadline, expires)?;
            tokio::select! {
                result = &mut response, if rpc_terminal.is_none() => {
                    rpc_terminal = Some(result.map_err(|_error| eyre::eyre!("reverse terminal unavailable"))?);
                }
                item = tokio::time::timeout(window, rx.recv()) => {
                    match item?? {
                        Some(chunk) => {
                            let mut marker = None;
                            let data = chunk.map(|frame| match frame {
                                ReverseFrame::Data(bytes) => bytes,
                                ReverseFrame::Complete(terminal) => {
                                    marker = Some(terminal);
                                    Vec::new()
                                }
                            });
                            if let Some(terminal) = marker {
                                ensure!(stream_terminal.replace(terminal).is_none(), "duplicate reverse terminal");
                            } else {
                                let bytes = data.get();
                                ensure!(stream_terminal.is_none(), "data after reverse terminal");
                                ensure!(bytes.len() <= super::verified_stream::MAX_CHUNK_BYTES, "reverse chunk too large");
                                let bytes = bytes.clone();
                                state = io_step(state, deadline, expires, move |state, time| state.session.push(&bytes, time)).await?;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        state = io_step(state, deadline, expires, |state, time| {
            state.session.stream_finished(time)
        })
        .await?;
        let stream_terminal =
            stream_terminal.ok_or_else(|| eyre::eyre!("reverse stream terminal missing"))?;
        let terminal = match rpc_terminal {
            Some(terminal) => terminal,
            None => tokio::time::timeout(budget(deadline, expires)?, &mut response)
                .await?
                .map_err(|_error| eyre::eyre!("reverse terminal unavailable"))?,
        };
        ensure!(terminal == stream_terminal, "reverse terminal mismatch");
        let output = state.session.terminal_success(&terminal, now()?)?;
        state.outputs.push((id, output));
    }
    ensure!(
        state.session.all_files_checked(now()?),
        "reverse set incomplete"
    );
    let state = state.take();
    Ok(Quarantine(Some(Received {
        guard: state.guard,
        outputs: state.outputs,
    })))
}

/// Independently provisioned local inputs for one reverse transaction. The
/// caller must establish their provenance and bind the target, pins, protocol,
/// manifest and local staging approval to the same transaction.
pub struct ClientApproval<'a> {
    pub proxy_authority: &'a str,
    pub target: &'a super::proxy::LocalDirectTarget,
    pub tls: &'a super::tls::ClientEndpoint,
    pub manifest_bytes: &'a [u8],
    pub manifest_sha256: &'a str,
    pub transaction_id: &'a str,
    pub protocol: &'a str,
    pub direction: &'a str,
    pub destination: &'a ClientDestination,
}

/// Identity bindings obtained from retained, independently qualified Linux
/// directory handles. Values alone do not establish qualification.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientDestination {
    pub parent_device: u64,
    pub parent_inode: u64,
    pub staging_parent_device: u64,
    pub staging_parent_inode: u64,
    pub stage_device: u64,
    pub stage_inode: u64,
    pub final_name: String,
}

impl fmt::Debug for ClientDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientDestination").finish_non_exhaustive()
    }
}

// The target includes the exact IPv4 address, port and both certificate pins.
// The digest binds all approved file names, byte lengths, hashes and expiry.
struct PermitBinding {
    protocol: String,
    direction: String,
    transaction_id: String,
    manifest_sha256: String,
    proxy_authority: String,
    target: super::proxy::LocalDirectTarget,
    destination: ClientDestination,
    file_ids: Vec<String>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(facet::Facet)]
#[facet(deny_unknown_fields)]
struct ProxyConfigInput {
    version: u32,
    proxy_authority: String,
}

#[cfg(any(target_os = "linux", test))]
fn parse_proxy_config(bytes: &[u8]) -> Result<String> {
    ensure!(bytes.len() <= 4096, "proxy configuration exceeds limit");
    let config: ProxyConfigInput = facet_json::from_slice(bytes)
        .map_err(|_error| eyre::eyre!("invalid proxy configuration"))?;
    ensure!(
        config.version == 1,
        "unsupported proxy configuration version"
    );
    validate_proxy_authority(&config.proxy_authority)?;
    Ok(config.proxy_authority)
}

fn validate_proxy_authority(authority: &str) -> Result<()> {
    ensure!(
        authority.len() <= 255 && !authority.contains('@'),
        "invalid proxy authority"
    );
    let parsed: hyper::http::uri::Authority = authority.parse()?;
    ensure!(
        parsed.port_u16().is_some_and(|port| port != 0),
        "proxy requires a port"
    );
    Ok(())
}

/// An open, independently qualified configuration file and its retained
/// ancestry. Its future constructor must exclude untrusted writes and path
/// replacement, including any same-UID risk; no constructor exists yet.
#[cfg(target_os = "linux")]
pub struct QualifiedProxyConfigFile {
    file: std::fs::File,
    identity: super::source::Fingerprint,
    _ancestry: Vec<std::fs::File>,
}

#[cfg(target_os = "linux")]
impl fmt::Debug for QualifiedProxyConfigFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QualifiedProxyConfigFile")
            .finish_non_exhaustive()
    }
}

enum ProxyConfigGuard {
    #[cfg(target_os = "linux")]
    Qualified { _retained: QualifiedProxyConfigFile },
    #[cfg(test)]
    Synthetic,
}

/// Proxy authority read from a retained qualified local configuration. This
/// does not authorize a transaction or establish a network connection.
pub struct ProtectedProxyConfig {
    authority: String,
    _guard: ProxyConfigGuard,
}

impl fmt::Debug for ProtectedProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedProxyConfig")
            .finish_non_exhaustive()
    }
}

/// Read a bounded proxy configuration from an already-qualified retained file.
/// The file/ancestry qualification has no production constructor yet.
///
/// # Errors
/// Rejects unsafe owner or permissions, changed identity, invalid JSON or I/O.
#[cfg(target_os = "linux")]
pub fn load_protected_proxy_config(
    mut qualified: QualifiedProxyConfigFile,
) -> Result<ProtectedProxyConfig> {
    use std::io::Read;
    use std::io::Seek;
    use std::io::SeekFrom;
    use std::os::unix::fs::MetadataExt;
    let before = super::source::fingerprint(&qualified.file)?;
    ensure!(
        before == qualified.identity,
        "proxy configuration identity changed"
    );
    let meta = qualified.file.metadata()?;
    ensure!(
        meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
        "proxy configuration is not private"
    );
    qualified.file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    (&mut qualified.file).take(4097).read_to_end(&mut bytes)?;
    ensure!(
        super::source::fingerprint(&qualified.file)? == before,
        "proxy configuration changed"
    );
    let authority = parse_proxy_config(&bytes)?;
    Ok(ProtectedProxyConfig {
        authority,
        _guard: ProxyConfigGuard::Qualified {
            _retained: qualified,
        },
    })
}

/// Proof that a dedicated reverse-client startup path applied the process
/// limit. It is bound to the current PID and cannot be fabricated externally.
pub struct StartupLimitEvidence {
    process_id: u32,
}

impl fmt::Debug for StartupLimitEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartupLimitEvidence")
            .finish_non_exhaustive()
    }
}

/// Token for the earliest single-purpose process entry, before credentials,
/// worker threads and runtime creation. No constructor is provided until that
/// actual command-entry path is implemented and independently reviewed.
#[cfg(target_os = "linux")]
pub struct PreRuntimeProcessToken {
    _private: (),
}

#[cfg(target_os = "linux")]
impl fmt::Debug for PreRuntimeProcessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreRuntimeProcessToken")
            .finish_non_exhaustive()
    }
}

/// Apply the Linux address-space limit in a dedicated pre-runtime startup path.
/// The sealed token must originate at that process entry; simply testing the
/// current thread for an entered runtime does not prove no runtime exists.
///
/// # Errors
/// Returns an error if a runtime is entered or the limit cannot be established.
#[cfg(target_os = "linux")]
pub fn apply_startup_limit(_token: PreRuntimeProcessToken) -> Result<StartupLimitEvidence> {
    ensure!(
        tokio::runtime::Handle::try_current().is_err(),
        "runtime already entered"
    );
    super::process_limit::apply_linux_address_space_limit()?;
    let evidence = StartupLimitEvidence {
        process_id: std::process::id(),
    };
    check_process_limit(&evidence)?;
    Ok(evidence)
}

/// A sealed staging and process qualification. There is intentionally no
/// constructor until the Linux ownership, isolation and process-limit gates
/// have been independently implemented and reviewed.
pub struct ClientTransferPermit<W, G> {
    binding: PermitBinding,
    startup_limit: StartupLimitEvidence,
    proxy_config: ProtectedProxyConfig,
    sinks: Vec<(String, W)>,
    guard: G,
}

impl<W, G> fmt::Debug for ClientTransferPermit<W, G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTransferPermit")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ClientApproval<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientApproval").finish_non_exhaustive()
    }
}

fn valid_process_limits(soft: Option<u64>, hard: Option<u64>) -> bool {
    matches!((soft, hard), (Some(soft), Some(hard))
        if soft > 0 && soft <= hard && hard <= PROCESS_CEILING)
}

fn check_process_limit(startup: &StartupLimitEvidence) -> Result<()> {
    ensure!(
        startup.process_id == std::process::id(),
        "startup evidence is for another process"
    );
    #[cfg(target_os = "linux")]
    {
        let limit = rustix::process::getrlimit(rustix::process::Resource::As);
        ensure!(
            valid_process_limits(limit.current, limit.maximum),
            "reverse process memory limit unavailable"
        );
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Keep the shared predicate compiled on all supported hosts.
        let _unused = valid_process_limits(None, None);
        eyre::bail!("reverse client requires Linux process memory limit")
    }
}

fn validate_client_binding<W, G>(
    approval: &ClientApproval<'_>,
    permit: &ClientTransferPermit<W, G>,
) -> Result<()> {
    ensure!(
        approval.protocol == REVERSE_PROTOCOL && approval.direction == DIRECTION,
        "invalid approved direction"
    );
    let manifest = parse_approved_manifest(
        approval.manifest_bytes,
        approval.manifest_sha256,
        approval.transaction_id,
        now()?,
    )?;
    validate_proxy_authority(approval.proxy_authority)?;
    let expected_ids: Vec<String> = manifest
        .files()
        .map(|entry| entry.id().to_owned())
        .collect();
    let destination = approval.destination;
    ensure!(
        destination.parent_inode != 0
            && destination.staging_parent_inode != 0
            && destination.stage_inode != 0,
        "invalid destination identities"
    );
    ensure!(
        destination.parent_device == destination.staging_parent_device
            && destination.parent_device == destination.stage_device,
        "cross-filesystem stage"
    );
    ensure!(
        destination.parent_inode != destination.stage_inode
            && destination.staging_parent_inode != destination.stage_inode,
        "invalid stage identity"
    );
    ensure!(
        super::manifest::valid_component(&destination.final_name),
        "invalid final name"
    );
    ensure!(
        permit.binding.protocol == approval.protocol
            && permit.binding.direction == approval.direction
            && permit.binding.transaction_id == approval.transaction_id
            && permit.binding.manifest_sha256 == approval.manifest_sha256
            && permit.binding.proxy_authority == approval.proxy_authority
            && permit.proxy_config.authority == approval.proxy_authority
            && permit.binding.target == *approval.target
            && permit.binding.destination == *destination
            && permit.binding.file_ids == expected_ids,
        "client permit binding mismatch"
    );
    let expected: BTreeSet<&str> = expected_ids.iter().map(String::as_str).collect();
    let mut actual = BTreeSet::new();
    for (id, _) in &permit.sinks {
        ensure!(
            expected.contains(id.as_str()) && actual.insert(id.as_str()),
            "invalid staging sink set"
        );
    }
    ensure!(actual.len() == expected.len(), "missing staging sink");
    approval.target.check_tls(approval.tls)?;
    Ok(())
}

struct ShutdownOnDrop(Option<BoundedConnection>);

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        if let Some(connection) = self.0.take() {
            let _result = connection.shutdown();
        }
    }
}

// Vox currently exposes only control-lane closure, not completion of all
// connection, lane and StreamLink workers. Do not release transaction
// resources based on that partial signal; require a future qualified witness.
fn require_full_transport_teardown() -> Result<()> {
    eyre::bail!("full reverse transport teardown is not qualified")
}

// Carries the retained protected configuration and its qualified ancestry, the
// startup proof, and the real stage/lock guard through every I/O operation.
struct RetainedClientGuard<G> {
    guard: G,
    _binding: PermitBinding,
    _startup_limit: StartupLimitEvidence,
    _proxy_config: ProtectedProxyConfig,
}

async fn receive_connected<S, W, G>(
    proxy_stream: S,
    approval: ClientApproval<'_>,
    permit: Quarantine<ClientTransferPermit<W, G>>,
    deadline: Instant,
    expires: u64,
) -> Result<Received<W, G>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    W: Write + Send + 'static,
    G: Send + 'static,
{
    let authority = approval.target.authority();
    let ClientTransferPermit {
        sinks,
        guard,
        binding,
        startup_limit,
        proxy_config,
    } = permit.take();
    let retained = RetainedClientGuard {
        guard,
        _binding: binding,
        _startup_limit: startup_limit,
        _proxy_config: proxy_config,
    };
    let resources = Quarantine(Some((sinks, retained)));
    let connection = tokio::time::timeout(
        budget(deadline, expires)?,
        super::vox_transport::establish_client_via_proxy(proxy_stream, &authority, approval.tls),
    )
    .await??;
    let mut shutdown = ShutdownOnDrop(Some(connection));
    let received = tokio::time::timeout(
        remaining(deadline, expires)?,
        receive_with_resources(
            shutdown
                .0
                .as_ref()
                .ok_or_else(|| eyre::eyre!("reverse connection unavailable"))?,
            approval.manifest_bytes,
            approval.manifest_sha256,
            approval.transaction_id,
            approval.protocol,
            resources,
        ),
    )
    .await??;
    if let Some(connection) = shutdown.0.take() {
        let closure = connection.clone();
        connection.shutdown()?;
        tokio::time::timeout(budget(deadline, expires)?, closure.closed())
            .await
            .map_err(|_error| eyre::eyre!("reverse closure not confirmed; guard quarantined"))?;
    }
    require_full_transport_teardown()?;
    let received = received.take();
    Ok(Received {
        guard: received.guard.guard,
        outputs: received.outputs,
    })
}

fn select_proxy_address(
    addresses: impl IntoIterator<Item = std::net::SocketAddr>,
) -> Result<std::net::SocketAddr> {
    let mut addresses = addresses.into_iter();
    let address = addresses
        .next()
        .ok_or_else(|| eyre::eyre!("proxy name did not resolve"))?;
    let mut count = 1usize;
    for other in addresses {
        count += 1;
        ensure!(
            count <= 32 && other == address,
            "ambiguous proxy resolution"
        );
    }
    Ok(address)
}

// Resolve only the protected locally approved authority and establish one TCP
// connection to the single resolved address. No direct-target or alternate
// proxy fallback is attempted. Multiple distinct DNS answers fail closed.
async fn connect_owned_proxy(
    authority: &str,
    deadline: Instant,
    expires: u64,
) -> Result<tokio::net::TcpStream> {
    validate_proxy_authority(authority)?;
    let parsed: hyper::http::uri::Authority = authority.parse()?;
    let port = parsed
        .port_u16()
        .ok_or_else(|| eyre::eyre!("proxy port unavailable"))?;
    let addresses = tokio::time::timeout(
        budget(deadline, expires)?.min(Duration::from_secs(10)),
        tokio::net::lookup_host((parsed.host(), port)),
    )
    .await??;
    let address = select_proxy_address(addresses)?;
    let stream = tokio::time::timeout(
        budget(deadline, expires)?.min(Duration::from_secs(10)),
        tokio::net::TcpStream::connect(address),
    )
    .await??;
    ensure!(
        stream.peer_addr()? == address,
        "proxy peer differs from approved resolution"
    );
    Ok(stream)
}

/// Connect to the single address resolved from the retained protected proxy
/// configuration, then use the exact pinned desktop target. The supplied
/// sealed permit must bind the local approval, startup limit and qualified
/// stage. It has no production constructor yet. A control-lane close is not
/// full teardown, so the current implementation fails closed and quarantines
/// all resources even after successfully receiving a set.
///
/// # Errors
/// Rejects invalid approval, process limit, DNS ambiguity, connection, TLS,
/// streaming, terminal, shutdown or unqualified transport teardown.
pub async fn receive_via_owned_proxy<W, G>(
    approval: ClientApproval<'_>,
    permit: ClientTransferPermit<W, G>,
) -> Result<Received<W, G>>
where
    W: Write + Send + 'static,
    G: Send + 'static,
{
    validate_client_binding(&approval, &permit)?;
    check_process_limit(&permit.startup_limit)?;
    let deadline = Instant::now() + LIFETIME;
    let manifest = parse_approved_manifest(
        approval.manifest_bytes,
        approval.manifest_sha256,
        approval.transaction_id,
        now()?,
    )?;
    let expires = manifest.expires_unix();
    // Quarantine all handles before DNS or TCP: cancellation cannot release
    // the stable lock or protected configuration while network work is live.
    let permit = Quarantine(Some(permit));
    let stream = connect_owned_proxy(&permit.proxy_config.authority, deadline, expires).await?;
    receive_connected(stream, approval, permit, deadline, expires).await
}

// Only synthetic tests may use a caller-supplied stream; it does not qualify
// the stream's peer or prove limits preceded its creation.
#[cfg(test)]
async fn receive_via_local_target<S, W, G>(
    proxy_stream: S,
    approval: ClientApproval<'_>,
    permit: ClientTransferPermit<W, G>,
) -> Result<Received<W, G>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    W: Write + Send + 'static,
    G: Send + 'static,
{
    validate_client_binding(&approval, &permit)?;
    check_process_limit(&permit.startup_limit)?;
    let deadline = Instant::now() + LIFETIME;
    let manifest = parse_approved_manifest(
        approval.manifest_bytes,
        approval.manifest_sha256,
        approval.transaction_id,
        now()?,
    )?;
    receive_connected(
        proxy_stream,
        approval,
        Quarantine(Some(permit)),
        deadline,
        manifest.expires_unix(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::reverse_wire::ReverseError;
    use crate::transfer::reverse_wire::ReverseTerminal;
    use crate::transfer::reverse_wire::ReverseWire;
    use crate::transfer::reverse_wire::ReverseWireDispatcher;
    use crate::transfer::tls::ClientEndpoint;
    use crate::transfer::tls::ServerEndpoint;
    use crate::transfer::vox_transport;
    use rcgen::BasicConstraints;
    use rcgen::CertificateParams;
    use rcgen::ExtendedKeyUsagePurpose;
    use rcgen::IsCa;
    use rcgen::Issuer;
    use rcgen::KeyPair;
    use rcgen::KeyUsagePurpose;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::pki_types::ServerName;
    use sha2::Digest;
    use sha2::Sha256;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn fixture_manifest() -> (String, String) {
        let digest = format!("{:x}", Sha256::digest(b"hello"));
        let expires = now().unwrap() + 600;
        let raw = format!(
            r#"{{"aggregate_bytes":5,"expires_unix":{expires},"file_count":1,"files":[{{"id":"one","name":"sample.bin","sha256":"{digest}","size":5}}],"transaction_id":"{ID}","version":1}}"#
        );
        let hash = format!("{:x}", Sha256::digest(raw.as_bytes()));
        (raw, hash)
    }

    fn issue(
        issuer: &Issuer<'static, KeyPair>,
        name: Vec<String>,
        usage: ExtendedKeyUsagePurpose,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params = CertificateParams::new(name).unwrap();
        params.extended_key_usages.push(usage);
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, issuer).unwrap();
        (
            cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    fn endpoints_and_target() -> (
        ClientEndpoint,
        ServerEndpoint,
        super::super::proxy::LocalDirectTarget,
        [u8; 32],
        [u8; 32],
    ) {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        ca_params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let (server_cert, server_key) = issue(
            &issuer,
            vec!["100.64.0.1".into()],
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        let (client_cert, client_key) = issue(&issuer, vec![], ExtendedKeyUsagePurpose::ClientAuth);
        let server_pin = Sha256::digest(server_cert.as_ref()).into();
        let client_pin = Sha256::digest(client_cert.as_ref()).into();
        let root = ca_cert.der().clone();
        let client = ClientEndpoint::new(
            vec![root.clone()],
            vec![client_cert],
            client_key,
            ServerName::try_from("100.64.0.1".to_owned()).unwrap(),
            server_pin,
        )
        .unwrap();
        let server =
            ServerEndpoint::new(vec![root], vec![server_cert], server_key, client_pin).unwrap();
        let target = super::super::proxy::LocalDirectTarget::new(
            "100.64.0.1:8000".parse().unwrap(),
            server_pin,
            client_pin,
        )
        .unwrap();
        (client, server, target, server_pin, client_pin)
    }

    fn endpoints() -> (ClientEndpoint, ServerEndpoint) {
        let (client, server, _target, _server_pin, _client_pin) = endpoints_and_target();
        (client, server)
    }

    fn destination() -> ClientDestination {
        ClientDestination {
            parent_device: 1,
            parent_inode: 2,
            staging_parent_device: 1,
            staging_parent_inode: 3,
            stage_device: 1,
            stage_inode: 4,
            final_name: "result".into(),
        }
    }

    fn permit(
        digest: &str,
        target: &super::super::proxy::LocalDirectTarget,
        destination: &ClientDestination,
    ) -> ClientTransferPermit<Vec<u8>, ()> {
        ClientTransferPermit {
            binding: PermitBinding {
                protocol: REVERSE_PROTOCOL.into(),
                direction: DIRECTION.into(),
                transaction_id: ID.into(),
                manifest_sha256: digest.into(),
                proxy_authority: "proxy.example:8080".into(),
                target: target.clone(),
                destination: destination.clone(),
                file_ids: vec!["one".into()],
            },
            startup_limit: StartupLimitEvidence {
                process_id: std::process::id(),
            },
            proxy_config: ProtectedProxyConfig {
                authority: "proxy.example:8080".into(),
                _guard: ProxyConfigGuard::Synthetic,
            },
            sinks: vec![("one".into(), Vec::new())],
            guard: (),
        }
    }

    #[derive(Clone, Copy)]
    enum Mode {
        Good,
        PostCheckFailure,
        MismatchedTerminal,
        EarlyTerminal,
        ExtraBytes,
        DuplicateTerminal,
        DataAfterTerminal,
        MissingTerminal,
        Stall,
        Corrupt,
    }

    #[derive(Clone)]
    struct MockService {
        mode: Mode,
        started: Option<std::sync::Arc<tokio::sync::Notify>>,
    }

    impl ReverseWire for MockService {
        async fn begin(&self, _binding: ReverseBinding) -> std::result::Result<(), ReverseError> {
            Ok(())
        }

        async fn download(
            &self,
            binding: ReverseBinding,
            file_id: String,
            tx: vox::Tx<ReverseFrame>,
        ) -> std::result::Result<ReverseTerminal, ReverseError> {
            let terminal = ReverseTerminal {
                protocol: binding.protocol,
                transaction_id: binding.transaction_id,
                manifest_sha256: binding.manifest_sha256,
                file_id,
            };
            if matches!(self.mode, Mode::Stall) {
                self.started.as_ref().unwrap().notify_one();
                return std::future::pending().await;
            }
            if matches!(self.mode, Mode::EarlyTerminal) {
                return Ok(terminal);
            }
            let bytes = if matches!(self.mode, Mode::Corrupt) {
                b"HELLO"
            } else {
                b"hello"
            };
            tx.send(ReverseFrame::Data(bytes.to_vec()))
                .await
                .map_err(|_| ReverseError::Failed)?;
            if matches!(self.mode, Mode::ExtraBytes) {
                tx.send(ReverseFrame::Data(b"!".to_vec()))
                    .await
                    .map_err(|_| ReverseError::Failed)?;
            }
            if !matches!(self.mode, Mode::PostCheckFailure | Mode::MissingTerminal) {
                tx.send(ReverseFrame::Complete(terminal.clone()))
                    .await
                    .map_err(|_| ReverseError::Failed)?;
            }
            if matches!(self.mode, Mode::DuplicateTerminal) {
                tx.send(ReverseFrame::Complete(terminal.clone()))
                    .await
                    .map_err(|_| ReverseError::Failed)?;
            }
            if matches!(self.mode, Mode::DataAfterTerminal) {
                tx.send(ReverseFrame::Data(b"!".to_vec()))
                    .await
                    .map_err(|_| ReverseError::Failed)?;
            }
            tx.close(vox::Metadata::default())
                .await
                .map_err(|_| ReverseError::Failed)?;
            match self.mode {
                Mode::PostCheckFailure => Err(ReverseError::Failed),
                Mode::MismatchedTerminal => Ok(ReverseTerminal {
                    file_id: "other".into(),
                    ..terminal
                }),
                _ => Ok(terminal),
            }
        }
    }

    async fn run(mode: Mode) -> Result<Received<Vec<u8>, ()>> {
        let (raw, digest) = fixture_manifest();
        let (client, server) = endpoints();
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_tls, server_tls) = tokio::join!(client.connect(left), server.accept(right));
        let (client_vox, server_vox) = tokio::join!(
            vox_transport::establish_client(client_tls?),
            vox_transport::establish_server(
                server_tls?,
                ReverseWireDispatcher::new(MockService {
                    mode,
                    started: None
                })
            )
        );
        let client_vox = client_vox?;
        let _server_vox = server_vox?;
        tokio::time::timeout(
            Duration::from_secs(5),
            receive_verified(
                &client_vox,
                raw.as_bytes(),
                &digest,
                ID,
                REVERSE_PROTOCOL,
                vec![("one".into(), Vec::new())],
                (),
            ),
        )
        .await?
    }

    #[tokio::test]
    async fn authenticated_stream_and_terminal_are_both_required() {
        let output = run(Mode::Good).await.unwrap();
        assert_eq!(output.outputs[0].1, b"hello");
        for mode in [
            Mode::PostCheckFailure,
            Mode::MismatchedTerminal,
            Mode::EarlyTerminal,
            Mode::ExtraBytes,
            Mode::DuplicateTerminal,
            Mode::DataAfterTerminal,
            Mode::MissingTerminal,
            Mode::Corrupt,
        ] {
            assert!(run(mode).await.is_err());
        }
    }

    #[tokio::test]
    async fn failed_streams_quarantine_the_open_sink() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        struct Sink(Arc<AtomicBool>);
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Drop for Sink {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        for mode in [
            Mode::ExtraBytes,
            Mode::Corrupt,
            Mode::PostCheckFailure,
            Mode::MismatchedTerminal,
        ] {
            let (raw, digest) = fixture_manifest();
            let (client, server) = endpoints();
            let (left, right) = tokio::io::duplex(128 * 1024);
            let (client_tls, server_tls) = tokio::join!(client.connect(left), server.accept(right));
            let (client_vox, server_vox) = tokio::join!(
                vox_transport::establish_client(client_tls.unwrap()),
                vox_transport::establish_server(
                    server_tls.unwrap(),
                    ReverseWireDispatcher::new(MockService {
                        mode,
                        started: None
                    })
                )
            );
            let client_vox = client_vox.unwrap();
            let _server_vox = server_vox.unwrap();
            let dropped = Arc::new(AtomicBool::new(false));
            let sink = Sink(Arc::clone(&dropped));
            assert!(
                tokio::time::timeout(
                    Duration::from_secs(5),
                    receive_verified(
                        &client_vox,
                        raw.as_bytes(),
                        &digest,
                        ID,
                        REVERSE_PROTOCOL,
                        vec![("one".into(), sink)],
                        ()
                    )
                )
                .await
                .unwrap()
                .is_err()
            );
            assert!(
                !dropped.load(Ordering::SeqCst),
                "failed session dropped its sink"
            );
        }
    }

    #[tokio::test]
    async fn mismatched_local_target_sends_no_connect_bytes() {
        use tokio::io::AsyncReadExt;
        let (raw, digest) = fixture_manifest();
        let (tls, _server) = endpoints();
        let target = super::super::proxy::LocalDirectTarget::new(
            "100.64.0.2:8000".parse().unwrap(),
            [0; 32],
            [0; 32],
        )
        .unwrap();
        let destination = destination();
        let (left, mut right) = tokio::io::duplex(1024);
        let approval = ClientApproval {
            proxy_authority: "proxy.example:8080",
            target: &target,
            tls: &tls,
            manifest_bytes: raw.as_bytes(),
            manifest_sha256: &digest,
            transaction_id: ID,
            protocol: REVERSE_PROTOCOL,
            direction: DIRECTION,
            destination: &destination,
        };
        let permit = permit(&digest, &target, &destination);
        assert!(
            receive_via_local_target(left, approval, permit)
                .await
                .is_err()
        );
        let mut byte = [0_u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), right.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read, 0);
    }

    #[tokio::test]
    async fn permit_mismatches_are_rejected_before_connect() {
        use tokio::io::AsyncReadExt;
        let (raw, digest) = fixture_manifest();
        let (tls, _server, target, server_pin, client_pin) = endpoints_and_target();
        let destination = destination();
        let approval = || ClientApproval {
            proxy_authority: "proxy.example:8080",
            target: &target,
            tls: &tls,
            manifest_bytes: raw.as_bytes(),
            manifest_sha256: &digest,
            transaction_id: ID,
            protocol: REVERSE_PROTOCOL,
            direction: DIRECTION,
            destination: &destination,
        };
        assert!(
            validate_client_binding(&approval(), &permit(&digest, &target, &destination)).is_ok()
        );
        for case in 0..15 {
            let mut candidate = permit(&digest, &target, &destination);
            match case {
                0 => candidate.binding.protocol = "other".into(),
                1 => candidate.binding.direction = "linux-to-windows".into(),
                2 => candidate.binding.transaction_id = "f".repeat(32),
                3 => candidate.binding.manifest_sha256 = "f".repeat(64),
                4 => {
                    candidate.binding.target = super::super::proxy::LocalDirectTarget::new(
                        "100.64.0.2:8000".parse().unwrap(),
                        [0; 32],
                        [0; 32],
                    )
                    .unwrap()
                }
                5 => {
                    candidate.binding.target = super::super::proxy::LocalDirectTarget::new(
                        "100.64.0.1:8001".parse().unwrap(),
                        [0; 32],
                        [0; 32],
                    )
                    .unwrap()
                }
                6 => candidate.binding.destination.parent_inode += 1,
                7 => candidate.binding.destination.staging_parent_inode += 1,
                8 => candidate.binding.destination.stage_inode += 1,
                9 => candidate.binding.destination.final_name = "other".into(),
                10 => candidate.binding.file_ids = vec!["other".into()],
                11 => candidate.sinks.push(("one".into(), Vec::new())),
                12 => candidate.binding.proxy_authority = "other.example:8080".into(),
                13 => {
                    let mut wrong_pin = server_pin;
                    wrong_pin[0] ^= 1;
                    candidate.binding.target = super::super::proxy::LocalDirectTarget::new(
                        "100.64.0.1:8000".parse().unwrap(),
                        wrong_pin,
                        client_pin,
                    )
                    .unwrap();
                }
                14 => {
                    let mut wrong_pin = client_pin;
                    wrong_pin[0] ^= 1;
                    candidate.binding.target = super::super::proxy::LocalDirectTarget::new(
                        "100.64.0.1:8000".parse().unwrap(),
                        server_pin,
                        wrong_pin,
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            assert!(validate_client_binding(&approval(), &candidate).is_err());
            let (left, mut right) = tokio::io::duplex(1024);
            assert!(
                receive_via_local_target(left, approval(), candidate)
                    .await
                    .is_err()
            );
            let mut byte = [0_u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(2), right.read(&mut byte))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read, 0);
        }
    }

    #[test]
    fn process_limits_require_finite_bounded_soft_and_hard_values() {
        assert!(valid_process_limits(
            Some(PROCESS_CEILING),
            Some(PROCESS_CEILING)
        ));
        assert!(valid_process_limits(
            Some(PROCESS_CEILING / 2),
            Some(PROCESS_CEILING)
        ));
        for (soft, hard) in [
            (None, None),
            (Some(0), Some(1)),
            (Some(1), None),
            (None, Some(1)),
            (Some(2), Some(1)),
            (Some(1), Some(PROCESS_CEILING + 1)),
        ] {
            assert!(!valid_process_limits(soft, hard));
        }
        let other = StartupLimitEvidence {
            process_id: std::process::id().wrapping_add(1),
        };
        assert!(check_process_limit(&other).is_err());
    }

    #[test]
    fn protected_proxy_config_is_bounded_strict_and_single_authority() {
        assert_eq!(
            parse_proxy_config(br#"{"version":1,"proxy_authority":"proxy.example:8080"}"#).unwrap(),
            "proxy.example:8080"
        );
        for bytes in [
            br#"{"version":2,"proxy_authority":"proxy.example:8080"}"#.as_slice(),
            br#"{"version":1,"proxy_authority":"proxy.example:8080","extra":true}"#.as_slice(),
            br#"{"version":1,"proxy_authority":"name@proxy.example:8080"}"#.as_slice(),
            br#"{"version":1,"proxy_authority":"proxy.example"}"#.as_slice(),
        ] {
            assert!(parse_proxy_config(bytes).is_err());
        }
        assert!(parse_proxy_config(&vec![b' '; 4097]).is_err());
        let a: std::net::SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let b: std::net::SocketAddr = "127.0.0.2:1234".parse().unwrap();
        assert!(select_proxy_address([]).is_err());
        assert_eq!(select_proxy_address([a, a]).unwrap(), a);
        assert!(select_proxy_address([a, b]).is_err());
        assert!(select_proxy_address(vec![a; 33]).is_err());
    }

    #[tokio::test]
    async fn owned_proxy_connector_uses_only_resolved_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let expected = listener.local_addr().unwrap();
        let connection = connect_owned_proxy(
            &expected.to_string(),
            Instant::now() + Duration::from_secs(2),
            now().unwrap() + 60,
        )
        .await
        .unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        assert_eq!(connection.peer_addr().unwrap(), expected);
    }

    #[test]
    fn partial_transport_close_cannot_release_transaction_resources() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        struct Tracked(Arc<AtomicBool>);
        impl Drop for Tracked {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let guard_dropped = Arc::new(AtomicBool::new(false));
        let sink_dropped = Arc::new(AtomicBool::new(false));
        let resources = Quarantine(Some(Received {
            guard: Tracked(Arc::clone(&guard_dropped)),
            outputs: vec![("one".into(), Tracked(Arc::clone(&sink_dropped)))],
        }));
        assert!(require_full_transport_teardown().is_err());
        drop(resources);
        assert!(!guard_dropped.load(Ordering::SeqCst));
        assert!(!sink_dropped.load(Ordering::SeqCst));
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn unsupported_process_limit_sends_no_connect_bytes() {
        use tokio::io::AsyncReadExt;
        let (raw, digest) = fixture_manifest();
        let (tls, _server, target, _server_pin, _client_pin) = endpoints_and_target();
        let destination = destination();
        let approval = ClientApproval {
            proxy_authority: "proxy.example:8080",
            target: &target,
            tls: &tls,
            manifest_bytes: raw.as_bytes(),
            manifest_sha256: &digest,
            transaction_id: ID,
            protocol: REVERSE_PROTOCOL,
            direction: DIRECTION,
            destination: &destination,
        };
        let candidate = permit(&digest, &target, &destination);
        assert!(validate_client_binding(&approval, &candidate).is_ok());
        let (left, mut right) = tokio::io::duplex(1024);
        assert!(
            receive_via_local_target(left, approval, candidate)
                .await
                .is_err()
        );
        let mut byte = [0_u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), right.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[test]
    fn expiry_uses_fractional_wall_clock_time() {
        let current_second = now().unwrap();
        assert!(remaining(Instant::now() + Duration::from_secs(5), current_second).is_err());
    }

    #[tokio::test]
    async fn cancelling_stalled_network_retains_sink_and_guard() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        struct Sink(Arc<AtomicBool>);
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Drop for Sink {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let (raw, digest) = fixture_manifest();
        let (client, server) = endpoints();
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_tls, server_tls) = tokio::join!(client.connect(left), server.accept(right));
        let started = Arc::new(tokio::sync::Notify::new());
        let (client_vox, server_vox) = tokio::join!(
            vox_transport::establish_client(client_tls.unwrap()),
            vox_transport::establish_server(
                server_tls.unwrap(),
                ReverseWireDispatcher::new(MockService {
                    mode: Mode::Stall,
                    started: Some(Arc::clone(&started)),
                })
            )
        );
        let client_vox = client_vox.unwrap();
        let _server_vox = server_vox.unwrap();
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let guard = Arc::clone(&lock).lock_owned().await;
        let dropped = Arc::new(AtomicBool::new(false));
        let sink = Sink(Arc::clone(&dropped));
        let task = tokio::spawn(async move {
            receive_verified(
                &client_vox,
                raw.as_bytes(),
                &digest,
                ID,
                REVERSE_PROTOCOL,
                vec![("one".into(), sink)],
                guard,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), started.notified())
            .await
            .unwrap();
        task.abort();
        match task.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("cancelled task completed"),
        }
        assert!(
            !dropped.load(Ordering::SeqCst),
            "sink dropped while transport unsettled"
        );
        assert!(
            lock.try_lock().is_err(),
            "transaction guard released while transport unsettled"
        );
    }

    #[tokio::test]
    async fn interrupted_blocking_worker_retains_transaction_guard() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        use std::sync::mpsc;
        struct Guard(Arc<AtomicBool>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        for cancel in [false, true] {
            let (raw, digest) = fixture_manifest();
            let session = ReverseSession::<Vec<u8>>::new(
                raw.as_bytes(),
                &digest,
                ID,
                REVERSE_PROTOCOL,
                now().unwrap(),
            )
            .unwrap();
            let dropped = Arc::new(AtomicBool::new(false));
            let state = Quarantine(Some(State {
                session,
                guard: Guard(Arc::clone(&dropped)),
                remaining: BTreeMap::new(),
                outputs: Vec::new(),
            }));
            let (started_tx, started_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let task = tokio::spawn(io_step(
                state,
                Instant::now() + Duration::from_millis(100),
                now().unwrap() + 60,
                move |_, _| {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                },
            ));
            tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
                .await
                .unwrap();
            if cancel {
                task.abort();
                match task.await {
                    Err(error) => assert!(error.is_cancelled()),
                    Ok(_) => panic!("cancelled task completed"),
                }
            } else {
                assert!(task.await.unwrap().is_err());
            }
            assert!(!dropped.load(Ordering::SeqCst));
            release_tx.send(()).unwrap();
            // Even after the blocking worker returns, quarantine retains all
            // handles until process termination because transport is unsettled.
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!dropped.load(Ordering::SeqCst));
        }
    }
}
