//! Reverse Vox service for one prequalified source set.
//!
//! Production source qualification and a transport permit are unavailable.
//! The one-shot listener cannot run for a real transfer until those gates and
//! the transport lifecycle have been reviewed and qualified.

use super::manifest::ApprovedManifest;
use super::manifest::parse_approved_manifest;
use super::reverse_session::REVERSE_PROTOCOL;
use super::reverse_session::ReverseSentVerifier;
use super::reverse_wire::ReverseBinding;
use super::reverse_wire::ReverseError;
use super::reverse_wire::ReverseFrame;
use super::reverse_wire::ReverseTerminal;
use super::reverse_wire::ReverseWire;
use super::verified_stream::MAX_CHUNK_BYTES;
use eyre::Result;
use eyre::ensure;
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use tokio::sync::Mutex;
use tokio::time::Instant;

const SESSION_LIMIT: Duration = Duration::from_mins(15);
const IDLE_LIMIT: Duration = Duration::from_secs(30);

/// Capability for a reviewed transport lifecycle and resource envelope.
/// No production constructor exists: the current Vox control-lane close
/// notification is not evidence that its transport and drivers have exited.
/// A future constructor must independently verify all accepted resource gates,
/// including pre-runtime OS process limits and bounded transport allocation.
/// A usable Vox lifecycle API must stop admission and join the connection loop,
/// every lane driver and handler, and both `StreamLink` tasks, including shutdown
/// or abort of in-flight TLS I/O. A timeout, cancellation or uncertain join must
/// retain the entire transaction until process exit, not report completion.
#[cfg(windows)]
#[derive(Debug)]
pub struct ReverseTransportPermit(());

/// Proof that the current process installed the Windows memory job on the
/// early synchronous startup path. It does not establish isolation, network
/// authorization, or completion of the transport qualification gates.
#[cfg(windows)]
#[derive(Debug)]
pub struct ReversePreRuntimeProof(());

#[cfg(windows)]
impl ReversePreRuntimeProof {
    /// This must be called only by the audited CLI early-startup path before
    /// it starts threads or a runtime. `try_current` rejects an entered Tokio
    /// runtime here but cannot detect a runtime active on another thread.
    pub(crate) fn install_before_runtime() -> Result<Self> {
        ensure!(tokio::runtime::Handle::try_current().is_err(), "reverse limit must be installed before runtime startup");
        super::windows_process_limit::apply_current_process_limit()?;
        super::windows_process_limit::verify_current_process_limit()?;
        Ok(Self(()))
    }

    #[cfg(test)]
    pub(crate) fn synthetic() -> Self {
        Self(())
    }
}

/// Why the bounded serving loop stopped. Neither outcome proves that the
/// transport has fully terminated, that a peer received data, or publication.
#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
pub enum ReverseServerEnd {
    ControlLaneClosed,
    DeadlineExpired,
    /// Every approved source passed its post-check and its local terminal
    /// send/close calls returned, and control connection closure was observed.
    SourceVerifiedControlClosed,
    /// The same local source evidence and a deadline were observed.
    SourceVerifiedDeadline,
}

#[cfg(all(windows, not(test)))]
static PRODUCTION_ATTEMPT_CLAIMED: AtomicBool = AtomicBool::new(false);

#[cfg(all(windows, test))]
impl ReverseTransportPermit {
    fn synthetic() -> Self {
        Self(())
    }
}

/// Retain resources when underlying Vox transport shutdown is unconfirmed.
/// The accepted design permits one production attempt per process, so this
/// quarantine is bounded by one transaction. Process exit releases it; this
/// object must not be interpreted as proof that the transport has stopped.
#[cfg(windows)]
struct Quarantine<T>(Option<T>);

#[cfg(windows)]
impl<T> Drop for Quarantine<T> {
    fn drop(&mut self) {
        if let Some(value) = self.0.take() {
            std::mem::forget(value);
        }
    }
}

/// Owns a reverse connection whose teardown cannot yet be independently joined.
/// Drop requests shutdown and retains both the handle and the qualified source
/// set until process termination, regardless of the control-lane close signal.
#[cfg(windows)]
pub struct QuarantinedReverseConnection<S> {
    connection: Option<super::vox_transport::BoundedConnection>,
    _source_state: Quarantine<Arc<Mutex<State<S>>>>,
    stop: StopOnDrop,
}

#[cfg(windows)]
impl<S> std::fmt::Debug for QuarantinedReverseConnection<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantinedReverseConnection")
            .finish_non_exhaustive()
    }
}

#[cfg(windows)]
impl<S> Drop for QuarantinedReverseConnection<S> {
    fn drop(&mut self) {
        self.stop.stop();
        if let Some(connection) = self.connection.take() {
            // `shutdown` only queues a request. Keep a connection handle and
            // all source handles even if that request is rejected or dropped.
            let request = connection.clone();
            let _result = request.shutdown();
            std::mem::forget(connection);
        }
    }
}

// Only this crate may implement a source; an arbitrary network caller or
// external consumer cannot manufacture the qualification capability.
pub(crate) mod sealed {
    pub trait Sealed {}
}

/// A source whose caller has already established the complete accepted
/// Windows source qualification, including immutable contents and retained
/// ancestry. The retained snapshot implementation is not yet qualified for
/// production use.
///
/// Both asynchronous operations must be cancellation safe: dropping a future
/// may not release guards while any OS or blocking-worker operation is pending.
/// The implementation must retain or quarantine every involved handle until
/// that operation settles, or until process termination. It must return chunks
/// of at most 16 KiB, and `None` only at clean EOF. `post_check` must check
/// the retained source after data EOF and before the terminal frame; it must
/// never re-open its path.
pub trait QualifiedReverseSource: sealed::Sealed + Send + 'static {
    fn id(&self) -> &str;
    fn next_chunk(&mut self) -> impl Future<Output = Result<Option<Vec<u8>>>> + Send;
    fn post_check(&mut self) -> impl Future<Output = Result<()>> + Send;
}

struct State<S> {
    manifest: ApprovedManifest,
    manifest_bytes: Vec<u8>,
    digest: String,
    client_pin: [u8; 32],
    server_pin: [u8; 32],
    sources: BTreeMap<String, S>,
    completed: HashSet<String>,
    begun: bool,
    authorization_not_before: Option<u64>,
    deadline: Instant,
}

/// One-transaction service over sources that have independently passed all
/// qualification gates. Existence of this type is not a source permit.
pub struct ReverseServer<S> {
    state: Arc<Mutex<State<S>>>,
    admission: Arc<AtomicU8>,
    #[cfg(windows)]
    external_stop: Arc<AtomicBool>,
    attached: Arc<AtomicBool>,
    listen_started: Arc<AtomicBool>,
}

impl<S> Clone for ReverseServer<S> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            admission: Arc::clone(&self.admission),
            #[cfg(windows)]
            external_stop: Arc::clone(&self.external_stop),
            attached: Arc::clone(&self.attached),
            listen_started: Arc::clone(&self.listen_started),
        }
    }
}

impl<S> std::fmt::Debug for ReverseServer<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReverseServer").finish_non_exhaustive()
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn check<S>(state: &State<S>, binding: &ReverseBinding, admission: &AtomicU8) -> std::result::Result<(), ReverseError> {
    if admission.load(Ordering::Acquire) != 1 {
        return Err(ReverseError::Failed);
    }
    if now().map_or(true, |t| t >= state.manifest.expires_unix()
        || state.authorization_not_before.is_some_and(|start| t < start))
        || Instant::now() >= state.deadline
    {
        return Err(ReverseError::Expired);
    }
    if binding.protocol != REVERSE_PROTOCOL
        || binding.transaction_id != state.manifest.transaction_id()
        || binding.manifest_sha256 != state.digest
    {
        return Err(ReverseError::Rejected);
    }
    Ok(())
}

fn operation_window<S>(state: &State<S>) -> std::result::Result<Duration, ReverseError> {
    let unix_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_error| ReverseError::Expired)?;
    if state.authorization_not_before.is_some_and(|start| unix_now.as_secs() < start) {
        return Err(ReverseError::Expired);
    }
    let expires = Duration::from_secs(state.manifest.expires_unix());
    let expiry = expires
        .checked_sub(unix_now)
        .filter(|d| !d.is_zero())
        .ok_or(ReverseError::Expired)?;
    let session = state
        .deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ReverseError::Expired)?;
    Ok(IDLE_LIMIT.min(expiry).min(session))
}

#[cfg(windows)]
fn locally_verified_sources<S>(state: &Arc<Mutex<State<S>>>, admission: &AtomicU8, external_stop: &AtomicBool) -> bool {
    if external_stop.load(Ordering::SeqCst) || admission.load(Ordering::Acquire) != 3 { return false; }
    let Ok(state) = state.try_lock() else { return false; };
    let complete = state.completed.len() == state.manifest.files().len()
        && state.manifest.files().all(|file| state.completed.contains(file.id()));
    complete && !external_stop.load(Ordering::SeqCst) && admission.load(Ordering::Acquire) == 3
}

// 0 = idle, 1 = one request owns the service, 2 = permanently failed,
// 3 = stopped. Stop and request completion share this atomic so either
// completion or shutdown wins; shutdown cannot be undone by a request guard.
#[cfg(windows)]
struct StopOnDrop(Arc<AtomicU8>);

/// Synchronous revocation held by the external supervisor; not a permit.
#[cfg(windows)]
#[derive(Clone)]
pub(crate) struct SupervisorRevoker(Arc<AtomicU8>, Arc<AtomicBool>);

#[cfg(windows)]
impl SupervisorRevoker {
    pub(crate) fn new() -> Self { Self(Arc::new(AtomicU8::new(0)), Arc::new(AtomicBool::new(false))) }

    pub(crate) fn revoke(&self) { self.1.store(true, Ordering::SeqCst); self.0.store(3, Ordering::Release); }

    pub(crate) fn externally_stopped(&self) -> bool { self.1.load(Ordering::SeqCst) }

    pub(crate) fn ensure_monitorable(&self) -> Result<()> {
        ensure!(!self.externally_stopped() && self.0.load(Ordering::Acquire) < 2, "reverse transaction stopped or failed");
        Ok(())
    }

    pub(crate) fn ensure_completion_allowed(&self) -> Result<()> {
        ensure!(!self.externally_stopped() && self.0.load(Ordering::Acquire) != 2, "reverse transaction cancelled or failed");
        Ok(())
    }

    pub(crate) fn ensure_active(&self) -> Result<()> {
        ensure!(!self.externally_stopped() && self.0.load(Ordering::Acquire) == 0, "reverse transaction stopped");
        Ok(())
    }

    pub(crate) fn same_transaction(&self, other: &Self) -> bool { Arc::ptr_eq(&self.0, &other.0) && Arc::ptr_eq(&self.1, &other.1) }

    #[cfg(test)]
    pub(crate) fn synthetic(state: Arc<AtomicU8>) -> Self { Self(state, Arc::new(AtomicBool::new(false))) }

    #[cfg(test)]
    pub(crate) fn synthetic_service_stop(&self) { stop_admission(&self.0); }

    #[cfg(test)]
    pub(crate) fn synthetic_failed_request_then_stop(&self) {
        let request = RequestGuard::acquire(&self.0).unwrap();
        drop(request);
        stop_admission(&self.0);
    }

    #[cfg(test)]
    pub(crate) async fn synthetic_hold_request(&self, duration: Duration) -> Result<()> {
        let request = RequestGuard::acquire(&self.0).map_err(|_| eyre::eyre!("request rejected"))?;
        tokio::time::sleep(duration).await;
        request.finish().map_err(|_| eyre::eyre!("request failed"))
    }
}

#[cfg(windows)]
impl StopOnDrop {
    fn stop(&self) {
        stop_admission(&self.0);
    }
}

#[cfg(windows)]
fn stop_admission(admission: &AtomicU8) {
    let _previous = admission.fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| match state {
        0 => Some(3),
        1 => Some(2),
        _ => None,
    });
}

#[cfg(windows)]
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.stop();
    }
}

// Drop poisons the service even when the RPC future is cancelled. An overlap
// marks it failed and the first request cannot return success afterward.
struct RequestGuard<'a> {
    admission: &'a AtomicU8,
    finished: bool,
}

impl<'a> RequestGuard<'a> {
    fn acquire(admission: &'a AtomicU8) -> std::result::Result<Self, ReverseError> {
        let previous = admission.fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| match state {
            0 => Some(1),
            1 => Some(2),
            _ => None,
        });
        if !matches!(previous, Ok(0)) { return Err(ReverseError::Failed); }
        Ok(Self {
            admission,
            finished: false,
        })
    }

    fn finish(mut self) -> std::result::Result<(), ReverseError> {
        self.admission
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_error| ReverseError::Failed)?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.admission.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire);
        }
    }
}

impl<S: QualifiedReverseSource> ReverseServer<S> {
    /// Retain all selected sources outside an owner runtime. This is not a
    /// serving permit or proof that already-started work has settled.
    #[cfg(windows)]
    pub(crate) fn supervisor_resources(&self) -> (Arc<dyn Send + Sync>, SupervisorRevoker) {
        (Arc::clone(&self.state) as Arc<dyn Send + Sync>, SupervisorRevoker(Arc::clone(&self.admission), Arc::clone(&self.external_stop)))
    }

    #[cfg(all(test, windows))]
    pub(crate) fn synthetic_try_admit(&self) -> bool {
        RequestGuard::acquire(&self.admission).is_ok_and(|guard| guard.finish().is_ok())
    }
    /// Bind a locally approved manifest and an exact set of already qualified
    /// source capabilities. This does not establish those capabilities' trust
    /// or create a network endpoint.
    ///
    /// # Errors
    /// Rejects wrong protocol, expired/invalid approval and missing, duplicate,
    /// or unapproved source IDs.
    pub fn new_qualified(
        manifest_bytes: &[u8],
        digest: &str,
        transaction: &str,
        protocol: &str,
        sources: Vec<S>,
        approved_client_pin: [u8; 32],
        approved_server_pin: [u8; 32],
    ) -> Result<Self> {
        Self::new_qualified_inner(manifest_bytes, digest, transaction, protocol, sources,
            approved_client_pin, approved_server_pin, Arc::new(AtomicU8::new(0)), Arc::new(AtomicBool::new(false)), Instant::now() + SESSION_LIMIT, None)
    }

    /// Use the owner's original admission control from before inspection.
    /// This does not create a source or transport qualification.
    #[cfg(windows)]
    #[expect(clippy::too_many_arguments, reason = "keep independent approval values explicit")]
    pub(crate) fn new_qualified_owned(
        manifest_bytes: &[u8],
        digest: &str,
        transaction: &str,
        protocol: &str,
        sources: Vec<S>,
        approved_client_pin: [u8; 32],
        approved_server_pin: [u8; 32],
        control: &SupervisorRevoker,
        deadline: std::time::Instant,
        authorization_not_before: Option<u64>,
    ) -> Result<Self> {
        control.ensure_active()?;
        ensure!(std::time::Instant::now() < deadline, "reverse transaction expired");
        let server = Self::new_qualified_inner(manifest_bytes, digest, transaction, protocol,
            sources, approved_client_pin, approved_server_pin, Arc::clone(&control.0), Arc::clone(&control.1), Instant::from_std(deadline), authorization_not_before)?;
        control.ensure_active()?;
        ensure!(std::time::Instant::now() < deadline, "reverse transaction expired");
        Ok(server)
    }

    #[expect(clippy::too_many_arguments, reason = "retain approved transaction values and admission identity")]
    fn new_qualified_inner(
        manifest_bytes: &[u8], digest: &str, transaction: &str, protocol: &str,
        sources: Vec<S>, approved_client_pin: [u8; 32], approved_server_pin: [u8; 32],
        admission: Arc<AtomicU8>,
        external_stop: Arc<AtomicBool>,
        deadline: Instant,
        authorization_not_before: Option<u64>,
    ) -> Result<Self> {
        #[cfg(not(windows))]
        drop(external_stop);
        ensure!(protocol == REVERSE_PROTOCOL, "wrong approved protocol");
        let manifest = parse_approved_manifest(manifest_bytes, digest, transaction, now()?)?;
        ensure!(
            sources.len() == manifest.files().len(),
            "source count mismatch"
        );
        let mut entries = BTreeMap::new();
        for source in sources {
            let id = source.id().to_owned();
            ensure!(
                manifest.files().any(|file| file.id() == id),
                "unapproved source ID"
            );
            ensure!(entries.insert(id, source).is_none(), "duplicate source ID");
        }
        Ok(Self {
            state: Arc::new(Mutex::new(State {
                manifest,
                manifest_bytes: manifest_bytes.to_vec(),
                digest: digest.to_owned(),
                client_pin: approved_client_pin,
                server_pin: approved_server_pin,
                sources: entries,
                completed: HashSet::new(),
                begun: false,
                authorization_not_before,
                deadline,
            })),
            admission,
            #[cfg(windows)]
            external_stop,
            attached: Arc::new(AtomicBool::new(false)),
            listen_started: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Bind the locally approved endpoint and accept one socket, including
    /// its TLS handshake, for one bounded transaction. The listener closes
    /// immediately after that accept and never admits a replacement. Both
    /// nonconstructible production capabilities must exist before binding.
    ///
    /// Returning reports only why the bounded wait ended. The connection and
    /// source handles are quarantined; it does not report transfer success or
    /// prove that transport teardown completed.
    ///
    /// # Errors
    /// Rejects invalid approval, resource gates, address or TLS mismatch,
    /// binding/accept/handshake failures and setup deadlines.
    #[cfg(windows)]
    pub async fn serve_once(
        self,
        target: &super::proxy::LocalDirectTarget,
        tls: &super::tls::ServerEndpoint,
        preflight: ReversePreRuntimeProof,
        permit: ReverseTransportPermit,
    ) -> Result<ReverseServerEnd> {
        self.serve_once_inner(target, tls, preflight, permit, #[cfg(test)] None, #[cfg(test)] None)
            .await
    }

    #[cfg(windows)]
    async fn serve_once_inner(
        self,
        target: &super::proxy::LocalDirectTarget,
        tls: &super::tls::ServerEndpoint,
        preflight: ReversePreRuntimeProof,
        permit: ReverseTransportPermit,
        #[cfg(test)] accepted: Option<tokio::sync::oneshot::Sender<()>>,
        #[cfg(test)] before_bind: Option<(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>)>,
    ) -> Result<ReverseServerEnd> {
        let ReversePreRuntimeProof(()) = preflight;
        let _stop = StopOnDrop(Arc::clone(&self.admission));
        #[cfg(not(test))]
        super::windows_process_limit::verify_current_process_limit()?;
        #[cfg(not(test))]
        ensure!(
            PRODUCTION_ATTEMPT_CLAIMED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok(),
            "reverse process transaction already used"
        );
        ensure!(
            self.listen_started.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok(),
            "reverse listener already used"
        );
        let address = target.bind_address();
        target.check_server(address, tls)?;
        let deadline = {
            let state = tokio::time::timeout(IDLE_LIMIT, self.state.lock()).await?;
            let (server_pin, client_pin) = tls.pins();
            ensure!(server_pin == state.server_pin && client_pin == state.client_pin, "TLS pins do not match reverse approval");
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
            ensure!(state.authorization_not_before.is_none_or(|start| now.as_secs() >= start), "reverse approval not yet valid");
            let wall_remaining = Duration::from_secs(state.manifest.expires_unix())
                .checked_sub(now).filter(|duration| !duration.is_zero())
                .ok_or_else(|| eyre::eyre!("reverse approval expired"))?;
            let wall_deadline = Instant::now().checked_add(wall_remaining)
                .ok_or_else(|| eyre::eyre!("invalid reverse expiry"))?;
            ensure!(Instant::now() < state.deadline, "reverse session deadline expired");
            wall_deadline.min(state.deadline)
        };
        #[cfg(test)]
        let synthetic_no_bind = before_bind.is_some();
        #[cfg(test)]
        if let Some((started, resume)) = before_bind {
            let _sent = started.send(());
            let _resumed = resume.await;
        }
        ensure!(self.admission.load(Ordering::Acquire) < 2, "reverse server stopped");
        #[cfg(test)]
        ensure!(!synthetic_no_bind, "synthetic bind prohibited");
        // Preserve the selected sources through bind, handshake, connection
        // setup, cancellation and every uncertain network teardown.
        let _source_state = Quarantine(Some(Arc::clone(&self.state)));
        let listener = tokio::time::timeout_at(deadline, tokio::net::TcpListener::bind(address)).await??;
        ensure!(self.admission.load(Ordering::Acquire) < 2, "reverse server stopped");
        target.check_server(listener.local_addr()?, tls)?;
        ensure!(self.admission.load(Ordering::Acquire) < 2, "reverse server stopped");
        let (socket, _peer) = tokio::time::timeout_at(deadline, listener.accept()).await??;
        // No second socket can be accepted even while this TLS handshake stalls.
        drop(listener);
        #[cfg(test)]
        if let Some(accepted) = accepted { let _ignored = accepted.send(()); }
        ensure!(self.admission.load(Ordering::Acquire) < 2, "reverse server stopped");
        let stream = tokio::time::timeout_at(deadline, tls.accept(socket)).await??;
        ensure!(self.admission.load(Ordering::Acquire) < 2, "reverse server stopped");
        let source_state = Arc::clone(&self.state);
        let source_admission = Arc::clone(&self.admission);
        let source_external_stop = Arc::clone(&self.external_stop);
        let connection = tokio::time::timeout_at(deadline, self.attach_authenticated(stream, permit)).await??;
        let closed = connection.connection.as_ref().ok_or_else(|| eyre::eyre!("reverse connection unavailable"))?.closed();
        let outcome = if tokio::time::timeout_at(deadline, closed).await.is_err() {
            ReverseServerEnd::DeadlineExpired
        } else {
            ReverseServerEnd::ControlLaneClosed
        };
        // Requests shutdown and retains state and connection to process exit.
        // `closed()` above is only a wake-up, never a transport-join proof.
        drop(connection);
        if locally_verified_sources(&source_state, &source_admission, &source_external_stop) {
            Ok(match outcome {
                ReverseServerEnd::ControlLaneClosed => ReverseServerEnd::SourceVerifiedControlClosed,
                ReverseServerEnd::DeadlineExpired => ReverseServerEnd::SourceVerifiedDeadline,
                _ => unreachable!(),
            })
        } else {
            Ok(outcome)
        }
    }

    /// Attach one already-authenticated server TLS stream to the bounded Vox
    /// service, after comparing its exact peer pins with the independently
    /// approved transaction pins. The nonconstructible production permit
    /// prevents operation until resource and transport lifecycle qualification.
    /// This does not bind a listener or establish approval provenance. A failed
    /// or cancelled attempt consumes the single attachment; source handles are
    /// quarantined until process exit if any transport work may have begun.
    ///
    /// # Errors
    /// Rejects a repeated attachment, pin mismatch, expiry, or Vox failure.
    #[cfg(windows)]
    async fn attach_authenticated<T>(
        self,
        stream: super::tls::AuthenticatedServer<T>,
        permit: ReverseTransportPermit,
    ) -> Result<QuarantinedReverseConnection<S>>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let ReverseTransportPermit(()) = permit;
        let stop = StopOnDrop(Arc::clone(&self.admission));
        ensure!(
            self.attached
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "reverse server connection already used"
        );
        // This drop guard retains every source on all error/cancellation paths,
        // including cancellation inside Vox establishment.
        let source_state = Quarantine(Some(Arc::clone(&self.state)));
        let unexpired = {
            let state = self.state.lock().await;
            ensure!(
                stream.client_pin() == state.client_pin && stream.server_pin() == state.server_pin,
                "TLS identity does not match reverse approval"
            );
            let now = now()?;
            now < state.manifest.expires_unix() && state.authorization_not_before.is_none_or(|start| now >= start) && Instant::now() < state.deadline
        };
        ensure!(unexpired, "reverse approval expired");
        let connection = super::vox_transport::establish_reverse_server(
            stream,
            super::reverse_wire::ReverseWireDispatcher::new(AuthenticatedService(self)),
        )
        .await?;
        Ok(QuarantinedReverseConnection {
            connection: Some(connection),
            _source_state: source_state,
            stop,
        })
    }
}

// The only non-test constructor is `attach_authenticated` above. Keeping this
// wrapper private prevents callers from mounting the service on an unverified
// connection or bypassing the one-attachment and local pin checks.
struct AuthenticatedService<S>(ReverseServer<S>);

impl<S> Clone for AuthenticatedService<S> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<S: QualifiedReverseSource> ReverseWire for AuthenticatedService<S> {
    async fn begin(&self, binding: ReverseBinding) -> std::result::Result<(), ReverseError> {
        let guard = RequestGuard::acquire(&self.0.admission)?;
        let Ok(mut state) = self.0.state.try_lock() else {
            return Err(ReverseError::Failed);
        };
        check(&state, &binding, &self.0.admission)?;
        if state.begun {
            return Err(ReverseError::Rejected);
        }
        state.begun = true;
        drop(state);
        guard.finish()?;
        Ok(())
    }

    async fn download(
        &self,
        binding: ReverseBinding,
        file_id: String,
        chunks: vox::Tx<ReverseFrame>,
    ) -> std::result::Result<ReverseTerminal, ReverseError> {
        let guard = RequestGuard::acquire(&self.0.admission)?;
        let Ok(mut state) = self.0.state.try_lock() else {
            return Err(ReverseError::Failed);
        };
        check(&state, &binding, &self.0.admission)?;
        if !state.begun
            || state.completed.contains(&file_id)
            || !state.sources.contains_key(&file_id)
        {
            return Err(ReverseError::Rejected);
        }
        let mut verifier = ReverseSentVerifier::new(
            &state.manifest_bytes,
            &state.digest,
            state.manifest.transaction_id(),
            REVERSE_PROTOCOL,
            &file_id,
            now().map_err(|_error| ReverseError::Expired)?,
        )
        .map_err(|_error| ReverseError::Failed)?;
        let approved_size = state
            .manifest
            .files()
            .find(|file| file.id() == file_id)
            .ok_or(ReverseError::Failed)?
            .size();
        let mut offered = 0_u64;
        loop {
            check(&state, &binding, &self.0.admission)?;
            let window = operation_window(&state)?;
            let source = state
                .sources
                .get_mut(&file_id)
                .ok_or(ReverseError::Failed)?;
            let chunk = tokio::time::timeout(window, source.next_chunk())
                .await
                .map_err(|_error| ReverseError::Expired)?
                .map_err(|_error| ReverseError::Failed)?;
            check(&state, &binding, &self.0.admission)?;
            let Some(chunk) = chunk else { break };
            if chunk.is_empty() || chunk.len() > MAX_CHUNK_BYTES {
                return Err(ReverseError::Failed);
            }
            let next = offered
                .checked_add(u64::try_from(chunk.len()).map_err(|_error| ReverseError::Failed)?)
                .filter(|value| *value <= approved_size)
                .ok_or(ReverseError::Failed)?;
            let window = operation_window(&state)?;
            tokio::time::timeout(window, chunks.send(ReverseFrame::Data(chunk.clone())))
                .await
                .map_err(|_error| ReverseError::Expired)?
                .map_err(|_error| ReverseError::Failed)?;
            verifier
                .record_sent(&chunk, now().map_err(|_error| ReverseError::Expired)?)
                .map_err(|_error| ReverseError::Failed)?;
            offered = next;
        }
        check(&state, &binding, &self.0.admission)?;
        let window = operation_window(&state)?;
        let source = state
            .sources
            .get_mut(&file_id)
            .ok_or(ReverseError::Failed)?;
        tokio::time::timeout(window, source.post_check())
            .await
            .map_err(|_error| ReverseError::Expired)?
            .map_err(|_error| ReverseError::Failed)?;
        check(&state, &binding, &self.0.admission)?;
        let terminal = verifier
            .finish(now)
            .map_err(|_error| ReverseError::Failed)?;
        let window = operation_window(&state)?;
        tokio::time::timeout(
            window,
            chunks.send(ReverseFrame::Complete(terminal.clone())),
        )
        .await
        .map_err(|_error| ReverseError::Expired)?
        .map_err(|_error| ReverseError::Failed)?;
        check(&state, &binding, &self.0.admission)?;
        let window = operation_window(&state)?;
        tokio::time::timeout(window, chunks.close(vox::Metadata::default()))
            .await
            .map_err(|_error| ReverseError::Expired)?
            .map_err(|_error| ReverseError::Failed)?;
        check(&state, &binding, &self.0.admission)?;
        state.completed.insert(file_id);
        drop(state);
        guard.finish()?;
        Ok(terminal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::reverse_wire::ReverseWireClient;
    #[cfg(not(windows))]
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
    use std::collections::VecDeque;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    struct SyntheticSource {
        id: String,
        chunks: VecDeque<Vec<u8>>,
        fail_post: bool,
    }

    impl sealed::Sealed for SyntheticSource {}
    impl QualifiedReverseSource for SyntheticSource {
        fn id(&self) -> &str {
            &self.id
        }
        async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
            Ok(self.chunks.pop_front())
        }
        async fn post_check(&mut self) -> Result<()> {
            ensure!(!self.fail_post, "synthetic source changed");
            Ok(())
        }
    }

    fn fixture(
        fail_post: bool,
        client_pin: [u8; 32],
        server_pin: [u8; 32],
    ) -> (ReverseServer<SyntheticSource>, ReverseBinding, String) {
        let body_hash = format!("{:x}", Sha256::digest(b"hello"));
        let expiry = now().unwrap() + 60;
        let manifest = format!(
            r#"{{"aggregate_bytes":5,"expires_unix":{expiry},"file_count":1,"files":[{{"id":"one","name":"fixture.bin","sha256":"{body_hash}","size":5}}],"transaction_id":"{ID}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(manifest.as_bytes()));
        let binding = ReverseBinding {
            protocol: REVERSE_PROTOCOL.into(),
            transaction_id: ID.into(),
            manifest_sha256: digest.clone(),
        };
        let source = SyntheticSource {
            id: "one".into(),
            chunks: [b"he".to_vec(), b"llo".to_vec()].into(),
            fail_post,
        };
        let server = ReverseServer::new_qualified(
            manifest.as_bytes(),
            &digest,
            ID,
            REVERSE_PROTOCOL,
            vec![source],
            client_pin,
            server_pin,
        )
        .unwrap();
        (server, binding, manifest)
    }

    #[cfg(windows)]
    #[test]
    fn owned_server_uses_the_original_transaction_revocation() {
        let (_unused, binding, manifest) = fixture(false, [1; 32], [2; 32]);
        let control = SupervisorRevoker::new();
        let source = || SyntheticSource { id: "one".into(), chunks: VecDeque::new(), fail_post: false };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let server = ReverseServer::new_qualified_owned(manifest.as_bytes(), &binding.manifest_sha256,
            ID, REVERSE_PROTOCOL, vec![source()], [1; 32], [2; 32], &control, deadline, None).unwrap();
        assert!(server.synthetic_try_admit());
        let (_guard, server_control) = server.supervisor_resources();
        assert!(control.same_transaction(&server_control));
        server_control.revoke();
        assert!(control.externally_stopped());
        assert!(!server.synthetic_try_admit());
        assert!(ReverseServer::new_qualified_owned(manifest.as_bytes(), &binding.manifest_sha256,
            ID, REVERSE_PROTOCOL, vec![source()], [1; 32], [2; 32], &control, deadline, None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn service_stop_preserves_failed_or_interrupted_request() {
        let state = AtomicU8::new(0);
        let first = RequestGuard::acquire(&state).unwrap();
        assert!(RequestGuard::acquire(&state).is_err());
        drop(first);
        stop_admission(&state);
        assert_eq!(state.load(Ordering::Acquire), 2);

        let active = AtomicU8::new(0);
        let request = RequestGuard::acquire(&active).unwrap();
        stop_admission(&active);
        assert!(request.finish().is_err());
        assert_eq!(active.load(Ordering::Acquire), 2);
    }

    #[cfg(windows)]
    #[test]
    fn service_rejects_request_before_authorization_start() {
        let (server, binding, _) = fixture(false, [1; 32], [2; 32]);
        let mut state = server.state.try_lock().unwrap();
        state.authorization_not_before = Some(4102444800);
        let request = RequestGuard::acquire(&server.admission).unwrap();
        assert!(matches!(check(&state, &binding, &server.admission), Err(ReverseError::Expired)));
        drop(request);
    }

    #[cfg(windows)]
    #[test]
    fn source_completion_requires_exact_set_clean_stop_and_unlocked_state() {
        let (server, _, _) = fixture(false, [1; 32], [2; 32]);
        let mut state = server.state.try_lock().unwrap();
        stop_admission(&server.admission);
        assert!(!locally_verified_sources(&server.state, &server.admission, &server.external_stop));
        state.completed.insert("one".into());
        assert!(!locally_verified_sources(&server.state, &server.admission, &server.external_stop));
        drop(state);
        assert!(locally_verified_sources(&server.state, &server.admission, &server.external_stop));
        server.external_stop.store(true, Ordering::SeqCst);
        assert!(!locally_verified_sources(&server.state, &server.admission, &server.external_stop));

        let (active, _, _) = fixture(false, [1; 32], [2; 32]);
        active.state.try_lock().unwrap().completed.insert("one".into());
        let request = RequestGuard::acquire(&active.admission).unwrap();
        stop_admission(&active.admission);
        assert!(!locally_verified_sources(&active.state, &active.admission, &active.external_stop));
        drop(request);
    }

    fn endpoints() -> (ClientEndpoint, ServerEndpoint, [u8; 32], [u8; 32]) {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        fn issue(
            issuer: &Issuer<'static, KeyPair>,
            names: Vec<String>,
            usage: ExtendedKeyUsagePurpose,
        ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
            let mut params = CertificateParams::new(names).unwrap();
            params.extended_key_usages.push(usage);
            params.key_usages.push(KeyUsagePurpose::DigitalSignature);
            let key = KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, issuer).unwrap();
            (
                cert.der().clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
        }
        let (server_cert, server_key) = issue(
            &issuer,
            vec!["100.64.0.1".into()],
            ExtendedKeyUsagePurpose::ServerAuth,
        );
        let (client_cert, client_key) =
            issue(&issuer, Vec::new(), ExtendedKeyUsagePurpose::ClientAuth);
        let server_pin = Sha256::digest(server_cert.as_ref()).into();
        let client_pin = Sha256::digest(client_cert.as_ref()).into();
        let client = ClientEndpoint::new(
            vec![ca_cert.der().clone()],
            vec![client_cert.clone()],
            client_key,
            ServerName::try_from("100.64.0.1".to_owned()).unwrap(),
            server_pin,
        )
        .unwrap();
        let server = ServerEndpoint::new(
            vec![ca_cert.der().clone()],
            vec![server_cert],
            server_key,
            client_pin,
        )
        .unwrap();
        (client, server, client_pin, server_pin)
    }

    async fn exchange(
        fail_post: bool,
    ) -> (
        Vec<u8>,
        bool,
        std::result::Result<ReverseTerminal, vox::VoxError<ReverseError>>,
    ) {
        exchange_with_overrun(fail_post, false, false).await
    }

    async fn exchange_with_overrun(
        fail_post: bool,
        overrun: bool,
        first_chunk: bool,
    ) -> (
        Vec<u8>,
        bool,
        std::result::Result<ReverseTerminal, vox::VoxError<ReverseError>>,
    ) {
        let (client_tls, server_tls, client_pin, server_pin) = endpoints();
        let (service, binding, _) = fixture(fail_post, client_pin, server_pin);
        if overrun {
            let mut state = service.state.lock().await;
            state.sources.get_mut("one").unwrap().chunks = if first_chunk {
                [b"helloextra".to_vec()].into()
            } else {
                [b"hello".to_vec(), b"extra".to_vec()].into()
            };
        }
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_io, server_io) =
            tokio::join!(client_tls.connect(left), server_tls.accept(right));
        #[cfg(windows)]
        let server_attach =
            service.attach_authenticated(server_io.unwrap(), ReverseTransportPermit::synthetic());
        #[cfg(not(windows))]
        let server_attach = vox_transport::establish_server(
            server_io.unwrap(),
            ReverseWireDispatcher::new(AuthenticatedService(service)),
        );
        let (client_vox, server_vox) = tokio::join!(
            vox_transport::establish_client(client_io.unwrap()),
            server_attach
        );
        let client_vox = client_vox.unwrap();
        let _server_vox = server_vox.unwrap();
        let lane: ReverseWireClient = client_vox.open_lane().await.unwrap();
        lane.begin(binding.clone()).await.unwrap();
        let (tx, mut rx) = vox::channel::<ReverseFrame>();
        let request = lane.download(binding, "one".into(), tx);
        let read = async move {
            let mut bytes = Vec::new();
            let mut completed = false;
            while let Ok(Some(chunk)) = rx.recv().await {
                let data = chunk.map(|frame| match frame {
                    ReverseFrame::Data(data) => data,
                    ReverseFrame::Complete(_) => {
                        completed = true;
                        Vec::new()
                    }
                });
                bytes.extend_from_slice(data.get());
            }
            (bytes, completed)
        };
        let (result, (bytes, completed)) = tokio::join!(request, read);
        (bytes, completed, result)
    }

    #[tokio::test]
    async fn approved_size_blocks_extra_bytes_before_send() {
        let (bytes, completed, terminal) =
            tokio::time::timeout(Duration::from_secs(10), exchange_with_overrun(false, true, false))
                .await
                .unwrap();
        assert_eq!(bytes, b"hello");
        assert!(!completed);
        assert!(terminal.is_err());
    }

    #[tokio::test]
    async fn approved_size_blocks_oversized_first_chunk_before_send() {
        let (bytes, completed, terminal) =
            tokio::time::timeout(Duration::from_secs(10), exchange_with_overrun(false, true, true))
                .await
                .unwrap();
        assert!(bytes.is_empty());
        assert!(!completed);
        assert!(terminal.is_err());
    }

    #[tokio::test]
    async fn synthetic_pinned_tls_returns_terminal_only_after_clean_stream() {
        let (bytes, completed, terminal) =
            tokio::time::timeout(Duration::from_secs(10), exchange(false))
                .await
                .unwrap();
        assert_eq!(bytes, b"hello");
        assert!(completed);
        assert_eq!(terminal.unwrap().file_id, "one");
    }

    #[tokio::test]
    async fn synthetic_source_post_check_failure_returns_no_terminal() {
        let (bytes, completed, terminal) =
            tokio::time::timeout(Duration::from_secs(10), exchange(true))
                .await
                .unwrap();
        assert_eq!(bytes, b"hello");
        assert!(!completed);
        assert!(terminal.is_err());
    }

    async fn exchange_with_client(fail_post: bool) -> Result<Vec<u8>> {
        use crate::transfer::reverse_client::receive_verified;
        let (client_tls, server_tls, client_pin, server_pin) = endpoints();
        let (service, binding, manifest) = fixture(fail_post, client_pin, server_pin);
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_io, server_io) =
            tokio::join!(client_tls.connect(left), server_tls.accept(right));
        #[cfg(windows)]
        let server_attach =
            service.attach_authenticated(server_io?, ReverseTransportPermit::synthetic());
        #[cfg(not(windows))]
        let server_attach = vox_transport::establish_server(
            server_io?,
            ReverseWireDispatcher::new(AuthenticatedService(service)),
        );
        let (client_vox, server_vox) =
            tokio::join!(vox_transport::establish_client(client_io?), server_attach);
        let client_vox = client_vox?;
        let _server_vox = server_vox?;
        let received = receive_verified(
            &client_vox,
            manifest.as_bytes(),
            &binding.manifest_sha256,
            ID,
            REVERSE_PROTOCOL,
            vec![("one".into(), Vec::new())],
            (),
        )
        .await?;
        Ok(received.outputs.into_iter().next().unwrap().1)
    }

    #[tokio::test]
    async fn actual_reverse_client_and_server_interoperate_without_artificial_delay() {
        let bytes = tokio::time::timeout(Duration::from_secs(10), exchange_with_client(false))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes, b"hello");
        let failed = tokio::time::timeout(Duration::from_secs(10), exchange_with_client(true))
            .await
            .unwrap();
        assert!(failed.is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn attachment_rejects_wrong_approved_pins_and_second_connection() {
        let (client_tls, server_tls, client_pin, _server_pin) = endpoints();
        let (wrong, _, _) = fixture(false, client_pin, [0; 32]);
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_io, server_io) =
            tokio::join!(client_tls.connect(left), server_tls.accept(right));
        let _client_io = client_io.unwrap();
        assert!(
            wrong
                .attach_authenticated(server_io.unwrap(), ReverseTransportPermit::synthetic())
                .await
                .is_err()
        );

        let (client_tls, server_tls, client_pin, server_pin) = endpoints();
        let (server, _, _) = fixture(false, client_pin, server_pin);
        let admission = Arc::clone(&server.admission);
        let second = server.clone();
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_io, server_io) =
            tokio::join!(client_tls.connect(left), server_tls.accept(right));
        let (client_vox, server_vox) = tokio::join!(
            vox_transport::establish_client(client_io.unwrap()),
            server.attach_authenticated(server_io.unwrap(), ReverseTransportPermit::synthetic())
        );
        let _connections = (client_vox.unwrap(), server_vox.unwrap());
        let (other_client, other_server, _, _) = endpoints();
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_io, server_io) =
            tokio::join!(other_client.connect(left), other_server.accept(right));
        let _client_io = client_io.unwrap();
        assert!(
            second
                .attach_authenticated(server_io.unwrap(), ReverseTransportPermit::synthetic())
                .await
                .is_err()
        );
        assert_eq!(admission.load(Ordering::Acquire), 3);
    }

    #[test]
    fn overlap_or_cancel_permanently_poison_request_admission() {
        let state = AtomicU8::new(0);
        let first = RequestGuard::acquire(&state).unwrap();
        assert!(RequestGuard::acquire(&state).is_err());
        assert!(first.finish().is_err());
        assert!(RequestGuard::acquire(&state).is_err());
        let cancelled = AtomicU8::new(0);
        drop(RequestGuard::acquire(&cancelled).unwrap());
        assert!(RequestGuard::acquire(&cancelled).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn stopped_admission_cannot_be_reopened_by_active_guard() {
        let admission = Arc::new(AtomicU8::new(0));
        let active = RequestGuard::acquire(&admission).unwrap();
        let stop = StopOnDrop(Arc::clone(&admission));
        stop.stop();
        assert!(active.finish().is_err());
        assert_eq!(admission.load(Ordering::Acquire), 3);
        assert!(RequestGuard::acquire(&admission).is_err());
        assert_eq!(admission.load(Ordering::Acquire), 3);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cancelled_attachment_retains_source_state_until_process_exit() {
        let (client_tls, server_tls, client_pin, server_pin) = endpoints();
        let (server, binding, _) = fixture(false, client_pin, server_pin);
        let service = AuthenticatedService(server.clone());
        let admission = Arc::clone(&server.admission);
        let retained = Arc::clone(&server.state);
        let weak = Arc::downgrade(&retained);
        let attached = Arc::clone(&server.attached);
        let locked = retained.lock().await;
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_io, server_io) =
            tokio::join!(client_tls.connect(left), server_tls.accept(right));
        let _client_io = client_io.unwrap();
        let task = tokio::spawn(
            server.attach_authenticated(server_io.unwrap(), ReverseTransportPermit::synthetic()),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while !attached.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.is_err());
        assert_eq!(admission.load(Ordering::Acquire), 3);
        assert!(service.begin(binding).await.is_err());
        drop(service);
        drop(locked);
        drop(retained);
        assert!(
            weak.upgrade().is_some(),
            "cancelled attachment released its source state"
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn cancelled_serving_before_bind_revokes_request_admission() {
        let (_client, tls, client_pin, server_pin) = endpoints();
        let (server, binding, _) = fixture(false, client_pin, server_pin);
        let service = AuthenticatedService(server.clone());
        let retained = Arc::clone(&server.state);
        let started = Arc::clone(&server.listen_started);
        let admission = Arc::clone(&server.admission);
        let locked = retained.lock().await;
        let target = crate::transfer::proxy::LocalDirectTarget::new("100.64.0.1:1234".parse().unwrap(), server_pin, client_pin).unwrap();
        let task = tokio::spawn(async move {
            server.serve_once_inner(&target, &tls, ReversePreRuntimeProof::synthetic(), ReverseTransportPermit::synthetic(), None, None).await
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !started.load(Ordering::Acquire) { tokio::task::yield_now().await; }
        }).await.unwrap();
        task.abort();
        assert!(task.await.is_err());
        assert_eq!(admission.load(Ordering::Acquire), 3);
        drop(locked);
        assert!(service.begin(binding).await.is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn revoked_before_bind_stops_at_phase_boundary_without_socket() {
        let (_client, tls, client_pin, server_pin) = endpoints();
        let (server, _binding, _) = fixture(false, client_pin, server_pin);
        let (_guard, revoker) = server.supervisor_resources();
        let target = crate::transfer::proxy::LocalDirectTarget::new("100.64.0.1:1234".parse().unwrap(), server_pin, client_pin).unwrap();
        let (started, observed) = tokio::sync::oneshot::channel();
        let (resume, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            server.serve_once_inner(&target, &tls, ReversePreRuntimeProof::synthetic(), ReverseTransportPermit::synthetic(), None, Some((started, wait))).await
        });
        tokio::time::timeout(Duration::from_secs(3), observed).await.unwrap().unwrap();
        revoker.revoke();
        resume.send(()).unwrap();
        let error = task.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("reverse server stopped"));
    }

    #[cfg(windows)]
    struct PausingSource {
        started: Option<tokio::sync::oneshot::Sender<()>>,
        resume: Option<tokio::sync::oneshot::Receiver<()>>,
        post_checked: Arc<AtomicBool>,
    }

    #[cfg(windows)]
    impl sealed::Sealed for PausingSource {}
    #[cfg(windows)]
    impl QualifiedReverseSource for PausingSource {
        fn id(&self) -> &str { "one" }
        async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
            self.started.take().ok_or_else(|| eyre::eyre!("source already read"))?.send(()).map_err(|_error| eyre::eyre!("test waiter gone"))?;
            self.resume.take().ok_or_else(|| eyre::eyre!("source resume missing"))?.await?;
            Ok(Some(b"hello".to_vec()))
        }
        async fn post_check(&mut self) -> Result<()> {
            self.post_checked.store(true, Ordering::Release);
            Ok(())
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn stopped_during_pending_read_suppresses_data_and_terminal() {
        let (client_tls, server_tls, client_pin, server_pin) = endpoints();
        let (_unused, binding, manifest) = fixture(false, client_pin, server_pin);
        let (started, observed) = tokio::sync::oneshot::channel();
        let (resume, wait) = tokio::sync::oneshot::channel();
        let post_checked = Arc::new(AtomicBool::new(false));
        let source = PausingSource { started: Some(started), resume: Some(wait), post_checked: Arc::clone(&post_checked) };
        let server = ReverseServer::new_qualified(manifest.as_bytes(), &binding.manifest_sha256, ID, REVERSE_PROTOCOL,
            vec![source], client_pin, server_pin).unwrap();
        let admission = Arc::clone(&server.admission);
        let (left, right) = tokio::io::duplex(128 * 1024);
        let (client_io, server_io) = tokio::join!(client_tls.connect(left), server_tls.accept(right));
        let (client_vox, server_vox) = tokio::join!(vox_transport::establish_client(client_io.unwrap()),
            server.attach_authenticated(server_io.unwrap(), ReverseTransportPermit::synthetic()));
        let client_vox = client_vox.unwrap();
        let _server_vox = server_vox.unwrap();
        let lane: ReverseWireClient = client_vox.open_lane().await.unwrap();
        lane.begin(binding.clone()).await.unwrap();
        let (tx, mut rx) = vox::channel::<ReverseFrame>();
        let task = tokio::spawn(async move { lane.download(binding, "one".into(), tx).await });
        tokio::time::timeout(Duration::from_secs(3), observed).await.unwrap().unwrap();
        let stop = StopOnDrop(Arc::clone(&admission));
        stop.stop();
        resume.send(()).unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(3), task).await.unwrap().unwrap().is_err());
        let frame = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await;
        assert!(!matches!(frame, Ok(Ok(Some(_)))), "stopped reader emitted a frame");
        assert!(!post_checked.load(Ordering::Acquire));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn pre_runtime_preflight_rejects_entered_runtime() {
        assert!(ReversePreRuntimeProof::install_before_runtime().is_err());
    }

    #[cfg(windows)]
    #[test]
    fn reverse_pre_runtime_proof_child() {
        if std::env::var_os("TEAMY_TEST_REVERSE_PREFLIGHT_CHILD").is_none() {
            return;
        }
        let _proof = ReversePreRuntimeProof::install_before_runtime().unwrap();
        assert!(super::super::windows_process_limit::is_current_process_limited());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async { assert!(tokio::runtime::Handle::try_current().is_ok()); });
    }

    #[cfg(windows)]
    #[test]
    fn reverse_pre_runtime_proof_installs_job_in_child() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "transfer::reverse_server::tests::reverse_pre_runtime_proof_child", "--nocapture"])
            .env("TEAMY_TEST_REVERSE_PREFLIGHT_CHILD", "1")
            .output()
            .unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn listener_closes_before_handshake_and_cancel_retains_source() {
        let (_client_tls, tls, client_pin, server_pin) = endpoints();
        let (service, _, _) = fixture(false, client_pin, server_pin);
        let weak = Arc::downgrade(&service.state);
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(address) = reservation.local_addr().unwrap() else { panic!("expected IPv4") };
        drop(reservation);
        let target = crate::transfer::proxy::LocalDirectTarget::synthetic_loopback(address, server_pin, client_pin).unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            service.serve_once_inner(&target, &tls, ReversePreRuntimeProof::synthetic(), ReverseTransportPermit::synthetic(), Some(accepted_tx), None).await
        });
        let first = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(socket) = tokio::net::TcpStream::connect(address).await { break socket; }
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), accepted_rx).await.unwrap().unwrap();
        assert!(tokio::net::TcpStream::connect(address).await.is_err(), "listener accepted a second connection during handshake");
        task.abort();
        assert!(task.await.is_err());
        drop(first);
        assert!(weak.upgrade().is_some(), "cancelled handshake released approved sources");
    }
}
