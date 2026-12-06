//! Non-serving inspection of an already-open Windows source handle.
//!
//! These checks are building blocks only. They do not open or qualify path
//! ancestry, establish an immutable snapshot, exclude pre-existing writable
//! mappings, qualify ACLs, or authorize a listener. A server constructor is
//! present but cannot be called in production without a qualification token;
//! that token has no production constructor until independent guarantees are
//! established and reviewed.

use super::manifest::ApprovedFile;
use super::manifest::ApprovedManifest;
use super::manifest::MAX_MANIFEST_BYTES;
use super::manifest::parse_approved_manifest;
use super::manifest::valid_component;
use super::verified_stream::FileVerifier;
use super::verified_stream::MAX_CHUNK_BYTES;
#[cfg(test)]
use super::windows_acl::create_private_file;
use super::windows_acl::create_private_file_checked;
use super::windows_acl::ensure_not_impersonating;
use super::windows_acl::open_checked_child_without_delete_share;
use super::windows_acl::process_user_sid;
use super::windows_acl::verify_directory_acl;
use super::windows_acl::verify_private_file_acl;
use super::windows_lock::ExclusiveFile;
use super::windows_lock::FileIdentity;
use super::windows_lock::directory_identity;
use super::windows_lock::regular_file_identity;
use super::windows_lock::verify_ntfs_directory;
use super::windows_streams::verify_file_streams;
use eyre::Result;
use eyre::ensure;
use facet::Facet;
use sha2::Digest;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::time::Duration;
use std::time::Instant;
use std::time::SystemTime;
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows::Wdk::Storage::FileSystem::FILE_OPEN;
use windows::Wdk::Storage::FileSystem::FILE_OPEN_REPARSE_POINT;
use windows::Wdk::Storage::FileSystem::FILE_SYNCHRONOUS_IO_NONALERT;
use windows::Wdk::Storage::FileSystem::NtCreateFile;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Foundation::OBJ_CASE_INSENSITIVE;
use windows::Win32::Foundation::STATUS_PENDING;
use windows::Win32::Foundation::UNICODE_STRING;
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::FILE_READ_DATA;
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows::Win32::Storage::FileSystem::READ_CONTROL;
use windows::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows::Win32::System::IO::IO_STATUS_BLOCK;

#[derive(Clone, Facet)]
#[facet(deny_unknown_fields)]
struct SourceMapEntry {
    id: String,
    components: Vec<String>,
    snapshot_name: String,
}

#[derive(Facet)]
#[facet(deny_unknown_fields)]
struct SourceMapInput {
    version: u32,
    transaction_id: String,
    manifest_sha256: String,
    sources: Vec<SourceMapEntry>,
}

/// An approved source map retained with its original file handle. This is not
/// a serving permit: its caller must establish protected approval provenance,
/// root/map ancestry, process isolation, sharing, and blocking-I/O ownership.
pub struct InspectedSourceMap {
    file: File,
    identity: FileIdentity,
    modified: SystemTime,
    size: u64,
    digest: String,
    manifest: ApprovedManifest,
    manifest_bytes: Vec<u8>,
    manifest_digest: String,
    entries: Vec<SourceMapEntry>,
}

impl std::fmt::Debug for InspectedSourceMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectedSourceMap").finish_non_exhaustive()
    }
}

fn source_map_bytes_checked(
    file: &mut File,
    check: &dyn Fn() -> Result<()>,
) -> Result<(FileIdentity, SystemTime, Vec<u8>)> {
    check()?;
    let identity = regular_file_identity(file)?;
    check()?;
    verify_private_file_acl(file)?;
    check()?;
    let metadata = file.metadata()?;
    let size = metadata.len();
    ensure!(
        size > 0 && size <= u64::try_from(MAX_MANIFEST_BYTES)?,
        "invalid source map size"
    );
    let modified = metadata.modified()?;
    check()?;
    verify_file_streams(file, identity, size)?;
    check()?;
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; MAX_CHUNK_BYTES];
    loop {
        check()?;
        let count = file.read(&mut buffer)?;
        check()?;
        if count == 0 {
            break;
        }
        ensure!(
            bytes
                .len()
                .checked_add(count)
                .is_some_and(|n| n <= MAX_MANIFEST_BYTES),
            "source map changed while reading"
        );
        bytes.extend_from_slice(&buffer[..count]);
    }
    ensure!(
        bytes.len() <= MAX_MANIFEST_BYTES && u64::try_from(bytes.len())? == size,
        "source map changed while reading"
    );
    let after = file.metadata()?;
    check()?;
    ensure!(
        regular_file_identity(file)? == identity
            && after.len() == size
            && after.modified()? == modified,
        "source map changed while reading"
    );
    verify_private_file_acl(file)?;
    check()?;
    verify_file_streams(file, identity, size)?;
    check()?;
    file.seek(SeekFrom::Start(0))?;
    check()?;
    Ok((identity, modified, bytes))
}

impl InspectedSourceMap {
    /// Inspect an already-open map against independently supplied local
    /// approvals. The map handle and its parent must already be independently
    /// protected and retained; this method does not qualify their ancestry or
    /// prove that another process cannot modify them. The map uses the exact
    /// compact field order of `SourceMapInput` and `SourceMapEntry`; this local
    /// format is not a claim of RFC 8785 canonical JSON.
    ///
    /// # Errors
    /// Rejects invalid approvals, map identity, ACLs, streams, contents, names,
    /// digest, expiry, duplicate or missing IDs, and I/O failures.
    pub fn inspect(
        file: File,
        manifest_bytes: &[u8],
        manifest_digest: &str,
        transaction_id: &str,
        map_digest: &str,
    ) -> Result<Self> {
        Self::inspect_checked(
            file,
            manifest_bytes,
            manifest_digest,
            transaction_id,
            map_digest,
            &|| Ok(()),
        )
    }

    fn inspect_checked(
        mut file: File,
        manifest_bytes: &[u8],
        manifest_digest: &str,
        transaction_id: &str,
        map_digest: &str,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        check()?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        let manifest =
            parse_approved_manifest(manifest_bytes, manifest_digest, transaction_id, now)?;
        ensure!(
            map_digest.len() == 64
                && map_digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid source map digest"
        );
        let (identity, modified, bytes) = source_map_bytes_checked(&mut file, check)?;
        ensure!(
            format!("{:x}", Sha256::digest(&bytes)) == map_digest,
            "source map digest mismatch"
        );
        let input: SourceMapInput =
            facet_json::from_slice(&bytes).map_err(|_error| eyre::eyre!("invalid source map"))?;
        ensure!(
            facet_json::to_string(&input)?.as_bytes() == bytes,
            "source map does not match fixed serialization"
        );
        ensure!(
            input.version == 1
                && input.transaction_id == transaction_id
                && input.manifest_sha256 == manifest_digest
                && input.sources.len() == manifest.files().len(),
            "source map approval mismatch"
        );
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for entry in &input.sources {
            ensure!(
                manifest.files().any(|approved| approved.id() == entry.id) && ids.insert(&entry.id),
                "source map approval mismatch"
            );
            ensure!(
                !entry.components.is_empty()
                    && entry.components.len() <= 64
                    && entry.components.iter().all(|part| valid_component(part)),
                "invalid source components"
            );
            ensure!(
                valid_component(&entry.snapshot_name)
                    && names.insert(entry.snapshot_name.to_ascii_lowercase()),
                "invalid snapshot name"
            );
        }
        let mut result = Self {
            file,
            identity,
            modified,
            size: u64::try_from(bytes.len())?,
            digest: map_digest.to_owned(),
            manifest,
            manifest_bytes: manifest_bytes.to_vec(),
            manifest_digest: manifest_digest.to_owned(),
            entries: input.sources,
        };
        result.recheck_checked(check)?;
        Ok(result)
    }

    /// Recheck the retained map identity, bytes, ACL and approval expiry.
    ///
    /// # Errors
    /// Rejects expired, changed, inaccessible or corrupt map inputs.
    pub fn recheck(&mut self) -> Result<()> {
        self.recheck_with_clock_and_check(
            || {
                Ok(SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs())
            },
            &|| Ok(()),
        )
    }

    #[cfg(test)]
    fn recheck_with_clock(&mut self, mut clock: impl FnMut() -> Result<u64>) -> Result<()> {
        self.recheck_with_clock_and_check(&mut clock, &|| Ok(()))
    }

    fn recheck_checked(&mut self, check: &dyn Fn() -> Result<()>) -> Result<()> {
        self.recheck_with_clock_and_check(
            || {
                Ok(SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs())
            },
            check,
        )
    }

    fn recheck_with_clock_and_check(
        &mut self,
        mut clock: impl FnMut() -> Result<u64>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        check()?;
        let now = clock()?;
        ensure!(
            now < self.manifest.expires_unix(),
            "source approval expired"
        );
        let (identity, modified, bytes) = source_map_bytes_checked(&mut self.file, check)?;
        ensure!(
            identity == self.identity
                && modified == self.modified
                && u64::try_from(bytes.len())? == self.size
                && format!("{:x}", Sha256::digest(&bytes)) == self.digest,
            "source map changed"
        );
        let now = clock()?;
        ensure!(
            now < self.manifest.expires_unix(),
            "source approval expired"
        );
        check()
    }

    /// Bind this retained map to inspected source handles. The source root and
    /// ancestry require independent qualification; no listener is authorized.
    ///
    /// # Errors
    /// Rejects changed map inputs or unsafe/mismatched source files.
    pub fn inspect_sources(
        self,
        root: &File,
        expected_root: FileIdentity,
    ) -> Result<BoundSourcePreparation> {
        self.inspect_sources_checked(root, expected_root, &[], &|| Ok(()))
    }

    fn inspect_sources_checked(
        mut self,
        root: &File,
        expected_root: FileIdentity,
        prefix: &[String],
        check: &dyn Fn() -> Result<()>,
    ) -> Result<BoundSourcePreparation> {
        self.recheck_checked(check)?;
        let selections = self
            .entries
            .iter()
            .map(|entry| LocalSourceSelection {
                id: entry.id.clone(),
                components: prefix.iter().chain(&entry.components).cloned().collect(),
            })
            .collect();
        let sources = InspectedSourceSet::inspect_checked(
            root,
            expected_root,
            &self.manifest,
            selections,
            check,
        )?;
        self.recheck_checked(check)?;
        Ok(BoundSourcePreparation { map: self, sources })
    }
}

/// Retains the approved map and inspected original source handles together.
pub struct BoundSourcePreparation {
    map: InspectedSourceMap,
    sources: InspectedSourceSet,
}

impl std::fmt::Debug for BoundSourcePreparation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundSourcePreparation")
            .finish_non_exhaustive()
    }
}

impl BoundSourcePreparation {
    /// Capture the complete mapped set. This still grants no serving authority.
    ///
    /// # Errors
    /// Rejects changed map inputs or failed capture and verification.
    pub fn capture_all(
        self,
        parent: &File,
        expected_parent: FileIdentity,
    ) -> Result<BoundSnapshotPreparation> {
        self.capture_all_checked(parent, expected_parent, &|| Ok(()))
    }

    fn capture_all_checked(
        mut self,
        parent: &File,
        expected_parent: FileIdentity,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<BoundSnapshotPreparation> {
        check()?;
        self.map.recheck_checked(check)?;
        check()?;
        let names = self
            .map
            .entries
            .iter()
            .map(|entry| (entry.id.clone(), entry.snapshot_name.clone()))
            .collect();
        let snapshots = self
            .sources
            .capture_all_checked(parent, expected_parent, names, check)?;
        check()?;
        self.map.recheck_checked(check)?;
        check()?;
        Ok(BoundSnapshotPreparation {
            map: self.map,
            snapshots,
        })
    }
}

/// A captured set with its caller-owned transaction guard and retained parent.
/// It is not a serving permit and does not establish isolation or ancestry.
pub struct CapturedBoundSnapshots<G> {
    identity: std::sync::Arc<()>,
    prepared: BoundSnapshotPreparation,
    parent: File,
    parent_identity: FileIdentity,
    guard: G,
    preflight: super::reverse_server::ReversePreRuntimeProof,
}

impl<G> std::fmt::Debug for CapturedBoundSnapshots<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapturedBoundSnapshots")
            .finish_non_exhaustive()
    }
}

impl<G> CapturedBoundSnapshots<G> {
    /// A captured set still requires independent platform qualification.
    ///
    /// # Errors
    /// Always reports that serving qualification is unavailable.
    pub fn require_serving_qualification(&self) -> Result<()> {
        eyre::bail!("Windows snapshot serving qualification unavailable")
    }

    /// Recheck while retaining the original process proof, parent and guard.
    ///
    /// # Errors
    /// Rejects invalid budgets, timeout, expiry or changed inputs.
    pub async fn recheck_owned(
        self,
        gate: super::blocking_io::BlockingIoGate,
        budget: Duration,
    ) -> Result<Self>
    where
        G: Send + 'static,
    {
        let retained = (
            self.identity,
            self.parent,
            self.parent_identity,
            self.guard,
            self.preflight,
        );
        let checked = recheck_bound_snapshots(self.prepared, retained, gate, budget).await?;
        let (identity, parent, parent_identity, guard, preflight) = checked.guard;
        Ok(Self {
            identity,
            prepared: checked.prepared,
            parent,
            parent_identity,
            guard,
            preflight,
        })
    }
}

/// Bound to one captured set and its retained bootstrap. It is not transferable
/// to another snapshot set, even when the file contents match.
pub(crate) struct SourceQualification(SourceQualificationBinding);

enum SourceQualificationBinding {
    Exact {
        captured: std::sync::Arc<()>,
        bootstrap: std::sync::Arc<BootstrapGuard>,
        trust: std::sync::Arc<ApprovedSourceTrust>,
        snapshots: BTreeMap<String, FileIdentity>,
        manifest_files: Vec<(String, String, u64, String)>,
        aggregate_bytes: u64,
    },
    #[cfg(test)]
    Synthetic,
}

impl SourceQualification {
    #[cfg(test)]
    fn synthetic() -> Self {
        Self(SourceQualificationBinding::Synthetic)
    }

    fn validate<G>(
        &self,
        captured: &CapturedBoundSnapshots<G>,
        owner: Option<&OwnedPhase>,
    ) -> Result<()> {
        match &self.0 {
            SourceQualificationBinding::Exact {
                captured: identity,
                bootstrap,
                ..
            } => {
                ensure!(
                    std::sync::Arc::ptr_eq(identity, &captured.identity),
                    "source qualification belongs to another captured set"
                );
                let owner = owner.ok_or_else(|| eyre::eyre!("source owner unavailable"))?;
                ensure!(
                    owner.control.same_transaction(&bootstrap.control),
                    "source owner identity mismatch"
                );
                owner.check()
            }
            #[cfg(test)]
            SourceQualificationBinding::Synthetic => Ok(()),
        }
    }

    pub(crate) fn validate_snapshot(
        &self,
        id: &str,
        manifest: &ApprovedManifest,
        snapshot: &InspectedPrivateSnapshot,
    ) -> Result<()> {
        match &self.0 {
            SourceQualificationBinding::Exact {
                bootstrap,
                snapshots,
                manifest_files,
                aggregate_bytes,
                ..
            } => {
                ensure!(
                    manifest.transaction_id() == bootstrap.spec.transaction_id
                        && manifest.expires_unix() == bootstrap.spec.expires_unix
                        && manifest.aggregate_bytes() == *aggregate_bytes
                        && manifest.files().len() == manifest_files.len()
                        && manifest.files().zip(manifest_files.iter()).all(
                            |(entry, (approved_id, name, size, hash))| approved_id == entry.id()
                                && name == entry.name()
                                && *size == entry.size()
                                && hash == entry.sha256()
                        )
                        && snapshot.id == id
                        && snapshots.get(id) == Some(&snapshot.snapshot.identity()),
                    "snapshot does not match source qualification"
                );
                let approved = manifest
                    .files()
                    .find(|entry| entry.id() == id)
                    .ok_or_else(|| eyre::eyre!("snapshot is not approved"))?;
                ensure!(
                    snapshot.size == approved.size() && snapshot.sha256 == approved.sha256(),
                    "snapshot approval changed"
                );
                Ok(())
            }
            #[cfg(test)]
            SourceQualificationBinding::Synthetic => Ok(()),
        }
    }

    fn verify_evidence(
        &self,
        bootstrap: Option<&std::sync::Arc<BootstrapGuard>>,
        trust: Option<&std::sync::Arc<ApprovedSourceTrust>>,
    ) -> Result<()> {
        match &self.0 {
            SourceQualificationBinding::Exact {
                bootstrap: expected,
                trust: expected_trust,
                ..
            } => {
                ensure!(
                    bootstrap.is_some_and(|actual| std::sync::Arc::ptr_eq(actual, expected))
                        && trust
                            .is_some_and(|actual| std::sync::Arc::ptr_eq(actual, expected_trust)),
                    "snapshot protection does not match qualification"
                );
                Ok(())
            }
            #[cfg(test)]
            SourceQualificationBinding::Synthetic => Ok(()),
        }
    }

    pub(crate) fn authorization_not_before(&self) -> Result<Option<u64>> {
        match &self.0 {
            SourceQualificationBinding::Exact { trust, .. } => {
                let record = trust
                    .record
                    .as_ref()
                    .ok_or_else(|| eyre::eyre!("protected authorization unavailable"))?;
                Ok(Some(record.record().not_before_unix))
            }
            #[cfg(test)]
            SourceQualificationBinding::Synthetic => Ok(None),
        }
    }
}

/// Shared owner state carried into each blocking phase. This is lifetime and
/// cancellation evidence only, never a source or transport qualification.
#[derive(Clone)]
pub(crate) struct OwnedPhase {
    pub(crate) control: super::reverse_server::SupervisorRevoker,
    guard: std::sync::Arc<OwnerRetention>,
}

struct OwnerRetention {
    _anchor: File,
    _anchor_identity: FileIdentity,
    _config_components: Vec<String>,
    _config_name: String,
    _config_sha256: String,
    _approval: SourceInspectionApproval,
    deadline: Instant,
    expires_unix: u64,
    authorization_not_before: std::sync::Arc<std::sync::atomic::AtomicU64>,
    retained: std::sync::Mutex<Vec<std::sync::Arc<dyn Send + Sync>>>,
}

impl OwnedPhase {
    #[cfg(test)]
    pub(crate) fn new(
        input: &EvidenceInspectionInput,
        approval: &SourceInspectionApproval,
    ) -> Result<Self> {
        Self::with_inherited_control(
            input,
            approval,
            super::reverse_server::SupervisorRevoker::new(),
            None,
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        )
    }

    fn with_inherited_control(
        input: &EvidenceInspectionInput,
        approval: &SourceInspectionApproval,
        control: super::reverse_server::SupervisorRevoker,
        original_deadline: Option<Instant>,
        expected_expiry: Option<u64>,
        authorization_not_before: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<Self> {
        control.ensure_active()?;
        ensure!(
            approval.manifest_bytes.len() <= MAX_MANIFEST_BYTES
                && approval.manifest_sha256.len() == 64
                && approval.transaction_id.len() == 32
                && input.config_sha256.len() == 64
                && input.config_components.len() <= 64
                && input
                    .config_components
                    .iter()
                    .all(|name| valid_component(name))
                && valid_component(&input.config_name),
            "invalid owner input bounds"
        );
        let now_mono = Instant::now();
        let now_wall = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
        let manifest = parse_approved_manifest(
            &approval.manifest_bytes,
            &approval.manifest_sha256,
            &approval.transaction_id,
            now_wall.as_secs(),
        )?;
        let expires_unix = manifest.expires_unix();
        ensure!(
            expected_expiry.is_none_or(|expected| expected == expires_unix),
            "approved expiry mismatch"
        );
        let wall_remaining = Duration::from_secs(expires_unix)
            .checked_sub(now_wall)
            .ok_or_else(|| eyre::eyre!("source approval expired"))?;
        let deadline = now_mono
            .checked_add(Duration::from_mins(15).min(wall_remaining))
            .ok_or_else(|| eyre::eyre!("transaction deadline overflow"))?;
        let deadline = original_deadline.map_or(deadline, |original| original.min(deadline));
        ensure!(Instant::now() < deadline, "reverse transaction expired");
        let phase = Self {
            control,
            guard: std::sync::Arc::new(OwnerRetention {
                _anchor: input.anchor.try_clone()?,
                _anchor_identity: input.anchor_identity,
                _config_components: input.config_components.clone(),
                _config_name: input.config_name.clone(),
                _config_sha256: input.config_sha256.clone(),
                _approval: approval.clone(),
                deadline,
                expires_unix,
                authorization_not_before,
                retained: std::sync::Mutex::new(Vec::new()),
            }),
        };
        phase.check()?;
        Ok(phase)
    }

    pub(crate) fn supervisor_guard(&self) -> std::sync::Arc<dyn Send + Sync> {
        std::sync::Arc::clone(&self.guard) as std::sync::Arc<dyn Send + Sync>
    }

    fn retain(&self, guard: std::sync::Arc<dyn Send + Sync>) -> Result<()> {
        self.check()?;
        self.guard
            .retained
            .lock()
            .map_err(|_error| eyre::eyre!("transaction retention unavailable"))?
            .push(guard);
        self.check()
    }

    fn check(&self) -> Result<()> {
        self.control.ensure_active()?;
        self.check_time()
    }

    fn check_time(&self) -> Result<()> {
        ensure!(
            Instant::now() < self.guard.deadline,
            "reverse transaction expired"
        );
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        ensure!(
            now < self.guard.expires_unix
                && now
                    >= self
                        .guard
                        .authorization_not_before
                        .load(std::sync::atomic::Ordering::Acquire),
            "source approval is outside its validity window"
        );
        Ok(())
    }

    fn clamp_budget(&self, budget: Duration) -> Result<Duration> {
        self.check()?;
        let remaining = self
            .guard
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| eyre::eyre!("reverse transaction expired"))?;
        let wall = Duration::from_secs(self.guard.expires_unix)
            .checked_sub(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?)
            .ok_or_else(|| eyre::eyre!("source approval expired"))?;
        let result = budget.min(remaining).min(wall);
        ensure!(!result.is_zero(), "reverse transaction expired");
        Ok(result)
    }

    async fn within_deadline<T>(&self, future: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::pin!(future);
        loop {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(self.guard.deadline)) => {
                    self.control.revoke();
                    eyre::bail!("reverse transaction expired");
                }
                result = &mut future => {
                    self.control.ensure_completion_allowed()?;
                    if let Err(error) = self.check_time() {
                        self.control.revoke();
                        return Err(error);
                    }
                    if result.is_err() { self.control.revoke(); }
                    return result;
                }
                () = tokio::time::sleep(Duration::from_millis(250)) => {
                    if let Err(error) = self.control.ensure_monitorable().and_then(|()| self.check_time()) {
                        self.control.revoke();
                        return Err(error);
                    }
                }
            }
        }
    }
}

/// Retained, independently approved configuration, ancestry and process
/// evidence. A real implementation must recheck those objects and bind the
/// manifest and TLS pins to the approved transaction. The concrete retained
/// implementation remains evidence only; no production qualification
/// capability is currently supplied.
pub(crate) struct SourceEvidenceBinding<'a> {
    manifest: &'a [u8],
    digest: &'a str,
    client_pin: &'a [u8; 32],
    server_pin: &'a [u8; 32],
    target: &'a super::proxy::LocalDirectTarget,
    map_digest: &'a str,
    map_identity: FileIdentity,
    snapshot_parent: FileIdentity,
}

mod source_evidence_sealed {
    pub trait Sealed {}
}

pub(crate) trait SourcePlatformEvidence:
    source_evidence_sealed::Sealed + Send + 'static
{
    fn verify_qualification(&self, qualification: &SourceQualification) -> Result<()> {
        qualification.verify_evidence(None, None)
    }

    fn recheck(
        &mut self,
        binding: &SourceEvidenceBinding<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()>;

    fn server_endpoint(
        &mut self,
        _check: &dyn Fn() -> Result<()>,
    ) -> Result<super::tls::ServerEndpoint> {
        eyre::bail!("retained TLS inputs unavailable")
    }
}

// These private local inputs are never transmitted or included in Debug output.
#[derive(Facet)]
#[facet(deny_unknown_fields)]
struct EvidenceFileSpec {
    name: String,
    sha256: String,
}

#[derive(Facet)]
#[facet(deny_unknown_fields)]
struct SourcePolicyFile {
    version: u32,
    protocol: String,
    direction: String,
    transaction_id: String,
    manifest_sha256: String,
    client_pin: String,
    server_pin: String,
    target: String,
    source_components: Vec<String>,
    snapshot_components: Vec<String>,
    process_user_sid_sha256: String,
    map: EvidenceFileSpec,
    server_certificate: EvidenceFileSpec,
    client_trust_root: EvidenceFileSpec,
    server_key: EvidenceFileSpec,
}

/// A caller-selected anchor and fixed private configuration identity. These
/// inputs describe objects; they do not supply or imply user authorization.
pub(crate) struct EvidenceInspectionInput {
    pub(crate) anchor: File,
    pub(crate) anchor_identity: FileIdentity,
    pub(crate) config_components: Vec<String>,
    pub(crate) config_name: String,
    pub(crate) config_sha256: String,
}

struct EvidenceDirectoryChain {
    directories: Vec<File>,
    identities: Vec<FileIdentity>,
    names: Vec<String>,
}

impl EvidenceDirectoryChain {
    fn walk(
        root: File,
        expected: FileIdentity,
        names: &[String],
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        ensure!(
            names.len() <= 64 && names.iter().all(|name| valid_component(name)),
            "invalid evidence ancestry"
        );
        check()?;
        ensure!(
            verify_ntfs_directory(&root)? == expected,
            "evidence anchor changed"
        );
        verify_directory_acl(&root, &process_user_sid()?, false)?;
        let mut chain = Self {
            directories: vec![root],
            identities: vec![expected],
            names: Vec::new(),
        };
        for name in names {
            check()?;
            let parent = chain
                .directories
                .last()
                .ok_or_else(|| eyre::eyre!("evidence parent missing"))?;
            let parent_id = *chain
                .identities
                .last()
                .ok_or_else(|| eyre::eyre!("evidence identity missing"))?;
            let child = open_checked_child_without_delete_share(parent, parent_id, name, false)?;
            check()?;
            chain.identities.push(verify_ntfs_directory(&child)?);
            chain.directories.push(child);
            chain.names.push(name.clone());
        }
        chain.recheck(check)?;
        Ok(chain)
    }

    fn leaf(&self) -> Result<(&File, FileIdentity)> {
        Ok((
            self.directories
                .last()
                .ok_or_else(|| eyre::eyre!("evidence parent missing"))?,
            *self
                .identities
                .last()
                .ok_or_else(|| eyre::eyre!("evidence identity missing"))?,
        ))
    }

    fn recheck(&self, check: &dyn Fn() -> Result<()>) -> Result<()> {
        let user = process_user_sid()?;
        for (file, identity) in self.directories.iter().zip(&self.identities) {
            check()?;
            ensure!(
                verify_ntfs_directory(file)? == *identity,
                "evidence directory changed"
            );
            verify_directory_acl(file, &user, false)?;
        }
        for (index, name) in self.names.iter().enumerate() {
            check()?;
            let child = open_checked_child_without_delete_share(
                &self.directories[index],
                self.identities[index],
                name,
                false,
            )?;
            check()?;
            ensure!(
                directory_identity(&child)? == self.identities[index + 1],
                "evidence edge changed"
            );
        }
        check()
    }
}

struct EvidenceFile {
    file: File,
    name: String,
    identity: FileIdentity,
    modified: SystemTime,
    size: usize,
    digest: String,
}

impl EvidenceFile {
    fn open(
        chain: &EvidenceDirectoryChain,
        name: &str,
        digest: &str,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<(Self, Vec<u8>)> {
        ensure!(
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid evidence digest"
        );
        let (parent, identity) = chain.leaf()?;
        check()?;
        let mut file = open_source_leaf(parent, identity, name)?;
        check()?;
        let (file_id, modified, bytes) = source_map_bytes_checked(&mut file, check)?;
        ensure!(
            format!("{:x}", Sha256::digest(&bytes)) == digest,
            "evidence digest mismatch"
        );
        let result = Self {
            file,
            name: name.to_owned(),
            identity: file_id,
            modified,
            size: bytes.len(),
            digest: digest.to_owned(),
        };
        result.recheck_name(chain, check)?;
        Ok((result, bytes))
    }

    fn recheck_name(
        &self,
        chain: &EvidenceDirectoryChain,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        let (parent, id) = chain.leaf()?;
        check()?;
        let reopened = open_source_leaf(parent, id, &self.name)?;
        check()?;
        ensure!(
            regular_file_identity(&reopened)? == self.identity,
            "evidence file edge changed"
        );
        Ok(())
    }

    fn recheck(
        &mut self,
        chain: &EvidenceDirectoryChain,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Vec<u8>> {
        self.recheck_name(chain, check)?;
        let (identity, modified, bytes) = source_map_bytes_checked(&mut self.file, check)?;
        ensure!(
            identity == self.identity
                && modified == self.modified
                && bytes.len() == self.size
                && format!("{:x}", Sha256::digest(&bytes)) == self.digest,
            "evidence file changed"
        );
        self.recheck_name(chain, check)?;
        Ok(bytes)
    }
}

/// Concrete held evidence; it is not a source qualification or user consent.
/// The caller must independently protect the anchor and all ancestors above it,
/// process memory, existing mappings, token, handles and approval provenance.
pub(crate) struct RetainedSourceEvidence {
    // Retained strongly through source/connection quarantine until transport
    // settlement is qualified; this is bounded to the one-shot transaction.
    bootstrap: Option<std::sync::Arc<BootstrapGuard>>,
    trust: Option<std::sync::Arc<ApprovedSourceTrust>>,
    config_chain: EvidenceDirectoryChain,
    source_chain: Option<EvidenceDirectoryChain>,
    snapshot_chain: EvidenceDirectoryChain,
    config: EvidenceFile,
    map: EvidenceFile,
    server_certificate: EvidenceFile,
    client_trust_root: EvidenceFile,
    server_key: EvidenceFile,
    policy: SourcePolicyFile,
}

fn parse_evidence_pin(value: &str) -> Result<[u8; 32]> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid evidence pin"
    );
    let mut result = [0_u8; 32];
    for (index, slot) in result.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    Ok(result)
}

impl RetainedSourceEvidence {
    #[expect(
        clippy::too_many_lines,
        reason = "retain the approved evidence set while opening inputs"
    )]
    fn inspect(
        input: EvidenceInspectionInput,
        check: &dyn Fn() -> Result<()>,
        after_config: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let snapshot_root = input.anchor.try_clone()?;
        let source_root = input.anchor.try_clone()?;
        let config_chain = EvidenceDirectoryChain::walk(
            input.anchor,
            input.anchor_identity,
            &input.config_components,
            check,
        )?;
        let (config, bytes) = EvidenceFile::open(
            &config_chain,
            &input.config_name,
            &input.config_sha256,
            check,
        )?;
        after_config()?;
        check()?;
        let policy: SourcePolicyFile = facet_json::from_slice(&bytes)
            .map_err(|_error| eyre::eyre!("invalid source policy"))?;
        ensure!(
            facet_json::to_string(&policy)?.as_bytes() == bytes,
            "source policy must use fixed serialization"
        );
        ensure!(
            policy.version == 1
                && policy.protocol == super::reverse_session::REVERSE_PROTOCOL
                && policy.direction == "windows-to-linux",
            "source policy version or direction mismatch"
        );
        ensure!(
            policy.source_components.len() <= 64
                && policy
                    .source_components
                    .iter()
                    .all(|part| valid_component(part))
                && policy.snapshot_components.len() <= 64
                && policy
                    .snapshot_components
                    .iter()
                    .all(|part| valid_component(part)),
            "invalid snapshot ancestry"
        );
        ensure!(
            format!("{:x}", Sha256::digest(process_user_sid()?)) == policy.process_user_sid_sha256,
            "process user does not match approval"
        );
        let names = [
            &input.config_name,
            &policy.map.name,
            &policy.server_certificate.name,
            &policy.client_trust_root.name,
            &policy.server_key.name,
        ];
        let unique: BTreeSet<String> = names.iter().map(|name| name.to_ascii_lowercase()).collect();
        ensure!(
            names.iter().all(|name| valid_component(name)) && unique.len() == names.len(),
            "duplicate or invalid evidence file"
        );
        let snapshot_chain = EvidenceDirectoryChain::walk(
            snapshot_root,
            input.anchor_identity,
            &policy.snapshot_components,
            check,
        )?;
        let source_chain = EvidenceDirectoryChain::walk(
            source_root,
            input.anchor_identity,
            &policy.source_components,
            check,
        )?;
        let (map, _) =
            EvidenceFile::open(&config_chain, &policy.map.name, &policy.map.sha256, check)?;
        let (server_certificate, _) = EvidenceFile::open(
            &config_chain,
            &policy.server_certificate.name,
            &policy.server_certificate.sha256,
            check,
        )?;
        let (client_trust_root, _) = EvidenceFile::open(
            &config_chain,
            &policy.client_trust_root.name,
            &policy.client_trust_root.sha256,
            check,
        )?;
        let (server_key, _) = EvidenceFile::open(
            &config_chain,
            &policy.server_key.name,
            &policy.server_key.sha256,
            check,
        )?;
        ensure!(
            policy.server_certificate.sha256 == policy.server_pin,
            "server certificate pin mismatch"
        );
        let _target = super::proxy::LocalDirectTarget::new(
            policy.target.parse()?,
            parse_evidence_pin(&policy.server_pin)?,
            parse_evidence_pin(&policy.client_pin)?,
        )?;
        check()?;
        Ok(Self {
            bootstrap: None,
            trust: None,
            config_chain,
            source_chain: Some(source_chain),
            snapshot_chain,
            config,
            map,
            server_certificate,
            client_trust_root,
            server_key,
            policy,
        })
    }
}

impl source_evidence_sealed::Sealed for RetainedSourceEvidence {}

impl SourcePlatformEvidence for RetainedSourceEvidence {
    fn verify_qualification(&self, qualification: &SourceQualification) -> Result<()> {
        qualification.verify_evidence(self.bootstrap.as_ref(), self.trust.as_ref())
    }

    fn recheck(
        &mut self,
        binding: &SourceEvidenceBinding<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        check()?;
        if let Some(bootstrap) = &self.bootstrap {
            let trust = self
                .trust
                .as_ref()
                .ok_or_else(|| eyre::eyre!("source trust unavailable"))?;
            trust.matches_spec(&bootstrap.spec)?;
            if let Some(record) = &trust.record {
                bootstrap.matches_authorization(record)?;
                super::windows_authorization::verify_policy(
                    record.record(),
                    &super::windows_authorization::PolicyBinding {
                        protocol: &self.policy.protocol,
                        direction: &self.policy.direction,
                        transaction_id: &self.policy.transaction_id,
                        manifest_sha256: &self.policy.manifest_sha256,
                        process_user_sid_sha256: &self.policy.process_user_sid_sha256,
                        target: &self.policy.target,
                        client_pin: &self.policy.client_pin,
                        server_pin: &self.policy.server_pin,
                        source_components: &self.policy.source_components,
                        snapshot_components: &self.policy.snapshot_components,
                        source_map_name: &self.policy.map.name,
                        source_map_sha256: &self.policy.map.sha256,
                        server_certificate_name: &self.policy.server_certificate.name,
                        server_certificate_sha256: &self.policy.server_certificate.sha256,
                        client_root_name: &self.policy.client_trust_root.name,
                        client_root_sha256: &self.policy.client_trust_root.sha256,
                        server_key_name: &self.policy.server_key.name,
                        server_key_sha256: &self.policy.server_key.sha256,
                    },
                )?;
            } else {
                #[cfg(not(test))]
                eyre::bail!("protected authorization record unavailable");
            }
            bootstrap.recheck_retained(check)?;
        }
        self.config_chain.recheck(check)?;
        if let Some(source_chain) = &self.source_chain {
            source_chain.recheck(check)?;
        }
        self.snapshot_chain.recheck(check)?;
        ensure!(
            format!("{:x}", Sha256::digest(process_user_sid()?))
                == self.policy.process_user_sid_sha256,
            "process user changed"
        );
        ensure!(
            self.snapshot_chain.leaf()?.1 == binding.snapshot_parent,
            "snapshot parent approval mismatch"
        );
        ensure!(
            self.map.identity == binding.map_identity && self.map.digest == binding.map_digest,
            "source map approval mismatch"
        );
        ensure!(
            self.policy.manifest_sha256 == binding.digest
                && format!("{:x}", Sha256::digest(binding.manifest)) == binding.digest,
            "manifest approval mismatch"
        );
        let approved_manifest = parse_approved_manifest(
            binding.manifest,
            binding.digest,
            &self.policy.transaction_id,
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs(),
        )?;
        ensure!(
            approved_manifest.transaction_id() == self.policy.transaction_id,
            "transaction mismatch"
        );
        let target = super::proxy::LocalDirectTarget::new(
            self.policy.target.parse()?,
            parse_evidence_pin(&self.policy.server_pin)?,
            parse_evidence_pin(&self.policy.client_pin)?,
        )?;
        ensure!(
            target == *binding.target
                && parse_evidence_pin(&self.policy.server_pin)? == *binding.server_pin
                && parse_evidence_pin(&self.policy.client_pin)? == *binding.client_pin,
            "endpoint approval mismatch"
        );
        self.config.recheck(&self.config_chain, check)?;
        self.map.recheck(&self.config_chain, check)?;
        self.server_certificate.recheck(&self.config_chain, check)?;
        self.client_trust_root.recheck(&self.config_chain, check)?;
        self.server_key.recheck(&self.config_chain, check)?;
        self.config_chain.recheck(check)?;
        if let Some(source_chain) = &self.source_chain {
            source_chain.recheck(check)?;
        }
        self.snapshot_chain.recheck(check)?;
        check()
    }

    fn server_endpoint(
        &mut self,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<super::tls::ServerEndpoint> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        self.config_chain.recheck(check)?;
        self.config.recheck(&self.config_chain, check)?;
        let certificate = self.server_certificate.recheck(&self.config_chain, check)?;
        let root = self.client_trust_root.recheck(&self.config_chain, check)?;
        let key = self.server_key.recheck(&self.config_chain, check)?;
        check()?;
        let endpoint = super::tls::ServerEndpoint::new(
            vec![CertificateDer::from(root)],
            vec![CertificateDer::from(certificate)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            parse_evidence_pin(&self.policy.client_pin)?,
        )?;
        let target = super::proxy::LocalDirectTarget::new(
            self.policy.target.parse()?,
            parse_evidence_pin(&self.policy.server_pin)?,
            parse_evidence_pin(&self.policy.client_pin)?,
        )?;
        target.check_server(target.bind_address(), &endpoint)?;
        self.config.recheck(&self.config_chain, check)?;
        self.config_chain.recheck(check)?;
        check()?;
        Ok(endpoint)
    }
}

/// Inspect protected local inputs on an owned, bounded worker. The retained
/// anchor is an independently selected starting point, not proof of its own
/// namespace ancestry or an authorization to serve.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "source qualification remains closed")
)]
pub(crate) async fn inspect_source_evidence(
    input: EvidenceInspectionInput,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
) -> Result<RetainedSourceEvidence> {
    inspect_source_evidence_inner(input, gate, budget, None, || Ok(())).await
}

/// Independent locally approved manifest values. These are inputs to
/// inspection, not a source-qualification or serving capability.
#[derive(Clone)]
pub(crate) struct SourceInspectionApproval {
    pub(crate) manifest_bytes: Vec<u8>,
    pub(crate) manifest_sha256: String,
    pub(crate) transaction_id: String,
}

/// Bounded, independently selected bootstrap inputs. The manifest is a
/// private file under the approved configuration ancestry, not a free-form
/// path or network location.
pub(crate) struct BootstrapSpec {
    pub(crate) anchor: std::path::PathBuf,
    pub(crate) root_identity: FileIdentity,
    pub(crate) anchor_identity: FileIdentity,
    pub(crate) config_components: Vec<String>,
    pub(crate) config_name: String,
    pub(crate) config_sha256: String,
    pub(crate) manifest_name: String,
    pub(crate) manifest_sha256: String,
    pub(crate) transaction_id: String,
    pub(crate) expires_unix: u64,
}

/// A transaction-specific acceptance of the reviewed local trust boundary.
/// No production constructor or approval provider currently exists. The CLI
/// acknowledgement is not such a grant.
pub(crate) struct ApprovedSourceTrust {
    root_identity: FileIdentity,
    anchor_identity: FileIdentity,
    config_sha256: String,
    manifest_sha256: String,
    transaction_id: String,
    expires_unix: u64,
    protocol: String,
    direction: String,
    record: Option<std::sync::Arc<super::windows_authorization::VerifiedAuthorizationRecord>>,
}

impl ApprovedSourceTrust {
    pub(crate) fn matches_spec(&self, spec: &BootstrapSpec) -> Result<()> {
        ensure!(
            self.root_identity == spec.root_identity
                && self.anchor_identity == spec.anchor_identity
                && self.config_sha256 == spec.config_sha256
                && self.manifest_sha256 == spec.manifest_sha256
                && self.transaction_id == spec.transaction_id
                && self.expires_unix == spec.expires_unix
                && self.protocol == super::reverse_session::REVERSE_PROTOCOL
                && self.direction == "windows-to-linux",
            "source trust approval does not match transaction"
        );
        Ok(())
    }
}

struct BootstrapRetained {
    _anchor_chain: EvidenceDirectoryChain,
    config_chain: EvidenceDirectoryChain,
    _manifest: EvidenceFile,
    authorization: Option<RetainedAuthorization>,
    phase: Option<std::sync::Arc<dyn Send + Sync>>,
}

struct RetainedAuthorization {
    file: EvidenceFile,
    launcher: std::sync::Arc<super::windows_authorization::ProtectedLauncherApproval>,
    record: std::sync::Arc<super::windows_authorization::VerifiedAuthorizationRecord>,
    claim_ancestry: EvidenceDirectoryChain,
    claim: ExclusiveFile,
}

/// Installed into the persistent owner before the first path operation.
pub(crate) struct BootstrapGuard {
    spec: BootstrapSpec,
    root: std::path::PathBuf,
    anchor_components: Vec<String>,
    pub(crate) control: super::reverse_server::SupervisorRevoker,
    deadline: Instant,
    authorization_not_before: std::sync::Arc<std::sync::atomic::AtomicU64>,
    retained: std::sync::Mutex<Option<BootstrapRetained>>,
}

impl BootstrapGuard {
    pub(crate) fn new(spec: BootstrapSpec) -> Result<std::sync::Arc<Self>> {
        use std::path::{Component, Prefix};
        let hex = |v: &str, n| {
            v.len() == n
                && v.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        ensure!(
            spec.anchor.as_os_str().len() <= 32768
                && spec.config_components.len() <= 64
                && spec.config_components.iter().all(|v| valid_component(v))
                && valid_component(&spec.config_name)
                && valid_component(&spec.manifest_name)
                && hex(&spec.config_sha256, 64)
                && hex(&spec.manifest_sha256, 64)
                && hex(&spec.transaction_id, 32),
            "invalid bootstrap inputs"
        );
        let mut parts = spec.anchor.components();
        let drive = match parts.next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(drive) => drive,
                _ => eyre::bail!("anchor must use a local drive path"),
            },
            _ => eyre::bail!("anchor must use an absolute drive path"),
        };
        ensure!(
            matches!(parts.next(), Some(Component::RootDir)),
            "anchor must be absolute"
        );
        let mut anchor_components = Vec::new();
        for part in parts {
            let Component::Normal(name) = part else {
                eyre::bail!("invalid anchor component")
            };
            let name = name
                .to_str()
                .ok_or_else(|| eyre::eyre!("invalid anchor component"))?;
            ensure!(
                valid_component(name) && anchor_components.len() < 64,
                "invalid anchor component"
            );
            anchor_components.push(name.to_owned());
        }
        let root =
            std::path::PathBuf::from(format!("{}:\\", char::from(drive.to_ascii_uppercase())));
        let now_mono = Instant::now();
        let now_wall = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
        let remaining = Duration::from_secs(spec.expires_unix)
            .checked_sub(now_wall)
            .ok_or_else(|| eyre::eyre!("approval expired"))?;
        ensure!(
            !remaining.is_zero() && spec.expires_unix < (1_u64 << 53),
            "invalid approval expiry"
        );
        let deadline = now_mono
            .checked_add(Duration::from_mins(15).min(remaining))
            .ok_or_else(|| eyre::eyre!("bootstrap deadline overflow"))?;
        Ok(std::sync::Arc::new(Self {
            spec,
            root,
            anchor_components,
            control: super::reverse_server::SupervisorRevoker::new(),
            deadline,
            authorization_not_before: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            retained: std::sync::Mutex::new(None),
        }))
    }

    pub(crate) fn supervisor_guard(self: &std::sync::Arc<Self>) -> std::sync::Arc<dyn Send + Sync> {
        std::sync::Arc::clone(self) as std::sync::Arc<dyn Send + Sync>
    }

    fn check(&self) -> Result<()> {
        self.control.ensure_active()?;
        self.check_time()
    }

    fn check_time(&self) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        ensure!(
            Instant::now() < self.deadline
                && now < self.spec.expires_unix
                && now
                    >= self
                        .authorization_not_before
                        .load(std::sync::atomic::Ordering::Acquire),
            "bootstrap expired"
        );
        Ok(())
    }

    fn recheck_retained(&self, check: &dyn Fn() -> Result<()>) -> Result<()> {
        self.control.ensure_monitorable()?;
        self.check_time()?;
        let mut retained = self
            .retained
            .lock()
            .map_err(|_error| eyre::eyre!("bootstrap retention unavailable"))?;
        let retained = retained
            .as_mut()
            .ok_or_else(|| eyre::eyre!("bootstrap evidence unavailable"))?;
        let BootstrapRetained {
            _anchor_chain: anchor,
            config_chain: config,
            _manifest: manifest,
            authorization,
            ..
        } = retained;
        anchor.recheck(check)?;
        config.recheck(check)?;
        manifest.recheck(config, check)?;
        if let Some(authorization) = authorization {
            authorization.record.check_time(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs(),
            )?;
            authorization.file.recheck(config, check)?;
            authorization.claim_ancestry.recheck(check)?;
            authorization.claim.verify()?;
            authorization.record.check_time(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs(),
            )?;
        }
        check()?;
        self.control.ensure_monitorable()?;
        self.check_time()
    }

    fn matches_authorization(
        &self,
        expected: &std::sync::Arc<super::windows_authorization::VerifiedAuthorizationRecord>,
    ) -> Result<()> {
        let retained = self
            .retained
            .lock()
            .map_err(|_error| eyre::eyre!("bootstrap retention unavailable"))?;
        let actual = retained
            .as_ref()
            .and_then(|item| item.authorization.as_ref())
            .map(|authorization| &authorization.record)
            .ok_or_else(|| eyre::eyre!("protected authorization unavailable"))?;
        ensure!(
            std::sync::Arc::ptr_eq(actual, expected),
            "authorization identity mismatch"
        );
        Ok(())
    }

    /// Called only from the owned blocking worker after bootstrap ancestry is
    /// retained. The launcher input has no production constructor today.
    fn load_local_authorization(
        &self,
        launcher: std::sync::Arc<super::windows_authorization::ProtectedLauncherApproval>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<std::sync::Arc<super::windows_authorization::VerifiedAuthorizationRecord>> {
        check()?;
        let mut retained = self
            .retained
            .lock()
            .map_err(|_error| eyre::eyre!("bootstrap retention unavailable"))?;
        let retained = retained
            .as_mut()
            .ok_or_else(|| eyre::eyre!("bootstrap evidence unavailable"))?;
        ensure!(
            retained.authorization.is_none(),
            "authorization already loaded"
        );
        let (file, bytes) = EvidenceFile::open(
            &retained.config_chain,
            launcher.record_name(),
            launcher.expected_digest(),
            check,
        )?;
        let drive = self
            .root
            .to_str()
            .and_then(|value| value.get(..1))
            .ok_or_else(|| eyre::eyre!("invalid bootstrap root"))?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        let record = super::windows_authorization::verify_record(
            &bytes,
            &launcher,
            &self.spec,
            drive,
            &self.anchor_components,
            now,
        )?;
        check()?;
        let record = std::sync::Arc::new(record);
        self.authorization_not_before.store(
            record.record().not_before_unix,
            std::sync::atomic::Ordering::Release,
        );
        let record_check = || -> Result<()> {
            check()?;
            record.check_time(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs(),
            )
        };
        let (config_dir, config_id) = retained.config_chain.leaf()?;
        record_check()?;
        let claim_root = config_dir.try_clone()?;
        record_check()?;
        let claim_ancestry = EvidenceDirectoryChain::walk(
            claim_root,
            config_id,
            &record.record().claim_directory_components,
            &record_check,
        )?;
        let (claim_parent, claim_parent_identity) = claim_ancestry.leaf()?;
        let claim = super::windows_authorization::create_local_claim(
            claim_parent,
            claim_parent_identity,
            &record,
            &launcher,
            &record_check,
        )?;
        record_check()?;
        retained.authorization = Some(RetainedAuthorization {
            file,
            launcher,
            record: std::sync::Arc::clone(&record),
            claim_ancestry,
            claim,
        });
        check()?;
        Ok(record)
    }

    fn trust_from_loaded_authorization(
        &self,
        record: std::sync::Arc<super::windows_authorization::VerifiedAuthorizationRecord>,
        launcher: &std::sync::Arc<super::windows_authorization::ProtectedLauncherApproval>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<std::sync::Arc<ApprovedSourceTrust>> {
        check()?;
        let retained = self
            .retained
            .lock()
            .map_err(|_error| eyre::eyre!("bootstrap retention unavailable"))?;
        let retained = retained
            .as_ref()
            .ok_or_else(|| eyre::eyre!("bootstrap evidence unavailable"))?;
        let authorization = retained
            .authorization
            .as_ref()
            .ok_or_else(|| eyre::eyre!("protected authorization unavailable"))?;
        ensure!(
            std::sync::Arc::ptr_eq(&authorization.record, &record)
                && std::sync::Arc::ptr_eq(&authorization.launcher, launcher),
            "authorization provenance mismatch"
        );
        record.check_time(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs(),
        )?;
        authorization.claim.verify()?;
        check()?;
        let grant = ApprovedSourceTrust {
            root_identity: self.spec.root_identity,
            anchor_identity: self.spec.anchor_identity,
            config_sha256: self.spec.config_sha256.clone(),
            manifest_sha256: self.spec.manifest_sha256.clone(),
            transaction_id: self.spec.transaction_id.clone(),
            expires_unix: self.spec.expires_unix,
            protocol: record.record().protocol.clone(),
            direction: record.record().direction.clone(),
            record: Some(record),
        };
        Ok(std::sync::Arc::new(grant))
    }

    pub(crate) async fn authorize_owned(
        self: &std::sync::Arc<Self>,
        launcher: std::sync::Arc<super::windows_authorization::ProtectedLauncherApproval>,
        owner: OwnedPhase,
        gate: super::blocking_io::BlockingIoGate,
        budget: Duration,
    ) -> Result<std::sync::Arc<ApprovedSourceTrust>> {
        ensure!(
            owner.control.same_transaction(&self.control),
            "authorization owner identity mismatch"
        );
        let budget = owner.clamp_budget(budget)?;
        let timer = owner.clone();
        let worker = std::sync::Arc::clone(self);
        let worker_gate = gate.clone();
        timer
            .within_deadline(gate.run(budget, move || {
                let check = || -> Result<()> {
                    ensure!(
                        owner.control.same_transaction(&worker.control),
                        "authorization owner identity mismatch"
                    );
                    owner.check()?;
                    worker_gate.ensure_active()?;
                    Ok(())
                };
                let record =
                    worker.load_local_authorization(std::sync::Arc::clone(&launcher), &check)?;
                worker.trust_from_loaded_authorization(record, &launcher, &check)
            }))
            .await
    }

    /// Once the supervisor-owned phase retains server state and that state
    /// retains this bootstrap, release the temporary reverse reference.
    fn finish_promotion(&self) -> Result<()> {
        self.check()?;
        let mut retained = self
            .retained
            .lock()
            .map_err(|_error| eyre::eyre!("bootstrap retention unavailable"))?;
        let retained = retained
            .as_mut()
            .ok_or_else(|| eyre::eyre!("bootstrap evidence unavailable"))?;
        ensure!(
            retained.phase.take().is_some(),
            "bootstrap phase already promoted"
        );
        self.check()
    }

    fn open_checked(
        &self,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<(
        EvidenceInspectionInput,
        SourceInspectionApproval,
        OwnedPhase,
    )> {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_WRITE,
            GetDriveTypeW,
        };
        check()?;
        let wide = self
            .root
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: the root string is NUL-terminated and lives through the query.
        let kind = unsafe { GetDriveTypeW(windows::core::PCWSTR(wide.as_ptr())) };
        ensure!(kind == 3, "bootstrap requires a fixed local drive");
        check()?;
        let root = std::fs::OpenOptions::new()
            .read(true)
            .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&self.root)?;
        check()?;
        let root_identity = verify_ntfs_directory(&root)?;
        ensure!(
            root_identity == self.spec.root_identity,
            "approved volume root identity mismatch"
        );
        let anchor_chain =
            EvidenceDirectoryChain::walk(root, root_identity, &self.anchor_components, check)?;
        let (anchor, anchor_identity) = anchor_chain.leaf()?;
        ensure!(
            anchor_identity == self.spec.anchor_identity,
            "approved anchor identity mismatch"
        );
        check()?;
        let config_chain = EvidenceDirectoryChain::walk(
            anchor.try_clone()?,
            anchor_identity,
            &self.spec.config_components,
            check,
        )?;
        let (manifest, manifest_bytes) = EvidenceFile::open(
            &config_chain,
            &self.spec.manifest_name,
            &self.spec.manifest_sha256,
            check,
        )?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        let approved = parse_approved_manifest(
            &manifest_bytes,
            &self.spec.manifest_sha256,
            &self.spec.transaction_id,
            now,
        )?;
        ensure!(
            approved.expires_unix() == self.spec.expires_unix,
            "approved expiry mismatch"
        );
        anchor_chain.recheck(check)?;
        config_chain.recheck(check)?;
        let input = EvidenceInspectionInput {
            anchor: anchor.try_clone()?,
            anchor_identity,
            config_components: self.spec.config_components.clone(),
            config_name: self.spec.config_name.clone(),
            config_sha256: self.spec.config_sha256.clone(),
        };
        let approval = SourceInspectionApproval {
            manifest_bytes,
            manifest_sha256: self.spec.manifest_sha256.clone(),
            transaction_id: self.spec.transaction_id.clone(),
        };
        check()?;
        let phase = OwnedPhase::with_inherited_control(
            &input,
            &approval,
            self.control.clone(),
            Some(self.deadline),
            Some(self.spec.expires_unix),
            std::sync::Arc::clone(&self.authorization_not_before),
        )?;
        check()?;
        let retained = BootstrapRetained {
            _anchor_chain: anchor_chain,
            config_chain,
            _manifest: manifest,
            authorization: None,
            phase: Some(phase.supervisor_guard()),
        };
        let mut slot = self
            .retained
            .lock()
            .map_err(|_error| eyre::eyre!("bootstrap retention unavailable"))?;
        ensure!(slot.is_none(), "bootstrap already consumed");
        *slot = Some(retained);
        check()?;
        Ok((input, approval, phase))
    }

    pub(crate) async fn open_owned(
        self: &std::sync::Arc<Self>,
        gate: super::blocking_io::BlockingIoGate,
        budget: Duration,
    ) -> Result<(
        EvidenceInspectionInput,
        SourceInspectionApproval,
        OwnedPhase,
    )> {
        self.open_owned_inner(gate, budget, |worker, check| worker.open_checked(check))
            .await
    }

    async fn open_owned_inner<F>(
        self: &std::sync::Arc<Self>,
        gate: super::blocking_io::BlockingIoGate,
        budget: Duration,
        action: F,
    ) -> Result<(
        EvidenceInspectionInput,
        SourceInspectionApproval,
        OwnedPhase,
    )>
    where
        F: FnOnce(
                &Self,
                &dyn Fn() -> Result<()>,
            ) -> Result<(
                EvidenceInspectionInput,
                SourceInspectionApproval,
                OwnedPhase,
            )> + Send
            + 'static,
    {
        self.check()?;
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| eyre::eyre!("bootstrap expired"))?;
        let worker = std::sync::Arc::clone(self);
        let worker_gate = gate.clone();
        let work = gate.run(budget.min(remaining), move || {
            let check = || {
                worker.check()?;
                worker_gate.ensure_active()
            };
            action(&worker, &check)
        });
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(self.deadline)) => { self.control.revoke(); eyre::bail!("bootstrap expired"); }
                result = &mut work => {
                    match result {
                        Ok(value) => match self.check() {
                            Ok(()) => return Ok(value),
                            Err(error) => { self.control.revoke(); return Err(error); }
                        },
                        Err(error) => { self.control.revoke(); return Err(error); }
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(250)) => { if let Err(error) = self.check() { self.control.revoke(); return Err(error); } }
            }
        }
    }
}

pub(crate) struct InspectedBoundSources {
    prepared: BoundSourcePreparation,
    parent: File,
    parent_identity: FileIdentity,
    evidence: RetainedSourceEvidence,
    preflight: super::reverse_server::ReversePreRuntimeProof,
}

impl InspectedBoundSources {
    /// Capture the inspected set while retaining the policy and process proof.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "source qualification remains closed")
    )]
    pub(crate) async fn capture(
        self,
        gate: super::blocking_io::BlockingIoGate,
        budget: Duration,
    ) -> Result<CapturedBoundSnapshots<RetainedSourceEvidence>> {
        let mut captured = capture_bound_snapshots(
            self.prepared,
            self.parent,
            self.parent_identity,
            self.evidence,
            self.preflight,
            gate,
            budget,
        )
        .await?;
        // The complete snapshot set has passed independent rereads. No pending
        // original I/O remains, so the original ancestry is no longer needed.
        drop(captured.guard.source_chain.take());
        Ok(captured)
    }
}

/// Inspect only the source root selected by the retained approved policy.
/// Owns the evidence and all handles while blocking work is in progress.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "source qualification remains closed")
)]
pub(crate) async fn inspect_selected_sources(
    evidence: RetainedSourceEvidence,
    approval: SourceInspectionApproval,
    preflight: super::reverse_server::ReversePreRuntimeProof,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
) -> Result<InspectedBoundSources> {
    inspect_selected_sources_inner(
        evidence,
        approval,
        preflight,
        gate,
        budget,
        None,
        || Ok(()),
        || Ok(()),
    )
    .await
}

#[expect(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "retain approved inputs throughout bounded source inspection"
)]
async fn inspect_selected_sources_inner(
    mut evidence: RetainedSourceEvidence,
    approval: SourceInspectionApproval,
    preflight: super::reverse_server::ReversePreRuntimeProof,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
    owner: Option<OwnedPhase>,
    after_map: impl FnOnce() -> Result<()> + Send + 'static,
    checkpoint_hook: impl Fn() -> Result<()> + Send + 'static,
) -> Result<InspectedBoundSources> {
    let budget = if let Some(owner) = &owner {
        owner.clamp_budget(budget)?
    } else {
        budget
    };
    ensure!(
        !budget.is_zero() && budget <= Duration::from_secs(30),
        "invalid source inspection budget"
    );
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| eyre::eyre!("source inspection deadline overflow"))?;
    let worker_gate = gate.clone();
    gate.run(budget, move || {
        ensure_not_impersonating()?;
        let manifest = parse_approved_manifest(
            &approval.manifest_bytes,
            &approval.manifest_sha256,
            &approval.transaction_id,
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs(),
        )?;
        let expires = manifest.expires_unix();
        let check = || -> Result<()> {
            if let Some(owner) = &owner {
                owner.check()?;
            }
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            ensure!(
                Instant::now() < deadline,
                "source inspection deadline expired"
            );
            ensure!(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs()
                    < expires,
                "source approval expired"
            );
            checkpoint_hook()?;
            if let Some(owner) = &owner {
                owner.check()?;
            }
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            ensure!(
                Instant::now() < deadline,
                "source inspection deadline expired"
            );
            ensure!(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs()
                    < expires,
                "source approval expired"
            );
            Ok(())
        };
        check()?;
        let target = super::proxy::LocalDirectTarget::new(
            evidence.policy.target.parse()?,
            parse_evidence_pin(&evidence.policy.server_pin)?,
            parse_evidence_pin(&evidence.policy.client_pin)?,
        )?;
        let client_pin = parse_evidence_pin(&evidence.policy.client_pin)?;
        let server_pin = parse_evidence_pin(&evidence.policy.server_pin)?;
        let map_digest = evidence.map.digest.clone();
        let map_identity = evidence.map.identity;
        let (snapshot_parent, parent_identity) = evidence.snapshot_chain.leaf()?;
        let parent = snapshot_parent.try_clone()?;
        let binding = SourceEvidenceBinding {
            manifest: &approval.manifest_bytes,
            digest: &approval.manifest_sha256,
            client_pin: &client_pin,
            server_pin: &server_pin,
            target: &target,
            map_digest: &map_digest,
            map_identity,
            snapshot_parent: parent_identity,
        };
        evidence.recheck(&binding, &check)?;
        let (map_parent, map_parent_id) = evidence.config_chain.leaf()?;
        check()?;
        let map_file = open_source_leaf(map_parent, map_parent_id, &evidence.policy.map.name)?;
        let map = InspectedSourceMap::inspect_checked(
            map_file,
            &approval.manifest_bytes,
            &approval.manifest_sha256,
            &approval.transaction_id,
            &map_digest,
            &check,
        )?;
        ensure!(
            map.identity == map_identity,
            "inspected map identity mismatch"
        );
        after_map()?;
        check()?;
        let source_chain = evidence
            .source_chain
            .as_ref()
            .ok_or_else(|| eyre::eyre!("source ancestry unavailable"))?;
        let anchor = source_chain
            .directories
            .first()
            .ok_or_else(|| eyre::eyre!("source anchor missing"))?;
        let anchor_identity = *source_chain
            .identities
            .first()
            .ok_or_else(|| eyre::eyre!("source anchor identity missing"))?;
        let prepared = map.inspect_sources_checked(
            anchor,
            anchor_identity,
            &evidence.policy.source_components,
            &check,
        )?;
        evidence.recheck(&binding, &check)?;
        check()?;
        Ok(InspectedBoundSources {
            prepared,
            parent,
            parent_identity,
            evidence,
            preflight,
        })
    })
    .await
}

async fn inspect_source_evidence_inner(
    input: EvidenceInspectionInput,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
    owner: Option<OwnedPhase>,
    after_config: impl FnOnce() -> Result<()> + Send + 'static,
) -> Result<RetainedSourceEvidence> {
    let budget = if let Some(owner) = &owner {
        owner.clamp_budget(budget)?
    } else {
        budget
    };
    ensure!(
        !budget.is_zero() && budget <= Duration::from_secs(30),
        "invalid evidence inspection budget"
    );
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| eyre::eyre!("evidence deadline overflow"))?;
    let worker_gate = gate.clone();
    gate.run(budget, move || {
        let check = || -> Result<()> {
            if let Some(owner) = &owner {
                owner.check()?;
            }
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            ensure!(Instant::now() < deadline, "evidence inspection timed out");
            Ok(())
        };
        let result = RetainedSourceEvidence::inspect(input, &check, after_config)?;
        check()?;
        Ok(result)
    })
    .await
}

struct SharedSourceEvidence<G> {
    map: InspectedSourceMap,
    parent: File,
    parent_identity: FileIdentity,
    guard: G,
    client_pin: [u8; 32],
    server_pin: [u8; 32],
    target: super::proxy::LocalDirectTarget,
    failed: bool,
}

pub(crate) struct SourceEvidenceHandle<G>(
    std::sync::Arc<std::sync::Mutex<SharedSourceEvidence<G>>>,
);

impl<G: SourcePlatformEvidence> SourceEvidenceHandle<G> {
    pub(crate) fn verify_qualification(&self, qualification: &SourceQualification) -> Result<()> {
        self.0
            .lock()
            .map_err(|_error| eyre::eyre!("source evidence unavailable"))?
            .guard
            .verify_qualification(qualification)
    }

    fn server_endpoint(
        &mut self,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<super::tls::ServerEndpoint> {
        let mut shared = self
            .0
            .lock()
            .map_err(|_error| eyre::eyre!("source evidence unavailable"))?;
        ensure!(!shared.failed, "source evidence requires inspection");
        shared.failed = true;
        check()?;
        let endpoint = shared.guard.server_endpoint(check)?;
        check()?;
        shared.failed = false;
        Ok(endpoint)
    }
}

impl<G: SourcePlatformEvidence> super::windows_snapshot_stream::SnapshotProtection
    for SourceEvidenceHandle<G>
{
    fn post_check(&mut self, check: &dyn Fn() -> Result<()>) -> Result<()> {
        let mut shared = self
            .0
            .lock()
            .map_err(|_error| eyre::eyre!("source evidence unavailable"))?;
        ensure!(!shared.failed, "source evidence requires inspection");
        shared.failed = true;
        check()?;
        #[cfg(not(test))]
        super::windows_process_limit::verify_current_process_limit()?;
        ensure!(
            verify_ntfs_directory(&shared.parent)? == shared.parent_identity,
            "snapshot parent changed"
        );
        verify_directory_acl(&shared.parent, &process_user_sid()?, false)?;
        shared.map.recheck_checked(check)?;
        let manifest = shared.map.manifest_bytes.clone();
        let digest = shared.map.manifest_digest.clone();
        let client_pin = shared.client_pin;
        let server_pin = shared.server_pin;
        let target = shared.target.clone();
        let map_digest = shared.map.digest.clone();
        let map_identity = shared.map.identity;
        let parent_identity = shared.parent_identity;
        let binding = SourceEvidenceBinding {
            manifest: &manifest,
            digest: &digest,
            client_pin: &client_pin,
            server_pin: &server_pin,
            target: &target,
            map_digest: &map_digest,
            map_identity,
            snapshot_parent: parent_identity,
        };
        shared.guard.recheck(&binding, check)?;
        shared.map.recheck_checked(check)?;
        check()?;
        shared.failed = false;
        Ok(())
    }
}

/// A server paired with the locally approved endpoint and early process proof.
/// It cannot be constructed for production until all qualification gates exist.
pub(crate) struct BoundReverseServer<G: SourcePlatformEvidence> {
    server: super::reverse_server::ReverseServer<
        super::windows_snapshot_stream::RetainedSnapshotStream<SourceEvidenceHandle<G>>,
    >,
    target: super::proxy::LocalDirectTarget,
    preflight: super::reverse_server::ReversePreRuntimeProof,
    evidence: SourceEvidenceHandle<G>,
    expires: u64,
    owner: Option<OwnedPhase>,
}

impl<G: SourcePlatformEvidence> BoundReverseServer<G> {
    /// Duplicate only the transaction ownership reference, not file handles.
    /// It remains held by the external supervisor through runtime settlement.
    pub(crate) fn supervisor_resources(
        &self,
    ) -> (
        std::sync::Arc<dyn Send + Sync>,
        super::reverse_server::SupervisorRevoker,
    ) {
        self.server.supervisor_resources()
    }

    /// Recheck retained platform evidence before binding the approved target.
    /// A transport permit still cannot be constructed in production.
    pub(crate) async fn serve_once(
        self,
        permit: super::reverse_server::ReverseTransportPermit,
        gate: super::blocking_io::BlockingIoGate,
        budget: Duration,
    ) -> Result<super::reverse_server::ReverseServerEnd> {
        let (bound, tls) = self.recheck_before_serving(gate, budget).await?;
        bound
            .server
            .serve_once(&bound.target, &tls, bound.preflight, permit)
            .await
    }

    async fn recheck_before_serving(
        self,
        gate: super::blocking_io::BlockingIoGate,
        budget: Duration,
    ) -> Result<(Self, super::tls::ServerEndpoint)> {
        use super::windows_snapshot_stream::SnapshotProtection;
        let budget = if let Some(owner) = &self.owner {
            owner.clamp_budget(budget)?
        } else {
            budget
        };
        ensure!(
            !budget.is_zero() && budget <= Duration::from_secs(30),
            "invalid evidence budget"
        );
        let deadline = Instant::now()
            .checked_add(budget)
            .ok_or_else(|| eyre::eyre!("evidence deadline overflow"))?;
        let worker_gate = gate.clone();
        let expires = self.expires;
        gate.run(budget, move || {
            let mut bound = self;
            let check = || -> Result<()> {
                if let Some(owner) = &bound.owner {
                    owner.check()?;
                }
                ensure_not_impersonating()?;
                worker_gate.ensure_active()?;
                ensure!(Instant::now() < deadline, "source evidence timed out");
                ensure!(
                    SystemTime::now()
                        .duration_since(SystemTime::UNIX_EPOCH)?
                        .as_secs()
                        < expires,
                    "source approval expired"
                );
                Ok(())
            };
            check()?;
            bound.evidence.post_check(&check)?;
            let endpoint = bound.evidence.server_endpoint(&check)?;
            bound.evidence.post_check(&check)?;
            check()?;
            Ok((bound, endpoint))
        })
        .await
    }
}

/// Recheck the actual retained set and platform evidence before minting a
/// capability for exactly this captured-set identity. The trust object has no
/// production constructor; these OS observations do not create consent.
#[expect(
    clippy::too_many_arguments,
    reason = "bind independent approval, endpoint and worker evidence"
)]
async fn qualify_owned_snapshots(
    captured: CapturedBoundSnapshots<RetainedSourceEvidence>,
    bootstrap: std::sync::Arc<BootstrapGuard>,
    trust: std::sync::Arc<ApprovedSourceTrust>,
    owner: OwnedPhase,
    client_pin: [u8; 32],
    server_pin: [u8; 32],
    target: super::proxy::LocalDirectTarget,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
) -> Result<(
    CapturedBoundSnapshots<RetainedSourceEvidence>,
    SourceQualification,
)> {
    qualify_owned_snapshots_inner(
        captured,
        bootstrap,
        trust,
        owner,
        client_pin,
        server_pin,
        target,
        gate,
        budget,
        super::windows_process_limit::verify_current_process_limit,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "bind independent approval, endpoint and worker evidence"
)]
async fn qualify_owned_snapshots_inner(
    mut captured: CapturedBoundSnapshots<RetainedSourceEvidence>,
    bootstrap: std::sync::Arc<BootstrapGuard>,
    trust: std::sync::Arc<ApprovedSourceTrust>,
    owner: OwnedPhase,
    client_pin: [u8; 32],
    server_pin: [u8; 32],
    target: super::proxy::LocalDirectTarget,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
    verify_job: impl Fn() -> Result<()> + Send + 'static,
) -> Result<(
    CapturedBoundSnapshots<RetainedSourceEvidence>,
    SourceQualification,
)> {
    let budget = owner.clamp_budget(budget)?;
    let worker_gate = gate.clone();
    gate.run(budget, move || {
        let check = || -> Result<()> {
            owner.check()?;
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            Ok(())
        };
        check()?;
        trust.matches_spec(&bootstrap.spec)?;
        ensure!(
            owner.control.same_transaction(&bootstrap.control),
            "bootstrap transaction mismatch"
        );
        ensure!(
            captured
                .guard
                .bootstrap
                .as_ref()
                .is_some_and(|held| std::sync::Arc::ptr_eq(held, &bootstrap))
                && captured
                    .guard
                    .trust
                    .as_ref()
                    .is_some_and(|held| std::sync::Arc::ptr_eq(held, &trust))
                && captured.guard.config.digest == bootstrap.spec.config_sha256
                && captured.prepared.map.manifest_digest == bootstrap.spec.manifest_sha256
                && captured.prepared.map.manifest.transaction_id() == bootstrap.spec.transaction_id
                && captured.prepared.map.manifest.expires_unix() == bootstrap.spec.expires_unix,
            "captured source evidence does not match approval"
        );
        verify_job()?;
        check()?;
        bootstrap.recheck_retained(&check)?;
        captured.prepared.recheck_checked(&check)?;
        let map = &captured.prepared.map;
        let binding = SourceEvidenceBinding {
            manifest: &map.manifest_bytes,
            digest: &map.manifest_digest,
            client_pin: &client_pin,
            server_pin: &server_pin,
            target: &target,
            map_digest: &map.digest,
            map_identity: map.identity,
            snapshot_parent: captured.parent_identity,
        };
        captured.guard.recheck(&binding, &check)?;
        check()?;
        verify_job()?;
        check()?;
        let qualification = SourceQualification(SourceQualificationBinding::Exact {
            captured: std::sync::Arc::clone(&captured.identity),
            bootstrap,
            trust,
            snapshots: captured
                .prepared
                .snapshots
                .snapshots
                .iter()
                .map(|(id, snapshot)| (id.clone(), snapshot.snapshot.identity()))
                .collect(),
            manifest_files: captured
                .prepared
                .map
                .manifest
                .files()
                .map(|entry| {
                    (
                        entry.id().to_owned(),
                        entry.name().to_owned(),
                        entry.size(),
                        entry.sha256().to_owned(),
                    )
                })
                .collect(),
            aggregate_bytes: captured.prepared.map.manifest.aggregate_bytes(),
        });
        Ok((captured, qualification))
    })
    .await
}

/// Run all Windows source phases and the bound server within the caller's
/// exclusively owned runtime. Required permits remain unavailable in production.
#[expect(
    clippy::too_many_arguments,
    reason = "retain independent approvals and bounded resources explicitly"
)]
pub(crate) async fn run_owned_transaction(
    input: EvidenceInspectionInput,
    approval: SourceInspectionApproval,
    preflight: super::reverse_server::ReversePreRuntimeProof,
    bootstrap: std::sync::Arc<BootstrapGuard>,
    trust: std::sync::Arc<ApprovedSourceTrust>,
    permit: super::reverse_server::ReverseTransportPermit,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
    owner: OwnedPhase,
) -> Result<super::reverse_server::ReverseServerEnd> {
    let timer = owner.clone();
    Box::pin(timer.within_deadline(run_owned_transaction_inner(
        input, approval, preflight, bootstrap, trust, permit, gate, budget, owner,
    )))
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "retain independent approvals and bounded resources explicitly"
)]
async fn run_owned_transaction_inner(
    input: EvidenceInspectionInput,
    approval: SourceInspectionApproval,
    preflight: super::reverse_server::ReversePreRuntimeProof,
    bootstrap: std::sync::Arc<BootstrapGuard>,
    trust: std::sync::Arc<ApprovedSourceTrust>,
    permit: super::reverse_server::ReverseTransportPermit,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
    owner: OwnedPhase,
) -> Result<super::reverse_server::ReverseServerEnd> {
    owner.check()?;
    let mut evidence =
        inspect_source_evidence_inner(input, gate.clone(), budget, Some(owner.clone()), || Ok(()))
            .await?;
    evidence.bootstrap = Some(std::sync::Arc::clone(&bootstrap));
    evidence.trust = Some(std::sync::Arc::clone(&trust));
    owner.check()?;
    let client_pin = parse_evidence_pin(&evidence.policy.client_pin)?;
    let server_pin = parse_evidence_pin(&evidence.policy.server_pin)?;
    let target = super::proxy::LocalDirectTarget::new(
        evidence.policy.target.parse()?,
        server_pin,
        client_pin,
    )?;
    let inspected = inspect_selected_sources_inner(
        evidence,
        approval,
        preflight,
        gate.clone(),
        budget,
        Some(owner.clone()),
        || Ok(()),
        || Ok(()),
    )
    .await?;
    owner.check()?;
    let mut captured = capture_bound_snapshots_inner(
        inspected.prepared,
        inspected.parent,
        inspected.parent_identity,
        inspected.evidence,
        inspected.preflight,
        gate.clone(),
        budget,
        Some(owner.clone()),
        || Ok(()),
    )
    .await?;
    drop(captured.guard.source_chain.take());
    owner.check()?;
    let (captured, qualification) = qualify_owned_snapshots(
        captured,
        std::sync::Arc::clone(&bootstrap),
        trust,
        owner.clone(),
        client_pin,
        server_pin,
        target.clone(),
        gate.clone(),
        budget,
    )
    .await?;
    let bound = construct_bound_server_inner(
        captured,
        qualification,
        client_pin,
        server_pin,
        target,
        gate.clone(),
        budget,
        Some(owner.clone()),
        || Ok(()),
    )
    .await?;
    let (guard, server_control) = bound.supervisor_resources();
    ensure!(
        owner.control.same_transaction(&server_control),
        "server admission identity changed"
    );
    owner.retain(guard)?;
    bootstrap.finish_promotion()?;
    owner.check()?;
    bound.serve_once(permit, gate, budget).await
}

/// Construct the server only from the same retained approved bytes that bound
/// capture. No qualification capability or concrete platform evidence exists
/// for production; this constructor does not authorize a listener.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "platform qualification remains closed")
)]
pub(crate) async fn construct_bound_server<G: SourcePlatformEvidence>(
    captured: CapturedBoundSnapshots<G>,
    qualification: SourceQualification,
    client_pin: [u8; 32],
    server_pin: [u8; 32],
    target: super::proxy::LocalDirectTarget,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
) -> Result<BoundReverseServer<G>> {
    construct_bound_server_inner(
        captured,
        qualification,
        client_pin,
        server_pin,
        target,
        gate,
        budget,
        None,
        || Ok(()),
    )
    .await
}

#[expect(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "retain transaction ownership and approved inputs through the bounded constructor"
)]
async fn construct_bound_server_inner<G: SourcePlatformEvidence>(
    captured: CapturedBoundSnapshots<G>,
    qualification: SourceQualification,
    client_pin: [u8; 32],
    server_pin: [u8; 32],
    target: super::proxy::LocalDirectTarget,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
    owner: Option<OwnedPhase>,
    hook: impl Fn() -> Result<()> + Send + 'static,
) -> Result<BoundReverseServer<G>> {
    use super::windows_snapshot_stream::SnapshotProtection;
    let budget = if let Some(owner) = &owner {
        owner.clamp_budget(budget)?
    } else {
        budget
    };
    ensure!(
        !budget.is_zero() && budget <= Duration::from_secs(30),
        "invalid constructor budget"
    );
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| eyre::eyre!("constructor deadline overflow"))?;
    let expires = captured.prepared.map.manifest.expires_unix();
    let worker_gate = gate.clone();
    gate.run(budget, move || {
        let check = || -> Result<()> {
            if let Some(owner) = &owner {
                owner.check()?;
            }
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            ensure!(Instant::now() < deadline, "source constructor timed out");
            ensure!(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs()
                    < expires,
                "source approval expired"
            );
            hook()?;
            if let Some(owner) = &owner {
                owner.check()?;
            }
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            ensure!(Instant::now() < deadline, "source constructor timed out");
            ensure!(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs()
                    < expires,
                "source approval expired"
            );
            Ok(())
        };
        check()?;
        qualification.validate(&captured, owner.as_ref())?;
        let CapturedBoundSnapshots {
            identity: _identity,
            mut prepared,
            parent,
            parent_identity,
            guard,
            preflight,
        } = captured;
        prepared.recheck_checked(&check)?;
        let manifest = prepared.map.manifest.clone();
        let bytes = prepared.map.manifest_bytes.clone();
        let digest = prepared.map.manifest_digest.clone();
        let transaction = manifest.transaction_id().to_owned();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(SharedSourceEvidence {
            map: prepared.map,
            parent,
            parent_identity,
            guard,
            client_pin,
            server_pin,
            target: target.clone(),
            failed: false,
        }));
        let mut evidence = SourceEvidenceHandle(std::sync::Arc::clone(&shared));
        evidence.post_check(&check)?;
        let mut snapshots = prepared.snapshots.snapshots;
        ensure!(
            snapshots.len() == manifest.files().len(),
            "snapshot set incomplete"
        );
        let mut streams = Vec::with_capacity(snapshots.len());
        for approved in manifest.files() {
            check()?;
            let mut snapshot = snapshots
                .remove(approved.id())
                .ok_or_else(|| eyre::eyre!("snapshot missing"))?;
            snapshot.recheck_checked(approved, &check)?;
            check()?;
            snapshot.snapshot.file_mut().seek(SeekFrom::Start(0))?;
            check()?;
            ensure!(
                snapshot.snapshot.file_mut().stream_position()? == 0,
                "snapshot cursor mismatch"
            );
            check()?;
            streams.push(
                super::windows_snapshot_stream::RetainedSnapshotStream::from_bound_snapshot(
                    &qualification,
                    approved.id().to_owned(),
                    manifest.clone(),
                    snapshot,
                    SourceEvidenceHandle(std::sync::Arc::clone(&shared)),
                )?,
            );
        }
        ensure!(snapshots.is_empty(), "unexpected snapshot ID");
        evidence.post_check(&check)?;
        let server = if let Some(owner) = &owner {
            super::reverse_server::ReverseServer::new_qualified_owned(
                &bytes,
                &digest,
                &transaction,
                super::reverse_session::REVERSE_PROTOCOL,
                streams,
                client_pin,
                server_pin,
                &owner.control,
                owner.guard.deadline,
                qualification.authorization_not_before()?,
            )?
        } else {
            super::reverse_server::ReverseServer::new_qualified(
                &bytes,
                &digest,
                &transaction,
                super::reverse_session::REVERSE_PROTOCOL,
                streams,
                client_pin,
                server_pin,
            )?
        };
        check()?;
        Ok(BoundReverseServer {
            server,
            target,
            preflight,
            evidence,
            expires,
            owner,
        })
    })
    .await
}

/// Capture an already inspected source set on one owned blocking worker.
/// The caller must supply a guard that owns its OS-backed transaction lock and
/// all qualified ancestry. A timeout or cancelled waiter poisons the gate; the
/// worker keeps the map, source handles, parent and guard until its pending I/O
/// actually ends. This neither establishes those protections nor permits serving.
/// `preflight` must come from the audited early startup path, before any runtime
/// or worker thread; that CLI path is not connected yet. The current-thread
/// runtime check alone cannot prove that no other thread started a runtime.
///
/// # Errors
/// Rejects invalid budgets, expired or changed inputs, I/O failures or timeout.
/// Created files remain for inspection; an uncertain attempt must not be retried.
pub async fn capture_bound_snapshots<G: Send + 'static>(
    prepared: BoundSourcePreparation,
    parent: File,
    expected_parent: FileIdentity,
    guard: G,
    preflight: super::reverse_server::ReversePreRuntimeProof,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
) -> Result<CapturedBoundSnapshots<G>> {
    capture_bound_snapshots_inner(
        prepared,
        parent,
        expected_parent,
        guard,
        preflight,
        gate,
        budget,
        None,
        || Ok(()),
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "keep independently approved capture inputs explicit"
)]
async fn capture_bound_snapshots_inner<G, F>(
    prepared: BoundSourcePreparation,
    parent: File,
    expected_parent: FileIdentity,
    guard: G,
    preflight: super::reverse_server::ReversePreRuntimeProof,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
    owner: Option<OwnedPhase>,
    hook: F,
) -> Result<CapturedBoundSnapshots<G>>
where
    G: Send + 'static,
    F: Fn() -> Result<()> + Send + 'static,
{
    let budget = if let Some(owner) = &owner {
        owner.clamp_budget(budget)?
    } else {
        budget
    };
    ensure!(
        !budget.is_zero() && budget <= Duration::from_secs(30),
        "invalid capture budget"
    );
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| eyre::eyre!("capture deadline overflow"))?;
    let expires = prepared.map.manifest.expires_unix();
    let worker_gate = gate.clone();
    gate.run(budget, move || {
        let check = || -> Result<()> {
            if let Some(owner) = &owner {
                owner.check()?;
            }
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            ensure!(
                Instant::now() < deadline,
                "snapshot capture deadline expired"
            );
            ensure!(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs()
                    < expires,
                "source approval expired"
            );
            hook()?;
            if let Some(owner) = &owner {
                owner.check()?;
            }
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            ensure!(
                Instant::now() < deadline,
                "snapshot capture deadline expired"
            );
            ensure!(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs()
                    < expires,
                "source approval expired"
            );
            Ok(())
        };
        check()?;
        let captured = prepared.capture_all_checked(&parent, expected_parent, &check)?;
        check()?;
        Ok(CapturedBoundSnapshots {
            identity: std::sync::Arc::new(()),
            prepared: captured,
            parent,
            parent_identity: expected_parent,
            guard,
            preflight,
        })
    })
    .await
}

/// Retains both the approved map and all inspected snapshots, but no permit.
pub struct BoundSnapshotPreparation {
    map: InspectedSourceMap,
    snapshots: InspectedSnapshotSet,
}

impl std::fmt::Debug for BoundSnapshotPreparation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundSnapshotPreparation")
            .finish_non_exhaustive()
    }
}

impl BoundSnapshotPreparation {
    /// Recheck both retained map and snapshot set against local approvals.
    ///
    /// # Errors
    /// Rejects expired or changed map or snapshot contents and identities.
    pub fn recheck(&mut self) -> Result<()> {
        self.recheck_checked(&|| Ok(()))
    }

    fn recheck_checked(&mut self, check: &dyn Fn() -> Result<()>) -> Result<()> {
        check()?;
        self.map.recheck_checked(check)?;
        check()?;
        self.snapshots.recheck_checked(check)?;
        check()?;
        self.map.recheck_checked(check)?;
        check()
    }

    /// Never issue a permit without independent platform qualification.
    ///
    /// # Errors
    /// Always reports that serving qualification is unavailable.
    pub fn require_serving_qualification(&self) -> Result<()> {
        eyre::bail!("Windows snapshot serving qualification unavailable")
    }
}

/// Rechecked snapshots and the retained caller-owned transaction guard.
/// This value cannot authorize serving or establish ancestry or isolation.
pub struct RecheckedBoundSnapshots<G> {
    prepared: BoundSnapshotPreparation,
    guard: G,
}

impl<G> std::fmt::Debug for RecheckedBoundSnapshots<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecheckedBoundSnapshots")
            .finish_non_exhaustive()
    }
}

impl<G> RecheckedBoundSnapshots<G> {
    /// This worker proves only that its bounded recheck completed. Source and
    /// process qualification are separate gates and cannot be inferred here.
    ///
    /// # Errors
    /// Always reports that serving qualification is unavailable.
    pub fn require_serving_qualification(&self) -> Result<()> {
        eyre::bail!("Windows snapshot serving qualification unavailable")
    }
}

/// Recheck a retained source map and snapshot set on an owned blocking worker.
/// The guard must own the transaction lock and all independently qualified
/// ancestry required by the caller. If waiting times out or is cancelled, the
/// poisoned gate prevents a concurrent retry and the worker retains the map,
/// snapshots and guard until its pending I/O really finishes. This checks no
/// process limit or isolation and never produces a serving permit.
///
/// # Errors
/// Rejects invalid budgets, expired approval, changed inputs or I/O failures;
/// timeouts and cancellation require inspection rather than an automatic retry.
pub async fn recheck_bound_snapshots<G: Send + 'static>(
    prepared: BoundSnapshotPreparation,
    guard: G,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
) -> Result<RecheckedBoundSnapshots<G>> {
    recheck_bound_snapshots_inner(prepared, guard, gate, budget, || Ok(())).await
}

async fn recheck_bound_snapshots_inner<G, F>(
    mut prepared: BoundSnapshotPreparation,
    guard: G,
    gate: super::blocking_io::BlockingIoGate,
    budget: Duration,
    before: F,
) -> Result<RecheckedBoundSnapshots<G>>
where
    G: Send + 'static,
    F: FnOnce() -> Result<()> + Send + 'static,
{
    ensure!(
        !budget.is_zero() && budget <= Duration::from_secs(30),
        "invalid recheck budget"
    );
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or_else(|| eyre::eyre!("recheck deadline overflow"))?;
    let expires = prepared.map.manifest.expires_unix();
    let worker_gate = gate.clone();
    gate.run(budget, move || {
        let check = || -> Result<()> {
            ensure_not_impersonating()?;
            worker_gate.ensure_active()?;
            ensure!(
                Instant::now() < deadline,
                "snapshot recheck deadline expired"
            );
            ensure!(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs()
                    < expires,
                "source approval expired"
            );
            Ok(())
        };
        check()?;
        before()?;
        check()?;
        prepared.recheck_checked(&check)?;
        check()?;
        Ok(RecheckedBoundSnapshots { prepared, guard })
    })
    .await
}

/// An inspected handle, deliberately not a qualified source or serving permit.
///
/// The handle is kept private: successful hashing and identity checks do not
/// establish an immutable object, trusted ancestry or exclusive write access.
pub struct InspectedWindowsSource {
    file: File,
    id: String,
    identity: FileIdentity,
    size: u64,
    modified: SystemTime,
    sha256: String,
}

impl std::fmt::Debug for InspectedWindowsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectedWindowsSource")
            .finish_non_exhaustive()
    }
}

impl InspectedWindowsSource {
    /// Inspect the held regular file against one locally approved entry.
    ///
    /// This synchronous, bounded read must be run under a caller-owned deadline
    /// and blocking-I/O ownership gate. The caller is responsible for selecting
    /// the handle; this function neither opens a path nor qualifies it.
    ///
    /// # Errors
    /// Rejects unsupported metadata, multiple links, unexpected data streams,
    /// changed identity or metadata, wrong size or digest, and read errors.
    pub fn inspect(file: File, approved: ApprovedFile<'_>) -> Result<Self> {
        Self::inspect_checked(file, approved, &|| Ok(()))
    }

    fn inspect_checked(
        mut file: File,
        approved: ApprovedFile<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        check()?;
        let identity = regular_file_identity(&file)?;
        let metadata = file.metadata()?;
        ensure!(metadata.len() == approved.size(), "source size mismatch");
        let modified = metadata.modified()?;
        verify_file_streams(&file, identity, approved.size())?;
        check()?;
        verify_bytes_checked(&mut file, approved, check)?;
        check()?;
        ensure!(
            regular_file_identity(&file)? == identity,
            "source identity changed"
        );
        let after = file.metadata()?;
        ensure!(
            after.len() == approved.size() && after.modified()? == modified,
            "source metadata changed"
        );
        verify_file_streams(&file, identity, approved.size())?;
        check()?;
        Ok(Self {
            file,
            id: approved.id().to_owned(),
            identity,
            size: approved.size(),
            modified,
            sha256: approved.sha256().to_owned(),
        })
    }

    /// Recheck this same retained handle against its original approval.
    ///
    /// This still does not establish immutability, safe ancestry or permission
    /// to serve; there is intentionally no access to the underlying handle.
    ///
    /// # Errors
    /// Rejects a different entry or changed content, metadata or stream set.
    pub fn recheck(&mut self, approved: ApprovedFile<'_>) -> Result<()> {
        self.recheck_checked(approved, &|| Ok(()))
    }

    fn recheck_checked(
        &mut self,
        approved: ApprovedFile<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        check()?;
        ensure!(
            approved.id() == self.id
                && approved.size() == self.size
                && approved.sha256() == self.sha256,
            "source entry changed"
        );
        ensure!(
            regular_file_identity(&self.file)? == self.identity,
            "source identity changed"
        );
        let before = self.file.metadata()?;
        ensure!(
            before.len() == self.size && before.modified()? == self.modified,
            "source metadata changed"
        );
        verify_file_streams(&self.file, self.identity, self.size)?;
        check()?;
        verify_bytes_checked(&mut self.file, approved, check)?;
        check()?;
        let after = self.file.metadata()?;
        ensure!(
            regular_file_identity(&self.file)? == self.identity
                && after.len() == self.size
                && after.modified()? == self.modified,
            "source changed during inspection"
        );
        verify_file_streams(&self.file, self.identity, self.size)?;
        check()
    }

    /// Always fails until the independent source-safety gates are implemented.
    ///
    /// # Errors
    /// Always reports that source qualification is unavailable.
    pub fn require_serving_qualification(&self) -> Result<()> {
        eyre::bail!("Windows source serving qualification unavailable")
    }
}

/// An inspected source and the directory handles used to reach it. This does
/// not qualify the original root, source immutability or process isolation.
pub struct RelativeInspectedSource {
    directories: Vec<File>,
    identities: Vec<FileIdentity>,
    components: Vec<String>,
    source: InspectedWindowsSource,
}

impl std::fmt::Debug for RelativeInspectedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelativeInspectedSource")
            .finish_non_exhaustive()
    }
}

/// One locally selected source, expressed relative to a separately approved root.
/// The path components and ID are private operational data.
pub struct LocalSourceSelection {
    pub id: String,
    pub components: Vec<String>,
}

impl std::fmt::Debug for LocalSourceSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSourceSelection")
            .finish_non_exhaustive()
    }
}

/// Exact manifest-bound sources and their retained handles; not a serving permit.
pub struct InspectedSourceSet {
    manifest: ApprovedManifest,
    sources: BTreeMap<String, RelativeInspectedSource>,
    attempted: BTreeSet<String>,
    failed: bool,
}

/// A complete captured set. This retains the snapshots, but is not a serving
/// permit and does not prove protected ancestry or process isolation.
pub struct InspectedSnapshotSet {
    manifest: ApprovedManifest,
    snapshots: BTreeMap<String, InspectedPrivateSnapshot>,
}

impl std::fmt::Debug for InspectedSnapshotSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectedSnapshotSet")
            .finish_non_exhaustive()
    }
}

impl InspectedSnapshotSet {
    /// Recheck every held snapshot against the same approved manifest.
    ///
    /// # Errors
    /// Rejects expired approval or changed identities, streams, sizes or hashes.
    pub fn recheck(&mut self) -> Result<()> {
        self.recheck_checked(&|| Ok(()))
    }

    fn recheck_checked(&mut self, check: &dyn Fn() -> Result<()>) -> Result<()> {
        check()?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        ensure!(
            now < self.manifest.expires_unix(),
            "source approval expired"
        );
        ensure!(
            self.snapshots.len() == self.manifest.files().len(),
            "snapshot set incomplete"
        );
        for approved in self.manifest.files() {
            check()?;
            self.snapshots
                .get_mut(approved.id())
                .ok_or_else(|| eyre::eyre!("snapshot missing"))?
                .recheck_checked(approved, check)?;
            check()?;
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs();
            ensure!(
                now < self.manifest.expires_unix(),
                "source approval expired"
            );
        }
        Ok(())
    }

    /// A captured set is not sufficient evidence to authorize serving.
    ///
    /// # Errors
    /// Always reports that serving qualification is unavailable.
    pub fn require_serving_qualification(&self) -> Result<()> {
        eyre::bail!("Windows snapshot serving qualification unavailable")
    }
}

impl std::fmt::Debug for InspectedSourceSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectedSourceSet").finish_non_exhaustive()
    }
}

impl InspectedSourceSet {
    /// Capture the complete approved set and release original handles only
    /// after all captures and their final checks have completed. Names are
    /// locally supplied and validated as a complete, collision-free set before
    /// creating any snapshot. The caller must retain this whole operation and
    /// its handles under the blocking-I/O deadline and quarantine rules.
    ///
    /// # Errors
    /// Rejects incomplete or colliding names, expiry or any failed capture.
    /// Created snapshots remain on disk for inspection after an error.
    pub fn capture_all(
        self,
        parent: &File,
        expected_parent: FileIdentity,
        names: Vec<(String, String)>,
    ) -> Result<InspectedSnapshotSet> {
        self.capture_all_checked(parent, expected_parent, names, &|| Ok(()))
    }

    fn capture_all_checked(
        self,
        parent: &File,
        expected_parent: FileIdentity,
        names: Vec<(String, String)>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<InspectedSnapshotSet> {
        self.capture_all_checked_inner(parent, expected_parent, names, check, |_| Ok(()))
    }

    fn capture_all_checked_inner(
        mut self,
        parent: &File,
        expected_parent: FileIdentity,
        names: Vec<(String, String)>,
        check: &dyn Fn() -> Result<()>,
        before_final_original_check: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<InspectedSnapshotSet> {
        check()?;
        ensure!(
            !self.failed && self.attempted.is_empty(),
            "source set already used"
        );
        ensure!(
            names.len() == self.manifest.files().len(),
            "snapshot names incomplete"
        );
        let mut by_id = BTreeMap::new();
        let mut unique_names = BTreeSet::new();
        for (id, name) in names {
            ensure!(
                self.manifest.files().any(|entry| entry.id() == id) && valid_component(&name),
                "invalid snapshot selection"
            );
            ensure!(
                unique_names.insert(name.to_ascii_lowercase()),
                "duplicate snapshot name"
            );
            ensure!(by_id.insert(id, name).is_none(), "duplicate snapshot ID");
        }
        let ids: Vec<String> = self
            .manifest
            .files()
            .map(|entry| entry.id().to_owned())
            .collect();
        let mut snapshots = BTreeMap::new();
        for id in ids {
            check()?;
            let name = by_id
                .remove(&id)
                .ok_or_else(|| eyre::eyre!("snapshot name missing"))?;
            let snapshot =
                self.capture_snapshot_checked(&id, parent, expected_parent, &name, check)?;
            snapshots.insert(id, snapshot);
            check()?;
        }
        let mut result = InspectedSnapshotSet {
            manifest: self.manifest.clone(),
            snapshots,
        };
        result.recheck_checked(check)?;
        check()?;
        before_final_original_check(&mut self)?;
        check()?;
        for approved in self.manifest.files() {
            check()?;
            let source = self
                .sources
                .get_mut(approved.id())
                .ok_or_else(|| eyre::eyre!("original source missing"))?;
            source.recheck_ancestry_checked(check)?;
            source.source.recheck_checked(approved, check)?;
            source.recheck_ancestry_checked(check)?;
        }
        check()?;
        Ok(result)
    }

    /// Validate a locally approved source selection set, then inspect its files.
    /// The approved root and its full ancestry, effective access and immutable
    /// snapshot isolation must still be qualified separately. The caller owns
    /// deadline enforcement and all handles during pending I/O.
    ///
    /// # Errors
    /// Rejects expired approval, duplicate/missing/unknown IDs, duplicate file
    /// identities, unsafe components, filesystem errors, or a mismatched body.
    pub fn inspect(
        root: &File,
        expected_root: FileIdentity,
        manifest: &ApprovedManifest,
        selections: Vec<LocalSourceSelection>,
    ) -> Result<Self> {
        Self::inspect_checked(root, expected_root, manifest, selections, &|| Ok(()))
    }

    fn inspect_checked(
        root: &File,
        expected_root: FileIdentity,
        manifest: &ApprovedManifest,
        selections: Vec<LocalSourceSelection>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        fn check_expiry(manifest: &ApprovedManifest) -> Result<()> {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs();
            ensure!(now < manifest.expires_unix(), "source approval expired");
            Ok(())
        }
        check()?;
        check_expiry(manifest)?;
        ensure!(
            selections.len() == manifest.files().len(),
            "source map does not match approval"
        );
        let mut pending = BTreeMap::new();
        for selection in selections {
            check()?;
            ensure!(
                manifest.files().any(|file| file.id() == selection.id)
                    && !selection.components.is_empty()
                    && selection.components.len() <= 64
                    && selection
                        .components
                        .iter()
                        .all(|part| valid_component(part)),
                "source map does not match approval"
            );
            ensure!(
                pending.insert(selection.id, selection.components).is_none(),
                "duplicate source ID"
            );
        }
        let mut identities = BTreeSet::new();
        let mut sources = BTreeMap::new();
        for approved in manifest.files() {
            check()?;
            check_expiry(manifest)?;
            let components = pending
                .remove(approved.id())
                .ok_or_else(|| eyre::eyre!("source map does not match approval"))?;
            let refs: Vec<&str> = components.iter().map(String::as_str).collect();
            let source = RelativeInspectedSource::inspect_checked(
                root.try_clone()?,
                expected_root,
                &refs,
                approved,
                check,
            )?;
            let identity = source.source.identity;
            ensure!(
                identities.insert((identity.volume_serial, identity.file_index)),
                "duplicate source identity"
            );
            sources.insert(approved.id().to_owned(), source);
            check()?;
            check_expiry(manifest)?;
        }
        ensure!(pending.is_empty(), "source map does not match approval");
        Ok(Self {
            manifest: manifest.clone(),
            sources,
            attempted: BTreeSet::new(),
            failed: false,
        })
    }

    /// Capture a locally selected source by its approved opaque ID.
    /// A successful result is still not a serving permit. The caller must bind
    /// the snapshot name, deadline, worker lifetime and protected parent locally.
    ///
    /// # Errors
    /// Rejects expired approval, an unknown ID or any failed capture check.
    pub fn capture_snapshot(
        &mut self,
        id: &str,
        parent: &File,
        expected_parent: FileIdentity,
        snapshot_name: &str,
    ) -> Result<InspectedPrivateSnapshot> {
        self.capture_snapshot_checked(id, parent, expected_parent, snapshot_name, &|| Ok(()))
    }

    fn capture_snapshot_checked(
        &mut self,
        id: &str,
        parent: &File,
        expected_parent: FileIdentity,
        snapshot_name: &str,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<InspectedPrivateSnapshot> {
        check()?;
        ensure!(!self.failed, "source capture requires inspection");
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        ensure!(
            now < self.manifest.expires_unix(),
            "source approval expired"
        );
        let approved = self
            .manifest
            .files()
            .find(|file| file.id() == id)
            .ok_or_else(|| eyre::eyre!("source ID not approved"))?;
        let source = self
            .sources
            .get_mut(id)
            .ok_or_else(|| eyre::eyre!("source ID not approved"))?;
        ensure!(
            self.attempted.insert(id.to_owned()),
            "source capture already attempted"
        );
        self.failed = true;
        let snapshot = source.capture_snapshot_checked(
            parent,
            expected_parent,
            snapshot_name,
            approved,
            check,
        )?;
        check()?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs();
        ensure!(
            now < self.manifest.expires_unix(),
            "source approval expired"
        );
        self.failed = false;
        Ok(snapshot)
    }
}

impl RelativeInspectedSource {
    /// Inspect a file reached component by component from an already-open root.
    ///
    /// The caller must separately bind and qualify the root and its complete
    /// ancestry. This refuses reparse-point components and competing writers,
    /// but does not establish process isolation or rule out mapped writers.
    /// The read and any pending open must run under a caller-owned blocking-I/O
    /// gate which retains all resources until work really stops.
    ///
    /// # Errors
    /// Rejects unsafe components, ACLs, identity changes or content mismatch.
    pub fn inspect(
        root: File,
        expected_root: FileIdentity,
        components: &[&str],
        approved: ApprovedFile<'_>,
    ) -> Result<Self> {
        Self::inspect_checked(root, expected_root, components, approved, &|| Ok(()))
    }

    fn inspect_checked(
        root: File,
        expected_root: FileIdentity,
        components: &[&str],
        approved: ApprovedFile<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        check()?;
        ensure!(
            !components.is_empty()
                && components.len() <= 64
                && components.iter().all(|part| valid_component(part)),
            "invalid source components"
        );
        ensure!(
            verify_ntfs_directory(&root)? == expected_root,
            "source root identity mismatch"
        );
        verify_directory_acl(&root, &process_user_sid()?, false)?;
        let mut directories = vec![root];
        let mut identities = vec![expected_root];
        for name in &components[..components.len() - 1] {
            check()?;
            let parent = directories
                .last()
                .ok_or_else(|| eyre::eyre!("missing parent"))?;
            let parent_id = *identities
                .last()
                .ok_or_else(|| eyre::eyre!("missing parent identity"))?;
            let child = open_checked_child_without_delete_share(parent, parent_id, name, false)?;
            check()?;
            identities.push(verify_ntfs_directory(&child)?);
            directories.push(child);
        }
        let parent = directories
            .last()
            .ok_or_else(|| eyre::eyre!("missing parent"))?;
        let parent_id = *identities
            .last()
            .ok_or_else(|| eyre::eyre!("missing parent identity"))?;
        let file = open_source_leaf(parent, parent_id, components[components.len() - 1])?;
        check()?;
        let source = InspectedWindowsSource::inspect_checked(file, approved, check)?;
        let result = Self {
            directories,
            identities,
            components: components
                .iter()
                .map(|component| (*component).to_owned())
                .collect(),
            source,
        };
        result.recheck_ancestry_checked(check)?;
        Ok(result)
    }

    fn recheck_ancestry_checked(&self, check: &dyn Fn() -> Result<()>) -> Result<()> {
        check()?;
        let user = process_user_sid()?;
        for (directory, identity) in self.directories.iter().zip(&self.identities) {
            check()?;
            ensure!(
                verify_ntfs_directory(directory)? == *identity,
                "source directory changed"
            );
            verify_directory_acl(directory, &user, false)?;
            check()?;
        }
        for (index, name) in self.components[..self.components.len() - 1]
            .iter()
            .enumerate()
        {
            check()?;
            let child = open_checked_child_without_delete_share(
                &self.directories[index],
                self.identities[index],
                name,
                false,
            )?;
            ensure!(
                directory_identity(&child)? == self.identities[index + 1],
                "source edge changed"
            );
            check()?;
        }
        let parent = self
            .directories
            .last()
            .ok_or_else(|| eyre::eyre!("missing parent"))?;
        let parent_id = *self
            .identities
            .last()
            .ok_or_else(|| eyre::eyre!("missing parent identity"))?;
        check()?;
        let leaf = open_source_leaf(
            parent,
            parent_id,
            self.components
                .last()
                .ok_or_else(|| eyre::eyre!("missing leaf"))?,
        )?;
        ensure!(
            regular_file_identity(&leaf)? == self.source.identity,
            "source leaf changed"
        );
        check()
    }

    /// Capture a privately held snapshot from this retained source handle.
    /// Success remains non-authorizing until all external qualification gates
    /// are established, including trusted root ancestry and process isolation.
    ///
    /// # Errors
    /// Rejects source/ancestry changes or any failed snapshot capture check.
    pub fn capture_snapshot(
        &mut self,
        parent: &File,
        expected_parent: FileIdentity,
        snapshot_name: &str,
        approved: ApprovedFile<'_>,
    ) -> Result<InspectedPrivateSnapshot> {
        self.capture_snapshot_checked(parent, expected_parent, snapshot_name, approved, &|| Ok(()))
    }

    fn capture_snapshot_checked(
        &mut self,
        parent: &File,
        expected_parent: FileIdentity,
        snapshot_name: &str,
        approved: ApprovedFile<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<InspectedPrivateSnapshot> {
        check()?;
        self.recheck_ancestry_checked(check)?;
        check()?;
        self.source.recheck_checked(approved, check)?;
        check()?;
        let snapshot = InspectedPrivateSnapshot::capture_checked(
            parent,
            expected_parent,
            snapshot_name,
            &mut self.source.file,
            approved,
            check,
        )?;
        check()?;
        self.recheck_ancestry_checked(check)?;
        check()?;
        self.source.recheck_checked(approved, check)?;
        check()?;
        Ok(snapshot)
    }
}

/// Open one existing file relative to a checked retained parent, without
/// following reparse points or sharing write/delete access. This primitive
/// does not establish safe full ancestry, mapped-writer exclusion or a permit.
fn open_source_leaf(parent: &File, expected_parent: FileIdentity, name: &str) -> Result<File> {
    ensure_not_impersonating()?;
    ensure!(valid_component(name), "invalid source component");
    ensure!(
        directory_identity(parent)? == expected_parent,
        "source parent changed"
    );
    verify_directory_acl(parent, &process_user_sid()?, false)?;
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let length = u16::try_from(
        wide.len()
            .checked_mul(2)
            .ok_or_else(|| eyre::eyre!("component too long"))?,
    )?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: windows::core::PWSTR(wide.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>())?,
        RootDirectory: HANDLE(parent.as_raw_handle()),
        ObjectName: &raw const object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut raw = HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the retained parent, component and output buffers outlive the
    // synchronous open, and pending I/O is quarantined below.
    let status = unsafe {
        NtCreateFile(
            &raw mut raw,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            &raw const attributes,
            &raw mut status_block,
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    };
    if status == STATUS_PENDING {
        loop {
            std::hint::black_box((
                wide.as_ptr(),
                &raw const object_name,
                &raw const attributes,
                &raw const raw,
                &raw const status_block,
                parent.as_raw_handle(),
            ));
            std::thread::park();
        }
    }
    if status.0 != 0 {
        if !raw.0.is_null() && raw.0 as isize != -1 {
            // SAFETY: an unexpected non-null handle is returned as an owned handle.
            let _unexpected = unsafe { OwnedHandle::from_raw_handle(raw.0) };
        }
        eyre::bail!(
            "source open failed with NTSTATUS {:#x}",
            u32::from_ne_bytes(status.0.to_ne_bytes())
        );
    }
    ensure!(
        !raw.0.is_null() && raw.0 as isize != -1,
        "invalid source handle"
    );
    // SAFETY: a successful NtCreateFile returns a new uniquely owned handle.
    let file = unsafe { File::from_raw_handle(raw.0) };
    let identity = regular_file_identity(&file)?;
    ensure!(
        identity.volume_serial == expected_parent.volume_serial,
        "source volume mismatch"
    );
    ensure!(
        directory_identity(parent)? == expected_parent,
        "source parent changed"
    );
    verify_private_file_acl(&file)?;
    Ok(file)
}

/// A newly created, exclusively held snapshot, not a serving permit.
///
/// The handle remains private. Successful capture does not qualify the supplied
/// source path, parent ancestry, process isolation or caller's deadlines, and
/// must never be interpreted as authorization to start a listener.
pub struct InspectedPrivateSnapshot {
    parent: File,
    parent_identity: FileIdentity,
    snapshot: ExclusiveFile,
    id: String,
    size: u64,
    sha256: String,
}

impl std::fmt::Debug for InspectedPrivateSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectedPrivateSnapshot")
            .finish_non_exhaustive()
    }
}

impl InspectedPrivateSnapshot {
    /// Read one bounded chunk from this retained snapshot handle only. The
    /// caller owns the worker, guard, deadline, and complete stream hash.
    pub(crate) fn read_next_chunk(
        &mut self,
        approved: ApprovedFile<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Option<Vec<u8>>> {
        check()?;
        ensure!(
            approved.id() == self.id
                && approved.size() == self.size
                && approved.sha256() == self.sha256,
            "snapshot entry changed"
        );
        let position = self.snapshot.file_mut().stream_position()?;
        check()?;
        ensure!(position <= self.size, "snapshot position exceeds approval");
        let remaining = self.size - position;
        if remaining == 0 {
            return Ok(None);
        }
        let limit = usize::try_from(remaining.min(u64::try_from(MAX_CHUNK_BYTES)?))?;
        let mut bytes = vec![0_u8; limit];
        let count = self.snapshot.file_mut().read(&mut bytes)?;
        check()?;
        if count == 0 {
            return Ok(None);
        }
        bytes.truncate(count);
        Ok(Some(bytes))
    }

    /// Recheck the same retained handle with caller-owned worker checkpoints.
    pub(crate) fn recheck_with_check(
        &mut self,
        approved: ApprovedFile<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        self.recheck_checked(approved, check)
    }

    /// Copy an open source into a newly and exclusively created private file.
    ///
    /// `parent` must already be a caller-qualified retained directory and the
    /// filename must be selected locally. No existing file is overwritten. The
    /// snapshot is checked against the approved digest both while copying and
    /// by a complete re-read. Newly created files are retained for inspection on
    /// failure. This does not qualify the source path, ancestry or process.
    /// Blocking I/O must be run through the caller's ownership/deadline gate;
    /// on cancellation or timeout it must retain this worker and all handles
    /// until the operation terminates. No source deletion is attempted.
    ///
    /// # Errors
    /// Rejects invalid parent identity, unsafe private creation, source read,
    /// changed parent, size/digest or stream errors and I/O failures.
    pub fn capture(
        parent: &File,
        expected_parent: FileIdentity,
        snapshot_name: &str,
        source: &mut File,
        approved: ApprovedFile<'_>,
    ) -> Result<Self> {
        Self::capture_checked(
            parent,
            expected_parent,
            snapshot_name,
            source,
            approved,
            &|| Ok(()),
        )
    }

    fn capture_checked(
        parent: &File,
        expected_parent: FileIdentity,
        snapshot_name: &str,
        source: &mut File,
        approved: ApprovedFile<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        check()?;
        ensure!(
            verify_ntfs_directory(parent)? == expected_parent,
            "snapshot parent identity mismatch"
        );
        let source_identity = regular_file_identity(source)?;
        let source_metadata = source.metadata()?;
        ensure!(
            source_metadata.len() == approved.size(),
            "source size mismatch"
        );
        let source_modified = source_metadata.modified()?;
        check()?;
        verify_file_streams(source, source_identity, approved.size())?;
        check()?;
        let retained_parent = parent.try_clone()?;
        check()?;
        let mut snapshot =
            create_private_file_checked(parent, expected_parent, snapshot_name, check)?;
        check()?;
        source.seek(SeekFrom::Start(0))?;
        let output = CheckedWriter {
            inner: snapshot.file_mut(),
            check,
        };
        let mut verifier = FileVerifier::new(approved, output);
        let mut buffer = [0_u8; MAX_CHUNK_BYTES];
        loop {
            check()?;
            let count = source.read(&mut buffer)?;
            check()?;
            if count == 0 {
                break;
            }
            verifier.push(&buffer[..count])?;
            check()?;
        }
        verifier.finish()?;
        check()?;
        let source_after = source.metadata()?;
        ensure!(
            regular_file_identity(source)? == source_identity
                && source_after.len() == approved.size()
                && source_after.modified()? == source_modified,
            "source changed during capture"
        );
        verify_file_streams(source, source_identity, approved.size())?;
        check()?;
        snapshot.file_mut().sync_all()?;
        check()?;
        let identity = snapshot.identity();
        ensure!(
            identity.volume_serial == expected_parent.volume_serial,
            "snapshot volume mismatch"
        );
        verify_file_streams(snapshot.file_mut(), identity, approved.size())?;
        check()?;
        verify_bytes_checked(snapshot.file_mut(), approved, check)?;
        check()?;
        snapshot.verify()?;
        ensure!(
            directory_identity(&retained_parent)? == expected_parent,
            "snapshot parent changed"
        );
        verify_file_streams(snapshot.file_mut(), identity, approved.size())?;
        check()?;
        Ok(Self {
            parent: retained_parent,
            parent_identity: expected_parent,
            snapshot,
            id: approved.id().to_owned(),
            size: approved.size(),
            sha256: approved.sha256().to_owned(),
        })
    }

    /// Revalidate this held snapshot against the same approved file entry.
    ///
    /// # Errors
    /// Rejects a changed entry, parent, identity, contents or streams.
    pub fn recheck(&mut self, approved: ApprovedFile<'_>) -> Result<()> {
        self.recheck_checked(approved, &|| Ok(()))
    }

    fn recheck_checked(
        &mut self,
        approved: ApprovedFile<'_>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        check()?;
        ensure!(
            approved.id() == self.id
                && approved.size() == self.size
                && approved.sha256() == self.sha256,
            "snapshot entry changed"
        );
        ensure!(
            verify_ntfs_directory(&self.parent)? == self.parent_identity,
            "snapshot parent changed"
        );
        check()?;
        self.snapshot.verify()?;
        let identity = self.snapshot.identity();
        check()?;
        verify_file_streams(self.snapshot.file_mut(), identity, self.size)?;
        check()?;
        verify_bytes_checked(self.snapshot.file_mut(), approved, check)?;
        check()?;
        self.snapshot.verify()?;
        check()?;
        verify_file_streams(self.snapshot.file_mut(), identity, self.size)?;
        check()
    }

    /// Always fails until snapshot ancestry and isolation are qualified.
    ///
    /// # Errors
    /// Always reports that serving qualification is unavailable.
    pub fn require_serving_qualification(&self) -> Result<()> {
        eyre::bail!("Windows snapshot serving qualification unavailable")
    }
}

// `write_all` may call `write` more than once after a short write. Check before
// and after each individual write so an observed timeout prevents another one.
struct CheckedWriter<'a, W> {
    inner: W,
    check: &'a dyn Fn() -> Result<()>,
}

impl<W: Write> Write for CheckedWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (self.check)().map_err(|_error| std::io::Error::other("snapshot checkpoint failed"))?;
        let count = self.inner.write(buf)?;
        (self.check)().map_err(|_error| std::io::Error::other("snapshot checkpoint failed"))?;
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        (self.check)().map_err(|_error| std::io::Error::other("snapshot checkpoint failed"))?;
        self.inner.flush()?;
        (self.check)().map_err(|_error| std::io::Error::other("snapshot checkpoint failed"))
    }
}

fn verify_bytes_checked(
    file: &mut File,
    approved: ApprovedFile<'_>,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    check()?;
    file.seek(SeekFrom::Start(0))?;
    let mut verifier = FileVerifier::new(approved, std::io::sink());
    let mut buffer = [0_u8; MAX_CHUNK_BYTES];
    loop {
        check()?;
        let count = file.read(&mut buffer)?;
        check()?;
        if count == 0 {
            break;
        }
        verifier.push(&buffer[..count])?;
    }
    verifier.finish()?;
    check()?;
    file.seek(SeekFrom::Start(0))?;
    check()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::windows_acl::create_synthetic_private_directory;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    fn synthetic_bootstrap_spec() -> BootstrapSpec {
        BootstrapSpec {
            anchor: std::path::PathBuf::from(r"C:\Synthetic\Anchor"),
            root_identity: FileIdentity {
                volume_serial: 1,
                file_index: 1,
            },
            anchor_identity: FileIdentity {
                volume_serial: 1,
                file_index: 2,
            },
            config_components: vec!["config".to_owned()],
            config_name: "config.json".to_owned(),
            config_sha256: "a".repeat(64),
            manifest_name: "manifest.json".to_owned(),
            manifest_sha256: "b".repeat(64),
            transaction_id: "c".repeat(32),
            expires_unix: 4102444800,
        }
    }

    fn synthetic_trust(spec: &BootstrapSpec) -> std::sync::Arc<ApprovedSourceTrust> {
        std::sync::Arc::new(ApprovedSourceTrust {
            root_identity: spec.root_identity,
            anchor_identity: spec.anchor_identity,
            config_sha256: spec.config_sha256.clone(),
            manifest_sha256: spec.manifest_sha256.clone(),
            transaction_id: spec.transaction_id.clone(),
            expires_unix: spec.expires_unix,
            protocol: super::super::reverse_session::REVERSE_PROTOCOL.to_owned(),
            direction: "windows-to-linux".to_owned(),
            record: None,
        })
    }

    #[tokio::test]
    async fn owned_qualification_checks_real_synthetic_handles_and_binds_snapshot() {
        // The test root and job verifier are synthetic; this does not qualify
        // a volume root, the user's trust boundary, or a production job.
        let (_root, input, manifest, digest, client_pin, server_pin) = retained_evidence_fixture();
        let mut spec = synthetic_bootstrap_spec();
        spec.anchor_identity = input.anchor_identity;
        spec.config_components = input.config_components.clone();
        spec.config_name = input.config_name.clone();
        spec.config_sha256 = input.config_sha256.clone();
        spec.manifest_sha256 = digest.clone();
        spec.transaction_id = "0123456789abcdef0123456789abcdef".to_owned();
        let bootstrap = BootstrapGuard::new(spec).unwrap();
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest.clone(),
            manifest_sha256: digest.clone(),
            transaction_id: bootstrap.spec.transaction_id.clone(),
        };
        let owner = OwnedPhase::with_inherited_control(
            &input,
            &approval,
            bootstrap.control.clone(),
            Some(bootstrap.deadline),
            Some(bootstrap.spec.expires_unix),
            std::sync::Arc::clone(&bootstrap.authorization_not_before),
        )
        .unwrap();
        let anchor = EvidenceDirectoryChain::walk(
            input.anchor.try_clone().unwrap(),
            input.anchor_identity,
            &[],
            &|| Ok(()),
        )
        .unwrap();
        let config = EvidenceDirectoryChain::walk(
            input.anchor.try_clone().unwrap(),
            input.anchor_identity,
            &input.config_components,
            &|| Ok(()),
        )
        .unwrap();
        let (config_dir, config_id) = config.leaf().unwrap();
        let mut manifest_file =
            create_private_file(config_dir, config_id, "manifest.json").unwrap();
        manifest_file.file_mut().write_all(&manifest).unwrap();
        manifest_file.file_mut().sync_all().unwrap();
        drop(manifest_file);
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let mut evidence = inspect_source_evidence_inner(
            input,
            gate.clone(),
            Duration::from_secs(3),
            Some(owner.clone()),
            || Ok(()),
        )
        .await
        .unwrap();
        let policy = &evidence.policy;
        let mut authorization = super::super::windows_authorization::tests::record(&bootstrap.spec);
        authorization.client_pin = policy.client_pin.clone();
        authorization.server_pin = policy.server_pin.clone();
        authorization.client_root_name = policy.client_trust_root.name.clone();
        authorization.client_root_sha256 = policy.client_trust_root.sha256.clone();
        authorization.server_certificate_name = policy.server_certificate.name.clone();
        authorization.server_certificate_sha256 = policy.server_certificate.sha256.clone();
        authorization.server_key_name = policy.server_key.name.clone();
        authorization.server_key_sha256 = policy.server_key.sha256.clone();
        authorization.source_map_name = policy.map.name.clone();
        authorization.source_map_sha256 = policy.map.sha256.clone();
        authorization.process_user_sid_sha256 = policy.process_user_sid_sha256.clone();
        authorization.target = policy.target.clone();
        authorization.source_components = policy.source_components.clone();
        authorization.snapshot_components = policy.snapshot_components.clone();
        let claim_dir = super::super::windows_acl::create_synthetic_private_directory(
            &_root.path().join("anchor/config/claims"),
        )
        .unwrap();
        let claim_id = directory_identity(&claim_dir).unwrap();
        authorization.claim_directory_volume = claim_id.volume_serial;
        authorization.claim_directory_file_id = claim_id.file_index;
        drop(claim_dir);
        let authorization_bytes = facet_json::to_string(&authorization).unwrap().into_bytes();
        let mut authorization_file =
            create_private_file(config_dir, config_id, "approval.json").unwrap();
        authorization_file
            .file_mut()
            .write_all(&authorization_bytes)
            .unwrap();
        authorization_file.file_mut().sync_all().unwrap();
        drop(authorization_file);
        let (held_manifest, _) =
            EvidenceFile::open(&config, "manifest.json", &digest, &|| Ok(())).unwrap();
        *bootstrap.retained.lock().unwrap() = Some(BootstrapRetained {
            _anchor_chain: anchor,
            config_chain: config,
            _manifest: held_manifest,
            authorization: None,
            phase: Some(owner.supervisor_guard()),
        });
        let launcher = std::sync::Arc::new(
            super::super::windows_authorization::ProtectedLauncherApproval::synthetic(
                "approval.json",
                &authorization_bytes,
                claim_id,
            ),
        );
        let mismatched_owner = OwnedPhase {
            control: super::super::reverse_server::SupervisorRevoker::new(),
            guard: owner.guard.clone(),
        };
        assert!(
            bootstrap
                .authorize_owned(
                    launcher.clone(),
                    mismatched_owner,
                    gate.clone(),
                    Duration::from_secs(3)
                )
                .await
                .is_err()
        );
        let trust = bootstrap
            .authorize_owned(
                launcher.clone(),
                owner.clone(),
                gate.clone(),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        bootstrap
            .matches_authorization(trust.record.as_ref().unwrap())
            .unwrap();
        assert!(
            bootstrap
                .load_local_authorization(launcher, &|| Ok(()))
                .is_err()
        );
        evidence.bootstrap = Some(bootstrap.clone());
        evidence.trust = Some(trust.clone());
        let target = super::super::proxy::LocalDirectTarget::new(
            "100.64.0.1:1234".parse().unwrap(),
            server_pin,
            client_pin,
        )
        .unwrap();
        let inspected = inspect_selected_sources_inner(
            evidence,
            approval,
            super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
            gate.clone(),
            Duration::from_secs(3),
            Some(owner.clone()),
            || Ok(()),
            || Ok(()),
        )
        .await
        .unwrap();
        let mut captured = capture_bound_snapshots_inner(
            inspected.prepared,
            inspected.parent,
            inspected.parent_identity,
            inspected.evidence,
            inspected.preflight,
            gate.clone(),
            Duration::from_secs(3),
            Some(owner.clone()),
            || Ok(()),
        )
        .await
        .unwrap();
        drop(captured.guard.source_chain.take());
        let (mut captured, qualification) = qualify_owned_snapshots_inner(
            captured,
            bootstrap.clone(),
            trust.clone(),
            owner.clone(),
            client_pin,
            server_pin,
            target.clone(),
            gate.clone(),
            Duration::from_secs(3),
            || Ok(()),
        )
        .await
        .unwrap();
        qualification.validate(&captured, Some(&owner)).unwrap();
        let original_identity = captured.identity.clone();
        captured.identity = std::sync::Arc::new(());
        assert!(qualification.validate(&captured, Some(&owner)).is_err());
        captured.identity = original_identity;
        let snapshot = captured.prepared.snapshots.snapshots.get("one").unwrap();
        qualification
            .validate_snapshot("one", &captured.prepared.map.manifest, snapshot)
            .unwrap();
        assert!(
            qualification
                .validate_snapshot("wrong", &captured.prepared.map.manifest, snapshot)
                .is_err()
        );
        assert!(qualification.verify_evidence(None, None).is_err());
        let other_trust = synthetic_trust(&bootstrap.spec);
        assert!(
            qualification
                .verify_evidence(Some(&bootstrap), Some(&other_trust))
                .is_err()
        );
        let bound = construct_bound_server_inner(
            captured,
            qualification,
            client_pin,
            server_pin,
            target,
            gate,
            Duration::from_secs(3),
            Some(owner.clone()),
            || Ok(()),
        )
        .await
        .unwrap();
        let (server_guard, _) = bound.supervisor_resources();
        let quarantine = server_guard.clone();
        owner.retain(server_guard).unwrap();
        bootstrap.finish_promotion().unwrap();
        let weak = std::sync::Arc::downgrade(&bootstrap);
        drop(bootstrap);
        drop(bound);
        drop(owner);
        assert!(weak.upgrade().is_some());
        drop(quarantine);
        assert!(weak.upgrade().is_none());
    }

    #[tokio::test]
    async fn owned_qualification_rejects_reordered_manifest_entries() {
        let (_root, captured, _dropped) = constructor_fixture(false).await;
        let snapshot = captured.prepared.snapshots.snapshots.get("one").unwrap();
        let bootstrap = BootstrapGuard::new(synthetic_bootstrap_spec()).unwrap();
        let trust = synthetic_trust(&bootstrap.spec);
        let transaction = bootstrap.spec.transaction_id.clone();
        let empty_hash = format!("{:x}", Sha256::digest(b""));
        let one = format!(
            r#"{{"id":"one","name":"one.bin","sha256":"{}","size":{}}}"#,
            snapshot.sha256, snapshot.size
        );
        let two = format!(r#"{{"id":"two","name":"two.bin","sha256":"{empty_hash}","size":0}}"#);
        let raw = |first: &str, second: &str| {
            format!(
                r#"{{"aggregate_bytes":{},"expires_unix":4102444800,"file_count":2,"files":[{first},{second}],"transaction_id":"{}","version":1}}"#,
                snapshot.size, transaction
            )
        };
        let approved = raw(&one, &two);
        let reordered = raw(&two, &one);
        let parse = |bytes: &str| {
            parse_approved_manifest(
                bytes.as_bytes(),
                &format!("{:x}", Sha256::digest(bytes.as_bytes())),
                &transaction,
                1,
            )
            .unwrap()
        };
        let qualification = SourceQualification(SourceQualificationBinding::Exact {
            captured: captured.identity.clone(),
            bootstrap,
            trust,
            snapshots: [("one".to_owned(), snapshot.snapshot.identity())]
                .into_iter()
                .collect(),
            manifest_files: vec![
                (
                    "one".to_owned(),
                    "one.bin".to_owned(),
                    snapshot.size,
                    snapshot.sha256.clone(),
                ),
                ("two".to_owned(), "two.bin".to_owned(), 0, empty_hash),
            ],
            aggregate_bytes: snapshot.size,
        });
        qualification
            .validate_snapshot("one", &parse(&approved), snapshot)
            .unwrap();
        assert!(
            qualification
                .validate_snapshot("one", &parse(&reordered), snapshot)
                .is_err()
        );
    }

    #[test]
    fn bootstrap_rejects_network_and_unbounded_inputs_before_io() {
        let mut spec = synthetic_bootstrap_spec();
        spec.anchor = std::path::PathBuf::from(r"\\server\share\anchor");
        assert!(BootstrapGuard::new(spec).is_err());
        let mut spec = synthetic_bootstrap_spec();
        spec.manifest_name = "../manifest".to_owned();
        assert!(BootstrapGuard::new(spec).is_err());
        let mut spec = synthetic_bootstrap_spec();
        spec.expires_unix = 1;
        assert!(BootstrapGuard::new(spec).is_err());
        assert!(BootstrapGuard::new(synthetic_bootstrap_spec()).is_ok());
    }

    #[test]
    fn owned_qualification_requires_matching_trust_metadata() {
        let spec = synthetic_bootstrap_spec();
        let mut trust = synthetic_trust(&spec);
        trust.matches_spec(&spec).unwrap();
        std::sync::Arc::get_mut(&mut trust).unwrap().manifest_sha256 = "0".repeat(64);
        assert!(trust.matches_spec(&spec).is_err());
    }

    #[tokio::test]
    async fn bootstrap_timeout_retains_worker_and_poisoned_gate() {
        let mut bootstrap = BootstrapGuard::new(synthetic_bootstrap_spec()).unwrap();
        std::sync::Arc::get_mut(&mut bootstrap).unwrap().deadline =
            Instant::now() + Duration::from_millis(250);
        let worker = bootstrap.clone();
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let worker_gate = gate.clone();
        let (started, observed) = tokio::sync::oneshot::channel();
        let (finished, observed_finish) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let task = tokio::spawn(async move {
            worker
                .open_owned_inner(worker_gate, Duration::from_secs(3), move |_guard, check| {
                    check()?;
                    let _sent = started.send(());
                    waiting.recv()?;
                    let result = check();
                    let _sent = finished.send(());
                    result?;
                    eyre::bail!("synthetic worker must not proceed")
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), observed)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert!(bootstrap.check().is_err());
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        assert!(std::sync::Arc::strong_count(&bootstrap) >= 2);
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), observed_finish)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn bootstrap_cancelled_waiter_keeps_worker_guard_until_exit() {
        let bootstrap = BootstrapGuard::new(synthetic_bootstrap_spec()).unwrap();
        let weak = std::sync::Arc::downgrade(&bootstrap);
        let worker = bootstrap.clone();
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let worker_gate = gate.clone();
        let (started, observed) = tokio::sync::oneshot::channel();
        let (finished, observed_finish) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let task = tokio::spawn(async move {
            worker
                .open_owned_inner(worker_gate, Duration::from_secs(3), move |_guard, check| {
                    check()?;
                    let _ = started.send(());
                    waiting.recv()?;
                    let result = check();
                    let _ = finished.send(());
                    result?;
                    eyre::bail!("cancelled bootstrap must not proceed")
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), observed)
            .await
            .unwrap()
            .unwrap();
        bootstrap.control.revoke();
        task.abort();
        assert!(task.await.is_err());
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        drop(bootstrap);
        assert!(weak.upgrade().is_some());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), observed_finish)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    fn retained_evidence_fixture() -> (
        tempfile::TempDir,
        EvidenceInspectionInput,
        Vec<u8>,
        String,
        [u8; 32],
        [u8; 32],
    ) {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
            KeyUsagePurpose,
        };
        let root = tempfile::tempdir().unwrap();
        let anchor = create_synthetic_private_directory(&root.path().join("anchor")).unwrap();
        let anchor_identity = directory_identity(&anchor).unwrap();
        let config =
            create_synthetic_private_directory(&root.path().join("anchor/config")).unwrap();
        let config_identity = directory_identity(&config).unwrap();
        let _snapshot =
            create_synthetic_private_directory(&root.path().join("anchor/snapshots")).unwrap();
        let sources =
            create_synthetic_private_directory(&root.path().join("anchor/sources")).unwrap();
        let sources_id = directory_identity(&sources).unwrap();
        let mut source = create_private_file(&sources, sources_id, "source.bin").unwrap();
        source.file_mut().write_all(b"x").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let server_key = KeyPair::generate().unwrap();
        let mut server_params = CertificateParams::new(vec!["100.64.0.1".to_owned()]).unwrap();
        server_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        server_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
        let cert_bytes = server_cert.der().as_ref();
        let root_bytes = ca_cert.der().as_ref();
        let key_bytes = server_key.serialize_der();
        let server_pin: [u8; 32] = Sha256::digest(cert_bytes).into();
        let client_pin = [1_u8; 32];
        let file_hash = format!("{:x}", Sha256::digest(b"x"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let manifest = format!(r#"{{"aggregate_bytes":1,"expires_unix":4102444800,"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{file_hash}","size":1}}],"transaction_id":"{transaction}","version":1}}"#).into_bytes();
        let digest = format!("{:x}", Sha256::digest(&manifest));
        let map_text = format!(
            r#"{{"version":1,"transaction_id":"{transaction}","manifest_sha256":"{digest}","sources":[{{"id":"one","components":["source.bin"],"snapshot_name":"snapshot.bin"}}]}}"#
        );
        let map_bytes = map_text.as_bytes();
        let spec = |name: &str, bytes: &[u8]| EvidenceFileSpec {
            name: name.to_owned(),
            sha256: format!("{:x}", Sha256::digest(bytes)),
        };
        let policy = SourcePolicyFile {
            version: 1,
            protocol: super::super::reverse_session::REVERSE_PROTOCOL.to_owned(),
            direction: "windows-to-linux".to_owned(),
            transaction_id: transaction.to_owned(),
            manifest_sha256: digest.clone(),
            client_pin: "01".repeat(32),
            server_pin: format!("{:x}", Sha256::digest(cert_bytes)),
            target: "100.64.0.1:1234".to_owned(),
            source_components: vec!["sources".to_owned()],
            snapshot_components: vec!["snapshots".to_owned()],
            process_user_sid_sha256: format!("{:x}", Sha256::digest(process_user_sid().unwrap())),
            map: spec("map.json", map_bytes),
            server_certificate: spec("server.der", cert_bytes),
            client_trust_root: spec("client-ca.der", root_bytes),
            server_key: spec("server.pk8", &key_bytes),
        };
        let config_bytes = facet_json::to_string(&policy).unwrap().into_bytes();
        for (name, bytes) in [
            ("map.json", &map_bytes[..]),
            ("server.der", cert_bytes),
            ("client-ca.der", root_bytes),
            ("server.pk8", &key_bytes[..]),
            ("config.json", &config_bytes[..]),
        ] {
            let mut file = create_private_file(&config, config_identity, name).unwrap();
            file.file_mut().write_all(bytes).unwrap();
            file.file_mut().sync_all().unwrap();
        }
        let input = EvidenceInspectionInput {
            anchor,
            anchor_identity,
            config_components: vec!["config".to_owned()],
            config_name: "config.json".to_owned(),
            config_sha256: format!("{:x}", Sha256::digest(&config_bytes)),
        };
        (root, input, manifest, digest, client_pin, server_pin)
    }

    #[tokio::test]
    async fn retained_evidence_binds_manifest_map_snapshot_endpoint_and_tls() {
        let (_root, input, manifest, digest, client_pin, server_pin) = retained_evidence_fixture();
        let mut evidence = inspect_source_evidence(
            input,
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let target = super::super::proxy::LocalDirectTarget::new(
            "100.64.0.1:1234".parse().unwrap(),
            server_pin,
            client_pin,
        )
        .unwrap();
        let map_digest = evidence.map.digest.clone();
        let map_identity = evidence.map.identity;
        let parent_identity = evidence.snapshot_chain.leaf().unwrap().1;
        let binding = SourceEvidenceBinding {
            manifest: &manifest,
            digest: &digest,
            client_pin: &client_pin,
            server_pin: &server_pin,
            target: &target,
            map_digest: &map_digest,
            map_identity,
            snapshot_parent: parent_identity,
        };
        evidence.recheck(&binding, &|| Ok(())).unwrap();
        let endpoint = evidence.server_endpoint(&|| Ok(())).unwrap();
        target
            .check_server(target.bind_address(), &endpoint)
            .unwrap();
        let wrong_parent = SourceEvidenceBinding {
            snapshot_parent: FileIdentity {
                volume_serial: 0,
                file_index: 1,
            },
            ..binding
        };
        assert!(evidence.recheck(&wrong_parent, &|| Ok(())).is_err());
        let wrong_map = SourceEvidenceBinding {
            snapshot_parent: parent_identity,
            map_identity: FileIdentity {
                volume_serial: 0,
                file_index: 1,
            },
            ..wrong_parent
        };
        assert!(evidence.recheck(&wrong_map, &|| Ok(())).is_err());
        let wrong_pin = [7_u8; 32];
        let wrong_binding = SourceEvidenceBinding {
            map_identity,
            server_pin: &wrong_pin,
            ..wrong_map
        };
        assert!(evidence.recheck(&wrong_binding, &|| Ok(())).is_err());
        let wrong_target = super::super::proxy::LocalDirectTarget::new(
            "100.64.0.2:1234".parse().unwrap(),
            server_pin,
            client_pin,
        )
        .unwrap();
        let wrong_binding = SourceEvidenceBinding {
            server_pin: &server_pin,
            target: &wrong_target,
            ..wrong_binding
        };
        assert!(evidence.recheck(&wrong_binding, &|| Ok(())).is_err());
    }

    #[tokio::test]
    async fn retained_evidence_rejects_wrong_config_and_anchor() {
        let (_root, mut input, _manifest, _digest, _client, _server) = retained_evidence_fixture();
        input.config_sha256 = "0".repeat(64);
        assert!(
            inspect_source_evidence(
                input,
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
        let (_root, mut input, _manifest, _digest, _client, _server) = retained_evidence_fixture();
        input.anchor_identity.file_index ^= 1;
        assert!(
            inspect_source_evidence(
                input,
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn owned_phase_revocation_after_blocked_checkpoint_stops_inspection() {
        let (_root, input, manifest, digest, _client, _server) = retained_evidence_fixture();
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest,
            manifest_sha256: digest,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        let owner = OwnedPhase::new(&input, &approval).unwrap();
        let evidence = inspect_source_evidence(
            input,
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let blocked = std::sync::Mutex::new(Some((started, waiting)));
        let worker_owner = owner.clone();
        let task = tokio::spawn(async move {
            inspect_selected_sources_inner(
                evidence,
                approval,
                super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3),
                Some(worker_owner),
                || Ok(()),
                move || {
                    if let Some((started, waiting)) = blocked.lock().unwrap().take() {
                        let _sent = started.send(());
                        waiting.recv()?;
                    }
                    Ok(())
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        owner.control.revoke();
        release.send(()).unwrap();
        assert!(task.await.unwrap().is_err());
        assert!(owner.check().is_err());
    }

    #[test]
    fn owned_phase_rejects_oversized_approval_before_copy() {
        let (_root, input, mut manifest, digest, _client, _server) = retained_evidence_fixture();
        manifest.resize(MAX_MANIFEST_BYTES + 1, b' ');
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest,
            manifest_sha256: digest,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        assert!(OwnedPhase::new(&input, &approval).is_err());
    }

    #[test]
    fn owned_phase_rejects_expired_manifest_before_policy_inspection() {
        let (_root, input, manifest, _digest, _client, _server) = retained_evidence_fixture();
        let expired = String::from_utf8(manifest)
            .unwrap()
            .replace("4102444800", "1")
            .into_bytes();
        let approval = SourceInspectionApproval {
            manifest_sha256: format!("{:x}", Sha256::digest(&expired)),
            manifest_bytes: expired,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        assert!(OwnedPhase::new(&input, &approval).is_err());
    }

    #[tokio::test]
    async fn owned_phase_deadline_retains_blocked_worker_and_poisons_gate() {
        let (_root, input, manifest, digest, _client, _server) = retained_evidence_fixture();
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest,
            manifest_sha256: digest,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        let mut owner = OwnedPhase::new(&input, &approval).unwrap();
        std::sync::Arc::get_mut(&mut owner.guard).unwrap().deadline =
            Instant::now() + Duration::from_millis(250);
        let worker_owner = owner.clone();
        let timer = owner.clone();
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let worker_gate = gate.clone();
        let (started, observed) = tokio::sync::oneshot::channel();
        let (finished, observed_finish) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let task = tokio::spawn(async move {
            timer
                .within_deadline(inspect_source_evidence_inner(
                    input,
                    worker_gate,
                    Duration::from_secs(3),
                    Some(worker_owner),
                    move || {
                        let _sent = started.send(());
                        waiting.recv()?;
                        let _sent = finished.send(());
                        Ok(())
                    },
                ))
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), observed)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert!(owner.check().is_err());
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        assert!(std::sync::Arc::strong_count(&owner.guard) >= 2);
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), observed_finish)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn owned_phase_distinguishes_service_stop_from_external_cancellation() {
        let (_root, input, manifest, digest, _client, _server) = retained_evidence_fixture();
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest,
            manifest_sha256: digest,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        let owner = OwnedPhase::new(&input, &approval).unwrap();
        let service_control = owner.control.clone();
        let normal = owner
            .within_deadline(async move {
                service_control.synthetic_service_stop();
                Ok(7)
            })
            .await;
        assert_eq!(normal.unwrap(), 7);
        let cancelled = OwnedPhase::new(&input, &approval).unwrap();
        let cancel_control = cancelled.control.clone();
        assert!(
            cancelled
                .within_deadline(async move {
                    cancel_control.revoke();
                    Ok(7)
                })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn owned_phase_monitor_allows_an_active_request() {
        let (_root, input, manifest, digest, _client, _server) = retained_evidence_fixture();
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest,
            manifest_sha256: digest,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        let owner = OwnedPhase::new(&input, &approval).unwrap();
        let control = owner.control.clone();
        assert!(
            owner
                .within_deadline(async move {
                    control
                        .synthetic_hold_request(Duration::from_millis(600))
                        .await
                })
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn owned_phase_rejects_failed_request_followed_by_service_stop() {
        let (_root, input, manifest, digest, _client, _server) = retained_evidence_fixture();
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest,
            manifest_sha256: digest,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        let owner = OwnedPhase::new(&input, &approval).unwrap();
        let control = owner.control.clone();
        assert!(
            owner
                .within_deadline(async move {
                    control.synthetic_failed_request_then_stop();
                    Ok(7)
                })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn selected_source_worker_inspects_and_captures_approved_root() {
        let (root, input, manifest, digest, _client, _server) = retained_evidence_fixture();
        let evidence = inspect_source_evidence(
            input,
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest,
            manifest_sha256: digest,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        let inspected = inspect_selected_sources(
            evidence,
            approval,
            super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let captured = inspected
            .capture(
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        std::fs::rename(
            root.path().join("anchor/sources"),
            root.path().join("anchor/renamed-sources"),
        )
        .unwrap();
        assert!(captured.require_serving_qualification().is_err());
    }

    async fn interrupted_selected_source_worker_retains_open_file(cancel: bool) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (root, input, manifest, digest, _client, _server) = retained_evidence_fixture();
        let source_path = root.path().join("anchor/sources/source.bin");
        let evidence = inspect_source_evidence(
            input,
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let approval = SourceInspectionApproval {
            manifest_bytes: manifest,
            manifest_sha256: digest,
            transaction_id: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let worker_gate = gate.clone();
        let (started, observed) = tokio::sync::oneshot::channel();
        let started = std::sync::Mutex::new(Some(started));
        let (release, waiting) = std::sync::mpsc::channel();
        let waiting = std::sync::Mutex::new(waiting);
        let notified = AtomicBool::new(false);
        let path = source_path.clone();
        let budget = if cancel {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(150)
        };
        let task = tokio::spawn(async move {
            inspect_selected_sources_inner(
                evidence,
                approval,
                super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
                worker_gate,
                budget,
                None,
                || Ok(()),
                move || {
                    if !notified.load(Ordering::SeqCst)
                        && OpenOptions::new()
                            .write(true)
                            .share_mode(0)
                            .open(&path)
                            .is_err()
                    {
                        notified.store(true, Ordering::SeqCst);
                        started
                            .lock()
                            .map_err(|_error| eyre::eyre!("test signal unavailable"))?
                            .take()
                            .ok_or_else(|| eyre::eyre!("test signal missing"))?
                            .send(())
                            .map_err(|_error| eyre::eyre!("test receiver gone"))?;
                        waiting
                            .lock()
                            .map_err(|_error| eyre::eyre!("test wait unavailable"))?
                            .recv()?;
                    }
                    Ok(())
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        if cancel {
            task.abort();
            assert!(task.await.is_err());
        } else {
            assert!(task.await.unwrap().is_err());
        }
        assert!(
            OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(&source_path)
                .is_err()
        );
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(&source_path)
                .is_err()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_selected_source_worker_retains_open_file() {
        interrupted_selected_source_worker_retains_open_file(true).await;
    }

    #[tokio::test]
    async fn timed_out_selected_source_worker_retains_open_file() {
        interrupted_selected_source_worker_retains_open_file(false).await;
    }

    #[tokio::test]
    async fn cancelled_evidence_inspection_retains_open_config_until_worker_exits() {
        let (root, input, _manifest, _digest, _client, _server) = retained_evidence_fixture();
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let worker_gate = gate.clone();
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let task = tokio::spawn(async move {
            inspect_source_evidence_inner(
                input,
                worker_gate,
                Duration::from_secs(3),
                None,
                move || {
                    started
                        .send(())
                        .map_err(|_error| eyre::eyre!("test waiter unavailable"))?;
                    wait.recv()?;
                    Ok(())
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert!(task.await.is_err());
        let config = root.path().join("anchor/config/config.json");
        assert!(
            OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(&config)
                .is_err()
        );
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if OpenOptions::new()
                    .write(true)
                    .share_mode(0)
                    .open(&config)
                    .is_ok()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileMappingW(
            file: *mut std::ffi::c_void,
            attributes: *const std::ffi::c_void,
            protect: u32,
            size_high: u32,
            size_low: u32,
            name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn MapViewOfFile(
            mapping: *mut std::ffi::c_void,
            access: u32,
            offset_high: u32,
            offset_low: u32,
            length: usize,
        ) -> *mut std::ffi::c_void;
        fn UnmapViewOfFile(address: *const std::ffi::c_void) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    struct WritableMapping {
        mapping: *mut std::ffi::c_void,
        view: *mut std::ffi::c_void,
    }

    impl Drop for WritableMapping {
        fn drop(&mut self) {
            // SAFETY: both are live objects owned by this fixture and are
            // released once after all use of the mapped view has stopped.
            unsafe {
                let _unmapped = UnmapViewOfFile(self.view.cast_const());
                let _closed = CloseHandle(self.mapping);
            }
        }
    }

    fn manifest(id: &str, contents: &[u8]) -> ApprovedManifest {
        let file_hash = format!("{:x}", Sha256::digest(contents));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":{},"expires_unix":4102444800,"file_count":1,"files":[{{"id":"{id}","name":"fixture.bin","sha256":"{file_hash}","size":{}}}],"transaction_id":"{transaction}","version":1}}"#,
            contents.len(),
            contents.len()
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        parse_approved_manifest(raw.as_bytes(), &digest, transaction, 1).unwrap()
    }

    fn worker_fixture() -> (tempfile::TempDir, BoundSnapshotPreparation) {
        let root = tempfile::tempdir().unwrap();
        let parent = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut source = create_private_file(&parent, parent_id, "source.bin").unwrap();
        source.file_mut().write_all(b"synthetic source").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        let mut map_file = create_private_file(&parent, parent_id, "map.json").unwrap();
        let file_hash = format!("{:x}", Sha256::digest(b"synthetic source"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":16,"expires_unix":4102444800,"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{file_hash}","size":16}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let map = format!(
            r#"{{"version":1,"transaction_id":"{transaction}","manifest_sha256":"{digest}","sources":[{{"id":"one","components":["source.bin"],"snapshot_name":"snapshot.bin"}}]}}"#
        );
        let map_digest = format!("{:x}", Sha256::digest(map.as_bytes()));
        map_file.file_mut().write_all(map.as_bytes()).unwrap();
        map_file.file_mut().sync_all().unwrap();
        drop(map_file);
        let inspected = InspectedSourceMap::inspect(
            File::open(root.path().join("private/map.json")).unwrap(),
            raw.as_bytes(),
            &digest,
            transaction,
            &map_digest,
        )
        .unwrap();
        let sources = inspected.inspect_sources(&parent, parent_id).unwrap();
        let prepared = sources.capture_all(&parent, parent_id).unwrap();
        (root, prepared)
    }

    fn capture_worker_fixture() -> (
        tempfile::TempDir,
        File,
        FileIdentity,
        BoundSourcePreparation,
    ) {
        let root = tempfile::tempdir().unwrap();
        let parent = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut source = create_private_file(&parent, parent_id, "source.bin").unwrap();
        source.file_mut().write_all(b"synthetic source").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        let mut map_file = create_private_file(&parent, parent_id, "map.json").unwrap();
        let file_hash = format!("{:x}", Sha256::digest(b"synthetic source"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":16,"expires_unix":4102444800,"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{file_hash}","size":16}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let map = format!(
            r#"{{"version":1,"transaction_id":"{transaction}","manifest_sha256":"{digest}","sources":[{{"id":"one","components":["source.bin"],"snapshot_name":"snapshot.bin"}}]}}"#
        );
        let map_digest = format!("{:x}", Sha256::digest(map.as_bytes()));
        map_file.file_mut().write_all(map.as_bytes()).unwrap();
        map_file.file_mut().sync_all().unwrap();
        drop(map_file);
        let inspected = InspectedSourceMap::inspect(
            File::open(root.path().join("private/map.json")).unwrap(),
            raw.as_bytes(),
            &digest,
            transaction,
            &map_digest,
        )
        .unwrap();
        let prepared = inspected.inspect_sources(&parent, parent_id).unwrap();
        (root, parent, parent_id, prepared)
    }

    struct WorkerDropFlag(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Drop for WorkerDropFlag {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct SyntheticEvidence {
        dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
        fail: bool,
    }

    impl source_evidence_sealed::Sealed for SyntheticEvidence {}
    impl SourcePlatformEvidence for SyntheticEvidence {
        fn recheck(
            &mut self,
            binding: &SourceEvidenceBinding<'_>,
            check: &dyn Fn() -> Result<()>,
        ) -> Result<()> {
            check()?;
            ensure!(
                !self.fail
                    && binding.client_pin == &[1; 32]
                    && binding.server_pin == &[2; 32]
                    && *binding.target == synthetic_target(),
                "synthetic evidence mismatch"
            );
            ensure!(
                format!("{:x}", Sha256::digest(binding.manifest)) == binding.digest,
                "synthetic manifest mismatch"
            );
            check()
        }
    }

    fn synthetic_target() -> super::super::proxy::LocalDirectTarget {
        super::super::proxy::LocalDirectTarget::new(
            "100.64.0.1:1234".parse().unwrap(),
            [2; 32],
            [1; 32],
        )
        .unwrap()
    }

    impl Drop for SyntheticEvidence {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    async fn constructor_fixture(
        fail: bool,
    ) -> (
        tempfile::TempDir,
        CapturedBoundSnapshots<SyntheticEvidence>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        let (root, parent, parent_id, prepared) = capture_worker_fixture();
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let captured = capture_bound_snapshots(
            prepared,
            parent,
            parent_id,
            SyntheticEvidence {
                dropped: dropped.clone(),
                fail,
            },
            super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        (root, captured, dropped)
    }

    fn two_id_source_fixture() -> (
        tempfile::TempDir,
        File,
        FileIdentity,
        BoundSourcePreparation,
    ) {
        let root = tempfile::tempdir().unwrap();
        let parent = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        for (name, bytes) in [("a.bin", &b"A"[..]), ("b.bin", &b"BC"[..])] {
            let mut file = create_private_file(&parent, parent_id, name).unwrap();
            file.file_mut().write_all(bytes).unwrap();
            file.file_mut().sync_all().unwrap();
        }
        let a_hash = format!("{:x}", Sha256::digest(b"A"));
        let b_hash = format!("{:x}", Sha256::digest(b"BC"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":3,"expires_unix":4102444800,"file_count":2,"files":[{{"id":"a","name":"a.bin","sha256":"{a_hash}","size":1}},{{"id":"b","name":"b.bin","sha256":"{b_hash}","size":2}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let map = format!(
            r#"{{"version":1,"transaction_id":"{transaction}","manifest_sha256":"{digest}","sources":[{{"id":"a","components":["a.bin"],"snapshot_name":"asnap.bin"}},{{"id":"b","components":["b.bin"],"snapshot_name":"bsnap.bin"}}]}}"#
        );
        let mut map_file = create_private_file(&parent, parent_id, "map.json").unwrap();
        map_file.file_mut().write_all(map.as_bytes()).unwrap();
        map_file.file_mut().sync_all().unwrap();
        drop(map_file);
        let inspected = InspectedSourceMap::inspect(
            File::open(root.path().join("private/map.json")).unwrap(),
            raw.as_bytes(),
            &digest,
            transaction,
            &format!("{:x}", Sha256::digest(map.as_bytes())),
        )
        .unwrap();
        let prepared = inspected.inspect_sources(&parent, parent_id).unwrap();
        (root, parent, parent_id, prepared)
    }

    async fn two_id_constructor_fixture()
    -> (tempfile::TempDir, CapturedBoundSnapshots<SyntheticEvidence>) {
        let (root, parent, parent_id, prepared) = two_id_source_fixture();
        let captured = capture_bound_snapshots(
            prepared,
            parent,
            parent_id,
            SyntheticEvidence {
                dropped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                fail: false,
            },
            super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        (root, captured)
    }

    #[test]
    fn multi_source_capture_rechecks_earlier_original_after_all_snapshots() {
        let (root, parent, parent_id, prepared) = two_id_source_fixture();
        let names = vec![
            ("a".to_owned(), "asnap.bin".to_owned()),
            ("b".to_owned(), "bsnap.bin".to_owned()),
        ];
        let result = prepared.sources.capture_all_checked_inner(
            &parent,
            parent_id,
            names,
            &|| Ok(()),
            |sources| {
                // Model an earlier original whose retained identity no longer
                // matches after the later snapshot has completed.
                sources
                    .sources
                    .get_mut("a")
                    .unwrap()
                    .source
                    .identity
                    .file_index ^= 1;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(root.path().join("private/asnap.bin").is_file());
        assert!(root.path().join("private/bsnap.bin").is_file());
    }

    #[tokio::test]
    async fn bound_server_constructor_accepts_two_ids_and_rejects_swapped_snapshots() {
        let (_root, captured) = two_id_constructor_fixture().await;
        assert!(
            construct_bound_server(
                captured,
                SourceQualification::synthetic(),
                [1; 32],
                [2; 32],
                synthetic_target(),
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_ok()
        );
        let (_root, mut captured) = two_id_constructor_fixture().await;
        let a = captured.prepared.snapshots.snapshots.remove("a").unwrap();
        let b = captured.prepared.snapshots.snapshots.remove("b").unwrap();
        captured
            .prepared
            .snapshots
            .snapshots
            .insert("a".to_owned(), b);
        captured
            .prepared
            .snapshots
            .snapshots
            .insert("b".to_owned(), a);
        assert!(
            construct_bound_server(
                captured,
                SourceQualification::synthetic(),
                [1; 32],
                [2; 32],
                synthetic_target(),
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn bound_server_constructor_retains_evidence_until_server_drops() {
        let (_root, captured, dropped) = constructor_fixture(false).await;
        let server = construct_bound_server(
            captured,
            SourceQualification::synthetic(),
            [1; 32],
            [2; 32],
            synthetic_target(),
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
        drop(server);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn bound_server_constructor_rejects_mismatched_snapshot_and_manifest() {
        let (_root, mut captured, _dropped) = constructor_fixture(false).await;
        let snapshot = captured.prepared.snapshots.snapshots.remove("one").unwrap();
        captured
            .prepared
            .snapshots
            .snapshots
            .insert("wrong".to_owned(), snapshot);
        assert!(
            construct_bound_server(
                captured,
                SourceQualification::synthetic(),
                [1; 32],
                [2; 32],
                synthetic_target(),
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
        let (_root, mut captured, _dropped) = constructor_fixture(false).await;
        captured.prepared.map.manifest_bytes.push(b' ');
        assert!(
            construct_bound_server(
                captured,
                SourceQualification::synthetic(),
                [1; 32],
                [2; 32],
                synthetic_target(),
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn bound_server_constructor_rejects_changed_evidence_and_zero_budget() {
        let (_root, captured, _dropped) = constructor_fixture(true).await;
        assert!(
            construct_bound_server(
                captured,
                SourceQualification::synthetic(),
                [1; 32],
                [2; 32],
                synthetic_target(),
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
        let (_root, captured, _dropped) = constructor_fixture(false).await;
        assert!(
            construct_bound_server(
                captured,
                SourceQualification::synthetic(),
                [1; 32],
                [2; 32],
                synthetic_target(),
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::ZERO
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn bound_server_constructor_rejects_unapproved_endpoint_or_pins() {
        let (_root, captured, _dropped) = constructor_fixture(false).await;
        let wrong_target = super::super::proxy::LocalDirectTarget::new(
            "100.64.0.2:1234".parse().unwrap(),
            [2; 32],
            [1; 32],
        )
        .unwrap();
        assert!(
            construct_bound_server(
                captured,
                SourceQualification::synthetic(),
                [1; 32],
                [2; 32],
                wrong_target,
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
        let (_root, captured, _dropped) = constructor_fixture(false).await;
        assert!(
            construct_bound_server(
                captured,
                SourceQualification::synthetic(),
                [3; 32],
                [2; 32],
                synthetic_target(),
                super::super::blocking_io::BlockingIoGate::default(),
                Duration::from_secs(3)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn bound_server_constructor_cancelled_worker_keeps_resources() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (root, captured, dropped) = constructor_fixture(false).await;
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let worker_gate = gate.clone();
        let (started, observed) = tokio::sync::oneshot::channel();
        let started = std::sync::Mutex::new(Some(started));
        let (release, blocked) = std::sync::mpsc::channel();
        let first = AtomicBool::new(true);
        let task = tokio::spawn(async move {
            construct_bound_server_inner(
                captured,
                SourceQualification::synthetic(),
                [1; 32],
                [2; 32],
                synthetic_target(),
                worker_gate,
                Duration::from_secs(3),
                None,
                move || {
                    if first.swap(false, Ordering::SeqCst) {
                        let sender = started
                            .lock()
                            .map_err(|_| eyre::eyre!("start signal unavailable"))?
                            .take()
                            .ok_or_else(|| eyre::eyre!("start signal missing"))?;
                        sender
                            .send(())
                            .map_err(|_| eyre::eyre!("start signal receiver unavailable"))?;
                        blocked.recv()?;
                    }
                    Ok(())
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert!(task.await.is_err());
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(File::open(root.path().join("private/snapshot.bin")).is_err());
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
    }

    struct BlockingEvidence {
        active: std::sync::Arc<std::sync::atomic::AtomicBool>,
        dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
        started: Option<tokio::sync::oneshot::Sender<()>>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl Drop for BlockingEvidence {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl source_evidence_sealed::Sealed for BlockingEvidence {}
    impl SourcePlatformEvidence for BlockingEvidence {
        fn recheck(
            &mut self,
            _binding: &SourceEvidenceBinding<'_>,
            check: &dyn Fn() -> Result<()>,
        ) -> Result<()> {
            check()?;
            if self.active.load(std::sync::atomic::Ordering::SeqCst) {
                self.started
                    .take()
                    .ok_or_else(|| eyre::eyre!("missing synthetic start"))?
                    .send(())
                    .map_err(|_error| eyre::eyre!("synthetic receiver gone"))?;
                self.release.recv()?;
            }
            check()
        }
    }

    async fn interrupted_prebind_check_retains_transaction(cancel: bool) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (root, parent, parent_id, prepared) = capture_worker_fixture();
        let active = std::sync::Arc::new(AtomicBool::new(false));
        let dropped = std::sync::Arc::new(AtomicBool::new(false));
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let evidence = BlockingEvidence {
            active: active.clone(),
            dropped: dropped.clone(),
            started: Some(started),
            release: waiting,
        };
        let captured = capture_bound_snapshots(
            prepared,
            parent,
            parent_id,
            evidence,
            super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let bound = construct_bound_server(
            captured,
            SourceQualification::synthetic(),
            [1; 32],
            [2; 32],
            synthetic_target(),
            super::super::blocking_io::BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        active.store(true, Ordering::SeqCst);
        let gate = super::super::blocking_io::BlockingIoGate::default();
        let worker_gate = gate.clone();
        let budget = if cancel {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(100)
        };
        let task =
            tokio::spawn(async move { bound.recheck_before_serving(worker_gate, budget).await });
        tokio::time::timeout(Duration::from_secs(3), observed)
            .await
            .unwrap()
            .unwrap();
        if cancel {
            task.abort();
            assert!(task.await.is_err());
        } else {
            assert!(task.await.unwrap().is_err());
        }
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(File::open(root.path().join("private/snapshot.bin")).is_err());
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_prebind_check_retains_all_sources() {
        interrupted_prebind_check_retains_transaction(true).await;
    }

    #[tokio::test]
    async fn timed_out_prebind_check_retains_all_sources() {
        interrupted_prebind_check_retains_transaction(false).await;
    }

    #[test]
    fn checked_writer_stops_after_partial_write_when_checkpoint_fails() {
        struct ShortWriter(std::rc::Rc<std::cell::Cell<usize>>);
        impl Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.set(self.0.get() + 1);
                Ok(bytes.len().min(1))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let writes = std::rc::Rc::new(std::cell::Cell::new(0));
        let checks = std::cell::Cell::new(0);
        let check = || -> Result<()> {
            checks.set(checks.get() + 1);
            ensure!(checks.get() < 2, "synthetic cancellation");
            Ok(())
        };
        let mut writer = CheckedWriter {
            inner: ShortWriter(writes.clone()),
            check: &check,
        };
        assert!(writer.write_all(b"synthetic").is_err());
        assert_eq!(writes.get(), 1);
    }

    #[test]
    fn private_creation_checks_cancellation_before_create() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let checks = std::cell::Cell::new(0);
        let check = || -> Result<()> {
            checks.set(checks.get() + 1);
            ensure!(checks.get() < 4, "synthetic cancellation");
            Ok(())
        };
        assert!(create_private_file_checked(&parent, parent_id, "snapshot.bin", &check).is_err());
        assert_eq!(checks.get(), 4);
        assert!(!private_path.join("snapshot.bin").exists());
    }

    #[tokio::test]
    async fn snapshot_worker_success_retains_guard_and_never_authorizes_serving() {
        use super::super::blocking_io::BlockingIoGate;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        let (_root, prepared) = worker_fixture();
        let dropped = std::sync::Arc::new(AtomicBool::new(false));
        let result = recheck_bound_snapshots(
            prepared,
            WorkerDropFlag(dropped.clone()),
            BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(result.require_serving_qualification().is_err());
        drop(result);
        assert!(dropped.load(Ordering::SeqCst));
    }

    async fn interrupted_snapshot_worker_retains_resources(cancel: bool) {
        use super::super::blocking_io::BlockingIoGate;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        let (root, prepared) = worker_fixture();
        let dropped = std::sync::Arc::new(AtomicBool::new(false));
        let gate = BlockingIoGate::default();
        let worker_gate = gate.clone();
        let worker_dropped = dropped.clone();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, started_rx) = tokio::sync::oneshot::channel::<()>();
        let budget = if cancel {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(100)
        };
        let task = tokio::spawn(async move {
            recheck_bound_snapshots_inner(
                prepared,
                WorkerDropFlag(worker_dropped),
                worker_gate,
                budget,
                move || {
                    let _sent = started.send(());
                    wait.recv()?;
                    Ok(())
                },
            )
            .await
        });
        started_rx.await.unwrap();
        if cancel {
            task.abort();
            assert!(task.await.is_err());
        } else {
            assert!(task.await.unwrap().is_err());
        }
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(File::open(root.path().join("private/snapshot.bin")).is_err());
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
    }

    #[tokio::test]
    async fn timed_out_snapshot_worker_retains_resources_until_io_settles() {
        interrupted_snapshot_worker_retains_resources(false).await;
    }

    #[tokio::test]
    async fn cancelled_snapshot_worker_retains_resources_until_io_settles() {
        interrupted_snapshot_worker_retains_resources(true).await;
    }

    #[tokio::test]
    async fn capture_worker_success_retains_guard_and_never_authorizes_serving() {
        use super::super::blocking_io::BlockingIoGate;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        let (_root, parent, parent_id, prepared) = capture_worker_fixture();
        let dropped = std::sync::Arc::new(AtomicBool::new(false));
        let captured = capture_bound_snapshots(
            prepared,
            parent,
            parent_id,
            WorkerDropFlag(dropped.clone()),
            super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
            BlockingIoGate::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert!(!dropped.load(Ordering::SeqCst));
        let captured = captured
            .recheck_owned(BlockingIoGate::default(), Duration::from_secs(3))
            .await
            .unwrap();
        assert!(captured.require_serving_qualification().is_err());
        drop(captured);
        assert!(dropped.load(Ordering::SeqCst));
    }

    async fn interrupted_capture_worker_retains_resources(cancel: bool) {
        use super::super::blocking_io::BlockingIoGate;
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        let (root, parent, parent_id, prepared) = capture_worker_fixture();
        let snapshot_path = root.path().join("private/snapshot.bin");
        let hook_path = snapshot_path.clone();
        let dropped = std::sync::Arc::new(AtomicBool::new(false));
        let worker_dropped = dropped.clone();
        let gate = BlockingIoGate::default();
        let worker_gate = gate.clone();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, started_rx) = tokio::sync::oneshot::channel::<()>();
        let wait = std::sync::Mutex::new(Some(wait));
        let started = std::sync::Mutex::new(Some(started));
        let budget = if cancel {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(2)
        };
        let task = tokio::spawn(async move {
            capture_bound_snapshots_inner(
                prepared,
                parent,
                parent_id,
                WorkerDropFlag(worker_dropped),
                super::super::reverse_server::ReversePreRuntimeProof::synthetic(),
                worker_gate,
                budget,
                None,
                move || {
                    if File::open(&hook_path).is_err_and(|error| error.raw_os_error() == Some(32)) {
                        if let Some(wait) = wait
                            .lock()
                            .map_err(|_error| eyre::eyre!("fixture lock failed"))?
                            .take()
                        {
                            if let Some(started) = started
                                .lock()
                                .map_err(|_error| eyre::eyre!("fixture lock failed"))?
                                .take()
                            {
                                let _sent = started.send(());
                            }
                            wait.recv()?;
                        }
                    }
                    Ok(())
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(3), started_rx)
            .await
            .unwrap()
            .unwrap();
        if cancel {
            task.abort();
            assert!(task.await.is_err());
        } else {
            assert!(task.await.unwrap().is_err());
        }
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(File::open(&snapshot_path).is_err());
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(std::fs::read(&snapshot_path).unwrap(), b"");
        assert!(gate.run(Duration::from_secs(1), || Ok(())).await.is_err());
    }

    #[tokio::test]
    async fn timed_out_capture_worker_keeps_guard_until_pending_work_settles() {
        interrupted_capture_worker_retains_resources(false).await;
    }

    #[tokio::test]
    async fn cancelled_capture_worker_keeps_guard_until_pending_work_settles() {
        interrupted_capture_worker_retains_resources(true).await;
    }

    #[test]
    fn matching_file_is_inspected_but_never_qualified() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fixture.bin");
        std::fs::write(&path, b"synthetic source").unwrap();
        let approved = manifest("one", b"synthetic source");
        let entry = approved.files().next().unwrap();
        let mut inspected =
            InspectedWindowsSource::inspect(File::open(&path).unwrap(), entry).unwrap();
        inspected.recheck(entry).unwrap();
        assert!(inspected.require_serving_qualification().is_err());
        let other = manifest("other", b"synthetic source");
        assert!(inspected.recheck(other.files().next().unwrap()).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"synthetic source");
    }

    #[test]
    fn debug_does_not_disclose_source_details() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("synthetic-private-name.bin");
        std::fs::write(&path, b"synthetic source").unwrap();
        let approved = manifest("private_file_id", b"synthetic source");
        let entry = approved.files().next().unwrap();
        let inspected = InspectedWindowsSource::inspect(File::open(&path).unwrap(), entry).unwrap();
        let debug = format!("{inspected:?}");
        assert_eq!(debug, "InspectedWindowsSource { .. }");
        assert!(!debug.contains("synthetic-private-name"));
        assert!(!debug.contains(entry.id()));
        assert!(!debug.contains(entry.sha256()));
        assert!(!debug.contains("synthetic source"));
    }

    #[test]
    fn private_snapshot_verifies_and_retains_exclusive_file() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let source_path = root.path().join("source.bin");
        std::fs::write(&source_path, b"synthetic source").unwrap();
        let approved = manifest("one", b"synthetic source");
        let entry = approved.files().next().unwrap();
        let mut source = File::open(&source_path).unwrap();
        let mut captured = InspectedPrivateSnapshot::capture(
            &parent,
            parent_id,
            "snapshot.bin",
            &mut source,
            entry,
        )
        .unwrap();
        captured.recheck(entry).unwrap();
        assert!(captured.require_serving_qualification().is_err());
        assert!(File::open(private_path.join("snapshot.bin")).is_err());
        let debug = format!("{captured:?}");
        assert_eq!(debug, "InspectedPrivateSnapshot { .. }");
        assert!(!debug.contains(entry.sha256()));
        assert!(!debug.contains("snapshot.bin"));
        drop(captured);
        assert_eq!(
            std::fs::read(private_path.join("snapshot.bin")).unwrap(),
            b"synthetic source"
        );
        assert_eq!(std::fs::read(source_path).unwrap(), b"synthetic source");
    }

    #[test]
    fn relative_source_can_capture_verified_private_snapshot_without_serving() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut source = create_private_file(&parent, parent_id, "source.bin").unwrap();
        source.file_mut().write_all(b"synthetic source").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        let approved = manifest("one", b"synthetic source");
        let entry = approved.files().next().unwrap();
        let mut source = RelativeInspectedSource::inspect(
            parent.try_clone().unwrap(),
            parent_id,
            &["source.bin"],
            entry,
        )
        .unwrap();
        assert_eq!(format!("{source:?}"), "RelativeInspectedSource { .. }");
        let mut snapshot = source
            .capture_snapshot(&parent, parent_id, "snapshot.bin", entry)
            .unwrap();
        snapshot.recheck(entry).unwrap();
        assert!(snapshot.require_serving_qualification().is_err());
        drop(snapshot);
        assert_eq!(
            std::fs::read(private_path.join("snapshot.bin")).unwrap(),
            b"synthetic source"
        );
        assert_eq!(
            std::fs::read(private_path.join("source.bin")).unwrap(),
            b"synthetic source"
        );
    }

    #[test]
    fn snapshot_remains_verified_after_original_is_released_and_changed() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut original = create_private_file(&parent, parent_id, "source.bin").unwrap();
        original.file_mut().write_all(b"synthetic source").unwrap();
        original.file_mut().sync_all().unwrap();
        drop(original);
        let approved = manifest("one", b"synthetic source");
        let entry = approved.files().next().unwrap();
        let mut original = RelativeInspectedSource::inspect(
            parent.try_clone().unwrap(),
            parent_id,
            &["source.bin"],
            entry,
        )
        .unwrap();
        let mut snapshot = original
            .capture_snapshot(&parent, parent_id, "snapshot.bin", entry)
            .unwrap();
        drop(original);
        std::fs::write(private_path.join("source.bin"), b"changed source").unwrap();
        snapshot.recheck(entry).unwrap();
        assert!(snapshot.require_serving_qualification().is_err());
        drop(snapshot);
        assert_eq!(
            std::fs::read(private_path.join("snapshot.bin")).unwrap(),
            b"synthetic source"
        );
        assert_eq!(
            std::fs::read(private_path.join("source.bin")).unwrap(),
            b"changed source"
        );
    }

    #[test]
    fn relative_source_rejects_unsafe_components_and_competing_writer() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut source = create_private_file(&parent, parent_id, "source.bin").unwrap();
        source.file_mut().write_all(b"synthetic source").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        let approved = manifest("one", b"synthetic source");
        let entry = approved.files().next().unwrap();
        assert!(
            RelativeInspectedSource::inspect(
                parent.try_clone().unwrap(),
                parent_id,
                &["..", "source.bin"],
                entry,
            )
            .is_err()
        );
        let writer = OpenOptions::new()
            .write(true)
            .open(private_path.join("source.bin"))
            .unwrap();
        assert!(
            RelativeInspectedSource::inspect(
                parent.try_clone().unwrap(),
                parent_id,
                &["source.bin"],
                entry,
            )
            .is_err()
        );
        drop(writer);
        assert_eq!(
            std::fs::read(private_path.join("source.bin")).unwrap(),
            b"synthetic source"
        );
    }

    #[test]
    fn approved_source_map_binds_snapshot_to_selected_id() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut source = create_private_file(&parent, parent_id, "source.bin").unwrap();
        source.file_mut().write_all(b"synthetic source").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        let approved = manifest("one", b"synthetic source");
        let selection = LocalSourceSelection {
            id: "one".to_owned(),
            components: vec!["source.bin".to_owned()],
        };
        assert_eq!(format!("{selection:?}"), "LocalSourceSelection { .. }");
        let mut set =
            InspectedSourceSet::inspect(&parent, parent_id, &approved, vec![selection]).unwrap();
        assert_eq!(format!("{set:?}"), "InspectedSourceSet { .. }");
        assert!(
            set.capture_snapshot("unknown", &parent, parent_id, "other.bin")
                .is_err()
        );
        let snapshot = set
            .capture_snapshot("one", &parent, parent_id, "snapshot.bin")
            .unwrap();
        assert!(snapshot.require_serving_qualification().is_err());
        assert!(
            set.capture_snapshot("one", &parent, parent_id, "second.bin")
                .is_err()
        );
        assert!(!private_path.join("second.bin").exists());
        drop(snapshot);
        assert_eq!(
            std::fs::read(private_path.join("snapshot.bin")).unwrap(),
            b"synthetic source"
        );
    }

    #[test]
    fn protected_map_binds_retained_sources_and_snapshots_without_serving() {
        let root = tempfile::tempdir().unwrap();
        let parent = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut source = create_private_file(&parent, parent_id, "source.bin").unwrap();
        source.file_mut().write_all(b"synthetic source").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        let mut map_file = create_private_file(&parent, parent_id, "map.json").unwrap();
        let file_hash = format!("{:x}", Sha256::digest(b"synthetic source"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":16,"expires_unix":4102444800,"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{file_hash}","size":16}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let manifest_digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let map = format!(
            r#"{{"version":1,"transaction_id":"{transaction}","manifest_sha256":"{manifest_digest}","sources":[{{"id":"one","components":["source.bin"],"snapshot_name":"snapshot.bin"}}]}}"#
        );
        let map_digest = format!("{:x}", Sha256::digest(map.as_bytes()));
        map_file.file_mut().write_all(map.as_bytes()).unwrap();
        map_file.file_mut().sync_all().unwrap();
        drop(map_file);
        let map_path = root.path().join("private/map.json");
        let mut inspected = InspectedSourceMap::inspect(
            File::open(&map_path).unwrap(),
            raw.as_bytes(),
            &manifest_digest,
            transaction,
            &map_digest,
        )
        .unwrap();
        let mut clock = [1, 4_102_444_800].into_iter();
        assert!(
            inspected
                .recheck_with_clock(|| Ok(clock.next().unwrap()))
                .is_err()
        );
        assert_eq!(format!("{inspected:?}"), "InspectedSourceMap { .. }");
        let sources = inspected.inspect_sources(&parent, parent_id).unwrap();
        let mut snapshots = sources.capture_all(&parent, parent_id).unwrap();
        std::fs::write(root.path().join("private/source.bin"), b"changed original").unwrap();
        snapshots.recheck().unwrap();
        assert!(snapshots.require_serving_qualification().is_err());
        assert_eq!(format!("{snapshots:?}"), "BoundSnapshotPreparation { .. }");
        std::fs::write(&map_path, map.replace("snapshot.bin", "different.bin")).unwrap();
        assert!(snapshots.recheck().is_err());
    }

    #[test]
    fn protected_map_rejects_bad_digest_unknown_fields_and_unsafe_components() {
        let root = tempfile::tempdir().unwrap();
        let parent = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let map_file = create_private_file(&parent, parent_id, "map.json").unwrap();
        drop(map_file);
        let map_path = root.path().join("private/map.json");
        let file_hash = format!("{:x}", Sha256::digest(b"synthetic source"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":16,"expires_unix":4102444800,"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{file_hash}","size":16}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let manifest_digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let valid = format!(
            r#"{{"version":1,"transaction_id":"{transaction}","manifest_sha256":"{manifest_digest}","sources":[{{"id":"one","components":["source.bin"],"snapshot_name":"snapshot.bin"}}]}}"#
        );
        for map in [
            valid.replace("source.bin", ".."),
            valid.replace("\"version\":1", "\"version\":1,\"unexpected\":true"),
            valid.replace("\"version\":1", "\"version\":1,\"version\":1"),
            valid.replace("\"id\":\"one\"", "\"id\":\"other\""),
        ] {
            std::fs::write(&map_path, &map).unwrap();
            let digest = format!("{:x}", Sha256::digest(map.as_bytes()));
            assert!(
                InspectedSourceMap::inspect(
                    File::open(&map_path).unwrap(),
                    raw.as_bytes(),
                    &manifest_digest,
                    transaction,
                    &digest
                )
                .is_err()
            );
        }
        std::fs::write(&map_path, &valid).unwrap();
        assert!(
            InspectedSourceMap::inspect(
                File::open(&map_path).unwrap(),
                raw.as_bytes(),
                &manifest_digest,
                transaction,
                &"0".repeat(64)
            )
            .is_err()
        );
        assert!(!root.path().join("private/snapshot.bin").exists());
    }

    #[test]
    fn protected_map_rejects_duplicate_ids_and_case_colliding_snapshots() {
        let root = tempfile::tempdir().unwrap();
        let parent = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        drop(create_private_file(&parent, parent_id, "map.json").unwrap());
        let map_path = root.path().join("private/map.json");
        let file_hash = format!("{:x}", Sha256::digest(b"same"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":8,"expires_unix":4102444800,"file_count":2,"files":[{{"id":"one","name":"one.bin","sha256":"{file_hash}","size":4}},{{"id":"two","name":"two.bin","sha256":"{file_hash}","size":4}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let manifest_digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        for (second_id, second_name) in [("one", "different.bin"), ("two", "SNAPSHOT.bin")] {
            let map = format!(
                r#"{{"version":1,"transaction_id":"{transaction}","manifest_sha256":"{manifest_digest}","sources":[{{"id":"one","components":["a.bin"],"snapshot_name":"snapshot.bin"}},{{"id":"{second_id}","components":["b.bin"],"snapshot_name":"{second_name}"}}]}}"#
            );
            std::fs::write(&map_path, &map).unwrap();
            let map_digest = format!("{:x}", Sha256::digest(map.as_bytes()));
            assert!(
                InspectedSourceMap::inspect(
                    File::open(&map_path).unwrap(),
                    raw.as_bytes(),
                    &manifest_digest,
                    transaction,
                    &map_digest
                )
                .is_err()
            );
        }
        assert!(!root.path().join("private/snapshot.bin").exists());
    }

    #[test]
    fn complete_snapshot_set_releases_original_without_authorizing_serving() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut original = create_private_file(&parent, parent_id, "source.bin").unwrap();
        original.file_mut().write_all(b"synthetic source").unwrap();
        original.file_mut().sync_all().unwrap();
        drop(original);
        let approved = manifest("one", b"synthetic source");
        let selection = LocalSourceSelection {
            id: "one".to_owned(),
            components: vec!["source.bin".to_owned()],
        };
        let sources =
            InspectedSourceSet::inspect(&parent, parent_id, &approved, vec![selection]).unwrap();
        let mut snapshots = sources
            .capture_all(
                &parent,
                parent_id,
                vec![("one".to_owned(), "snapshot.bin".to_owned())],
            )
            .unwrap();
        std::fs::write(private_path.join("source.bin"), b"changed original").unwrap();
        snapshots.recheck().unwrap();
        assert!(snapshots.require_serving_qualification().is_err());
        assert_eq!(format!("{snapshots:?}"), "InspectedSnapshotSet { .. }");
        drop(snapshots);
        assert_eq!(
            std::fs::read(private_path.join("snapshot.bin")).unwrap(),
            b"synthetic source"
        );
        assert_eq!(
            std::fs::read(private_path.join("source.bin")).unwrap(),
            b"changed original"
        );
    }

    #[test]
    fn complete_snapshot_set_checks_all_names_before_creation_and_preserves_partial_data() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        for (name, bytes) in [
            ("source-a.bin", b"first".as_slice()),
            ("source-b.bin", b"second".as_slice()),
        ] {
            let mut source = create_private_file(&parent, parent_id, name).unwrap();
            source.file_mut().write_all(bytes).unwrap();
            source.file_mut().sync_all().unwrap();
        }
        let first_hash = format!("{:x}", Sha256::digest(b"first"));
        let second_hash = format!("{:x}", Sha256::digest(b"second"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":11,"expires_unix":4102444800,"file_count":2,"files":[{{"id":"one","name":"one.bin","sha256":"{first_hash}","size":5}},{{"id":"two","name":"two.bin","sha256":"{second_hash}","size":6}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let approved = parse_approved_manifest(raw.as_bytes(), &digest, transaction, 1).unwrap();
        let make_sources = || {
            InspectedSourceSet::inspect(
                &parent,
                parent_id,
                &approved,
                vec![
                    LocalSourceSelection {
                        id: "one".to_owned(),
                        components: vec!["source-a.bin".to_owned()],
                    },
                    LocalSourceSelection {
                        id: "two".to_owned(),
                        components: vec!["source-b.bin".to_owned()],
                    },
                ],
            )
            .unwrap()
        };
        let collision = vec![
            ("one".to_owned(), "snapshot.bin".to_owned()),
            ("two".to_owned(), "SNAPSHOT.bin".to_owned()),
        ];
        assert!(
            make_sources()
                .capture_all(&parent, parent_id, collision)
                .is_err()
        );
        assert!(!private_path.join("snapshot.bin").exists());
        std::fs::write(private_path.join("occupied.bin"), b"existing").unwrap();
        let names = vec![
            ("one".to_owned(), "first.bin".to_owned()),
            ("two".to_owned(), "occupied.bin".to_owned()),
        ];
        assert!(
            make_sources()
                .capture_all(&parent, parent_id, names)
                .is_err()
        );
        assert_eq!(
            std::fs::read(private_path.join("first.bin")).unwrap(),
            b"first"
        );
        assert_eq!(
            std::fs::read(private_path.join("occupied.bin")).unwrap(),
            b"existing"
        );
        let names = vec![
            ("one".to_owned(), "complete-a.bin".to_owned()),
            ("two".to_owned(), "complete-b.bin".to_owned()),
        ];
        let mut snapshots = make_sources()
            .capture_all(&parent, parent_id, names)
            .unwrap();
        std::fs::write(private_path.join("source-a.bin"), b"modified").unwrap();
        snapshots.recheck().unwrap();
        assert!(snapshots.require_serving_qualification().is_err());
        drop(snapshots);
        assert_eq!(
            std::fs::read(private_path.join("complete-a.bin")).unwrap(),
            b"first"
        );
        assert_eq!(
            std::fs::read(private_path.join("complete-b.bin")).unwrap(),
            b"second"
        );
    }

    #[test]
    fn source_map_fails_closed_for_missing_unknown_and_unsafe_entries() {
        let root = tempfile::tempdir().unwrap();
        let parent = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let approved = manifest("one", b"synthetic source");
        assert!(InspectedSourceSet::inspect(&parent, parent_id, &approved, vec![]).is_err());
        assert!(
            InspectedSourceSet::inspect(
                &parent,
                parent_id,
                &approved,
                vec![LocalSourceSelection {
                    id: "unknown".to_owned(),
                    components: vec!["source.bin".to_owned()]
                }]
            )
            .is_err()
        );
        assert!(
            InspectedSourceSet::inspect(
                &parent,
                parent_id,
                &approved,
                vec![LocalSourceSelection {
                    id: "one".to_owned(),
                    components: vec!["..".to_owned(), "source.bin".to_owned()]
                }]
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read_dir(root.path().join("private"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn source_map_rejects_duplicate_ids_and_duplicate_file_identity() {
        let root = tempfile::tempdir().unwrap();
        let parent = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut source = create_private_file(&parent, parent_id, "source.bin").unwrap();
        source.file_mut().write_all(b"same").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        let file_hash = format!("{:x}", Sha256::digest(b"same"));
        let transaction = "0123456789abcdef0123456789abcdef";
        let raw = format!(
            r#"{{"aggregate_bytes":8,"expires_unix":4102444800,"file_count":2,"files":[{{"id":"one","name":"one.bin","sha256":"{file_hash}","size":4}},{{"id":"two","name":"two.bin","sha256":"{file_hash}","size":4}}],"transaction_id":"{transaction}","version":1}}"#
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let approved = parse_approved_manifest(raw.as_bytes(), &digest, transaction, 1).unwrap();
        let selection = |id: &str| LocalSourceSelection {
            id: id.to_owned(),
            components: vec!["source.bin".to_owned()],
        };
        assert!(
            InspectedSourceSet::inspect(
                &parent,
                parent_id,
                &approved,
                vec![selection("one"), selection("one")]
            )
            .is_err()
        );
        assert!(
            InspectedSourceSet::inspect(
                &parent,
                parent_id,
                &approved,
                vec![selection("one"), selection("two")]
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read(root.path().join("private/source.bin")).unwrap(),
            b"same"
        );
    }

    #[test]
    fn source_map_failed_capture_cannot_retry_or_create_another_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let mut source = create_private_file(&parent, parent_id, "source.bin").unwrap();
        source.file_mut().write_all(b"synthetic source").unwrap();
        source.file_mut().sync_all().unwrap();
        drop(source);
        std::fs::write(private_path.join("occupied.bin"), b"existing").unwrap();
        let approved = manifest("one", b"synthetic source");
        let mut set = InspectedSourceSet::inspect(
            &parent,
            parent_id,
            &approved,
            vec![LocalSourceSelection {
                id: "one".to_owned(),
                components: vec!["source.bin".to_owned()],
            }],
        )
        .unwrap();
        assert!(
            set.capture_snapshot("one", &parent, parent_id, "occupied.bin")
                .is_err()
        );
        assert!(
            set.capture_snapshot("one", &parent, parent_id, "unused.bin")
                .is_err()
        );
        assert!(!private_path.join("unused.bin").exists());
        assert_eq!(
            std::fs::read(private_path.join("occupied.bin")).unwrap(),
            b"existing"
        );
    }

    #[test]
    fn snapshot_mismatch_preserves_partial_output_and_source() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let source_path = root.path().join("source.bin");
        std::fs::write(&source_path, b"synthetic source").unwrap();
        let approved = manifest("one", b"SYNTHETIC source");
        let mut source = File::open(&source_path).unwrap();
        assert!(
            InspectedPrivateSnapshot::capture(
                &parent,
                parent_id,
                "snapshot.bin",
                &mut source,
                approved.files().next().unwrap()
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&source_path).unwrap(), b"synthetic source");
        assert_eq!(
            std::fs::read(private_path.join("snapshot.bin")).unwrap(),
            b"synthetic source"
        );
    }

    #[test]
    fn snapshot_refuses_existing_target_and_wrong_parent() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let source_path = root.path().join("source.bin");
        let target = private_path.join("snapshot.bin");
        std::fs::write(&source_path, b"synthetic source").unwrap();
        std::fs::write(&target, b"existing").unwrap();
        let approved = manifest("one", b"synthetic source");
        let entry = approved.files().next().unwrap();
        let mut source = File::open(&source_path).unwrap();
        assert!(
            InspectedPrivateSnapshot::capture(
                &parent,
                parent_id,
                "snapshot.bin",
                &mut source,
                entry
            )
            .is_err()
        );
        assert!(
            InspectedPrivateSnapshot::capture(
                &parent,
                FileIdentity {
                    file_index: parent_id.file_index + 1,
                    ..parent_id
                },
                "unused.bin",
                &mut source,
                entry
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"existing");
        assert!(!private_path.join("unused.bin").exists());
    }

    #[test]
    fn snapshot_refuses_unapproved_source_streams_and_hard_links() {
        let root = tempfile::tempdir().unwrap();
        let private_path = root.path().join("private");
        let parent = create_synthetic_private_directory(&private_path).unwrap();
        let parent_id = directory_identity(&parent).unwrap();
        let source_path = root.path().join("source.bin");
        let alias_path = root.path().join("alias.bin");
        std::fs::write(&source_path, b"synthetic source").unwrap();
        std::fs::hard_link(&source_path, &alias_path).unwrap();
        let approved = manifest("one", b"synthetic source");
        let entry = approved.files().next().unwrap();
        let mut source = File::open(&source_path).unwrap();
        assert!(
            InspectedPrivateSnapshot::capture(&parent, parent_id, "linked.bin", &mut source, entry)
                .is_err()
        );
        assert!(!private_path.join("linked.bin").exists());
        drop(source);
        std::fs::remove_file(alias_path).unwrap();
        let mut stream = source_path.as_os_str().to_os_string();
        stream.push(":unexpected");
        std::fs::write(std::path::PathBuf::from(stream), b"synthetic stream").unwrap();
        let mut source = File::open(&source_path).unwrap();
        assert!(
            InspectedPrivateSnapshot::capture(
                &parent,
                parent_id,
                "streamed.bin",
                &mut source,
                entry
            )
            .is_err()
        );
        assert!(!private_path.join("streamed.bin").exists());
        assert_eq!(std::fs::read(source_path).unwrap(), b"synthetic source");
    }

    #[test]
    fn inspection_rejects_wrong_content_and_hard_links() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fixture.bin");
        std::fs::write(&path, b"synthetic source").unwrap();
        let wrong = manifest("one", b"SYNTHETIC source");
        assert!(
            InspectedWindowsSource::inspect(
                File::open(&path).unwrap(),
                wrong.files().next().unwrap()
            )
            .is_err()
        );
        let approved = manifest("one", b"synthetic source");
        std::fs::hard_link(&path, root.path().join("alias.bin")).unwrap();
        assert!(
            InspectedWindowsSource::inspect(
                File::open(&path).unwrap(),
                approved.files().next().unwrap()
            )
            .is_err()
        );
        assert_eq!(std::fs::read(path).unwrap(), b"synthetic source");
    }

    #[test]
    fn inspection_rejects_named_streams_and_changed_content() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fixture.bin");
        std::fs::write(&path, b"synthetic source").unwrap();
        let approved = manifest("one", b"synthetic source");
        let entry = approved.files().next().unwrap();
        let mut inspected =
            InspectedWindowsSource::inspect(File::open(&path).unwrap(), entry).unwrap();
        std::fs::write(&path, b"SYNTHETIC source").unwrap();
        assert!(inspected.recheck(entry).is_err());
        drop(inspected);
        std::fs::write(&path, b"synthetic source").unwrap();
        let mut stream = path.as_os_str().to_os_string();
        stream.push(":unexpected");
        std::fs::write(std::path::PathBuf::from(stream), b"synthetic stream").unwrap();
        assert!(InspectedWindowsSource::inspect(File::open(&path).unwrap(), entry).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"synthetic source");
    }

    #[test]
    fn sharing_conflict_does_not_make_a_source_qualified() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fixture.bin");
        std::fs::write(&path, b"synthetic source").unwrap();
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        let exclusive = OpenOptions::new().read(true).share_mode(0).open(&path);
        assert!(exclusive.is_err());
        drop(writer);
        let approved = manifest("one", b"synthetic source");
        let file = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        let inspected =
            InspectedWindowsSource::inspect(file, approved.files().next().unwrap()).unwrap();
        assert!(inspected.require_serving_qualification().is_err());
    }

    #[test]
    fn existing_writable_mapping_never_grants_serving_qualification() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fixture.bin");
        std::fs::write(&path, b"synthetic source").unwrap();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        // SAFETY: the synthetic file is live and writable; the unnamed mapping
        // uses its full nonzero length and the returned handle is checked.
        let mapping = unsafe {
            CreateFileMappingW(
                file.as_raw_handle(),
                std::ptr::null(),
                4,
                0,
                0,
                std::ptr::null(),
            )
        };
        assert!(!mapping.is_null());
        // SAFETY: mapping is a live writable mapping; a zero length maps its
        // complete extent and the returned view is checked before use.
        let view = unsafe { MapViewOfFile(mapping, 2, 0, 0, 0) };
        if view.is_null() {
            // SAFETY: mapping is the live, uniquely owned mapping handle.
            let _closed = unsafe { CloseHandle(mapping) };
            panic!("cannot map synthetic fixture");
        }
        let mapping = WritableMapping { mapping, view };
        drop(file);
        let approved = manifest("one", b"synthetic source");
        match OpenOptions::new().read(true).share_mode(0).open(&path) {
            Ok(file) => {
                let entry = approved.files().next().unwrap();
                let mut inspected = InspectedWindowsSource::inspect(file, entry).unwrap();
                assert!(inspected.require_serving_qualification().is_err());
                // SAFETY: the live writable view covers the complete synthetic
                // file, and only its first byte is changed and read back.
                unsafe {
                    *mapping.view.cast::<u8>() = b'S';
                    assert_eq!(mapping.view.cast::<u8>().read_volatile(), b'S');
                }
                assert!(inspected.recheck(entry).is_err());
                eprintln!(
                    "synthetic exclusive open succeeded while writable mapping remained active"
                );
            }
            Err(error) => {
                assert_eq!(
                    error.raw_os_error(),
                    Some(32),
                    "expected a sharing violation"
                );
                // SAFETY: the live writable view covers the complete synthetic
                // file, and only its first byte is changed and read back.
                unsafe {
                    *mapping.view.cast::<u8>() = b'S';
                    assert_eq!(mapping.view.cast::<u8>().read_volatile(), b'S');
                }
                assert_eq!(std::fs::read(&path).unwrap(), b"Synthetic source");
                eprintln!("synthetic exclusive open rejected due to a sharing violation");
            }
        }
    }
}
