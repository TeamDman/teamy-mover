//! Handle-relative Linux reverse-transfer filesystem primitives.
//!
//! A caller must first qualify protected directory ancestry, mount identity,
//! filesystem behavior and the Linux same-UID trust boundary. This module does
//! not provide a production constructor for that qualification, nor a way to
//! construct a persisted commit-intent proof. Thus these primitives cannot be
//! reached by an operational transfer yet. Synchronous calls must be owned by
//! a worker whose handles and lock survive cancellation until completion.

use eyre::Result;
use eyre::ensure;
use rustix::fs::AtFlags;
use rustix::fs::FlockOperation;
use rustix::fs::Mode;
use rustix::fs::OFlags;
use rustix::fs::RenameFlags;
use rustix::fs::flock;
use rustix::fs::mkdirat;
use rustix::fs::openat;
use rustix::fs::renameat;
use rustix::fs::renameat_with;
use rustix::fs::statat;
use std::fs::File;
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::time::Instant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
}

fn identity(file: &File) -> Result<Identity> {
    let m = file.metadata()?;
    ensure!(m.ino() != 0, "invalid file identity");
    Ok(Identity {
        device: m.dev(),
        inode: m.ino(),
    })
}

fn regular_identity(file: &File) -> Result<Identity> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "unsafe regular file"
    );
    identity(file)
}

fn directory_identity(file: &File) -> Result<Identity> {
    ensure!(file.metadata()?.is_dir(), "directory required");
    identity(file)
}

fn safe_transaction_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Retained, already-qualified transaction and destination roots.
///
/// The private fields deliberately prevent treating path strings, permissions,
/// or caller assertions alone as evidence of isolation. A future independently
/// reviewed qualification adapter must establish the requirements described in
/// the accepted design before one can be constructed outside synthetic tests.
pub struct QualifiedParents {
    work: File,
    work_id: Identity,
    destination: File,
    destination_id: Identity,
}

/// Stable locked ownership before stage creation, allowing the initial journal
/// and independent head to be persisted before any staging directory exists.
pub struct LinuxPreStage {
    parents: QualifiedParents,
    lock: File,
    lock_id: Identity,
    lock_name: String,
    owner: File,
    transaction_id: String,
    binding: crate::transfer::linux_reverse_journal::Binding,
}

impl std::fmt::Debug for LinuxPreStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxPreStage").finish_non_exhaustive()
    }
}

/// Proof of an initial journal and independently anchored head synchronized
/// while the matching stable lock is held. No production constructor exists
/// until the anchor and its transaction binding are independently qualified.
pub struct PersistedApproval {
    binding: crate::transfer::linux_reverse_journal::Binding,
}

/// An independently qualified, rollback-resistant anchor implementation.
/// No production constructor exists until an anchor is separately qualified;
/// wrapping a caller-supplied trait object alone is not qualification.
pub struct QualifiedAnchor<A> {
    anchor: A,
}

impl<A> std::fmt::Debug for QualifiedAnchor<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QualifiedAnchor").finish_non_exhaustive()
    }
}

impl<A: crate::transfer::reverse_journal_persistence::HeadAnchor>
    crate::transfer::reverse_journal_persistence::HeadAnchor for QualifiedAnchor<A>
{
    fn read_anchor(&mut self) -> Result<Option<crate::transfer::linux_reverse_journal::Head>> {
        self.anchor.read_anchor()
    }

    fn advance_anchor_and_sync(
        &mut self,
        previous: Option<&crate::transfer::linux_reverse_journal::Head>,
        next: &crate::transfer::linux_reverse_journal::Head,
    ) -> Result<()> {
        self.anchor.advance_anchor_and_sync(previous, next)
    }
}

/// Evidence that no staged write handles or workers remain able to modify the
/// files while verification and publication occur. No production constructor
/// exists until staging ownership is independently qualified.
pub struct QuiescentStage {
    stage: Identity,
    transaction_id: String,
}

impl std::fmt::Debug for QuiescentStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuiescentStage").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for PersistedApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedApproval").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for QualifiedParents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QualifiedParents").finish_non_exhaustive()
    }
}

/// One transaction's stable flock, exclusive ownership record and stage.
/// All handles remain owned until this object is dropped.
pub struct LinuxReverseStage {
    parents: QualifiedParents,
    lock: File,
    lock_id: Identity,
    lock_name: String,
    owner: File,
    stage: File,
    stage_id: Identity,
    stage_name: String,
    transaction_id: String,
    published: bool,
    published_name: Option<String>,
}

impl std::fmt::Debug for LinuxReverseStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxReverseStage").finish_non_exhaustive()
    }
}

/// Evidence of a verified and synchronously persisted commit intent.
/// No production constructor exists until journal integration is qualified.
/// Its future constructor must bind protocol, manifest, expiry and destination,
/// and must prove exact-set, identity and full hash verification plus synced
/// verified state and intent under the transaction lock. It must not be issued
/// after cancellation or expiry. A confirmed rename still requires exact-set,
/// identity and full hash verification before any receipt may be produced.
pub struct PersistedIntent {
    transaction_id: String,
    stage: Identity,
    destination: Identity,
    final_name: String,
    expires_unix: u64,
    evidence: IntentEvidence,
}

enum IntentEvidence {
    Persisted {
        binding: crate::transfer::linux_reverse_journal::Binding,
        state: crate::transfer::linux_reverse_journal::InspectedState,
    },
    #[cfg(test)]
    Fixture,
}

/// Result of checking live staged bytes and identities. It is not persisted
/// intent, a publication permit, or proof of filesystem crash durability.
pub struct VerifiedStage {
    stage: Identity,
    transaction_id: String,
}

impl std::fmt::Debug for VerifiedStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedStage").finish_non_exhaustive()
    }
}

impl VerifiedStage {
    /// Compare the verification result to the retained stage only. This does
    /// not qualify the roots, validate a journal head, or authorize publication.
    #[must_use]
    pub fn matches_stage(&self, stage: &LinuxReverseStage) -> bool {
        self.stage == stage.stage_id && self.transaction_id == stage.transaction_id
    }
}

fn verify_time_and_cancellation(
    expiry: u64,
    deadline: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ensure!(now < expiry, "approval expired");
    ensure!(
        Instant::now() < deadline && !cancelled(),
        "verification cancelled or timed out"
    );
    Ok(())
}

impl std::fmt::Debug for PersistedIntent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedIntent").finish_non_exhaustive()
    }
}

/// Retained lock for local inspection and future recovery. It cannot publish,
/// create a new stage, or authorize reopening a network listener.
pub struct RecoveryLock {
    _parents: QualifiedParents,
    _lock: File,
    _owner: File,
}

#[derive(Clone, PartialEq, Eq)]
struct Observation {
    identity: Identity,
    bytes: Vec<u8>,
}

/// Atomic Linux journal/head file adapter borrowing the held transaction lock.
/// The caller still needs an independent rollback-resistant head anchor. This
/// adapter alone does not qualify a root or authorize a transfer or receipt.
pub struct LinuxJournalBackend<'a> {
    owner: JournalOwner<'a>,
    log: Option<Option<Observation>>,
    head: Option<Option<Observation>>,
    next_pending: u64,
    poisoned: bool,
}

enum JournalOwner<'a> {
    BeforeStage(&'a LinuxPreStage),
    WithStage(&'a LinuxReverseStage),
}

impl JournalOwner<'_> {
    fn work(&self) -> &File {
        match self {
            Self::BeforeStage(owner) => &owner.parents.work,
            Self::WithStage(owner) => &owner.parents.work,
        }
    }

    fn transaction_id(&self) -> &str {
        match self {
            Self::BeforeStage(owner) => &owner.transaction_id,
            Self::WithStage(owner) => &owner.transaction_id,
        }
    }

    fn recheck(&self) -> Result<()> {
        match self {
            Self::BeforeStage(owner) => owner.recheck(),
            Self::WithStage(owner) => owner.recheck(),
        }
    }
}

impl std::fmt::Debug for LinuxJournalBackend<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxJournalBackend")
            .finish_non_exhaustive()
    }
}

impl LinuxJournalBackend<'_> {
    fn belongs_to_pre_stage(&self, owner: &LinuxPreStage) -> bool {
        matches!(&self.owner, JournalOwner::BeforeStage(current) if std::ptr::eq(*current, owner))
    }

    fn belongs_to_stage(&self, owner: &LinuxReverseStage) -> bool {
        matches!(&self.owner, JournalOwner::WithStage(current) if std::ptr::eq(*current, owner))
    }

    fn read_named(&self, name: &str, limit: u64) -> Result<Option<Observation>> {
        self.owner.recheck()?;
        let opened = openat(
            self.owner.work(),
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        );
        let file: File = match opened {
            Ok(file) => file.into(),
            Err(error) if error == rustix::io::Errno::NOENT => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let id = regular_identity(&file)?;
        let before = file.metadata()?;
        ensure!(
            before.uid() == rustix::process::geteuid().as_raw()
                && before.mode() & 0o077 == 0
                && before.len() <= limit,
            "unsafe journal object"
        );
        let mut bytes = Vec::new();
        (&file).take(limit + 1).read_to_end(&mut bytes)?;
        let after = file.metadata()?;
        ensure!(
            u64::try_from(bytes.len())? <= limit
                && regular_identity(&file)? == id
                && after.len() == before.len()
                && after.mtime() == before.mtime()
                && after.mtime_nsec() == before.mtime_nsec()
                && after.ctime() == before.ctime()
                && after.ctime_nsec() == before.ctime_nsec(),
            "journal object changed"
        );
        Ok(Some(Observation {
            identity: id,
            bytes,
        }))
    }

    fn replace_named(
        &mut self,
        name: &str,
        limit: u64,
        bytes: &[u8],
        observed: Option<Option<Observation>>,
    ) -> Result<Observation> {
        ensure!(!self.poisoned, "journal backend needs inspection");
        ensure!(
            u64::try_from(bytes.len())? <= limit,
            "journal object exceeds limit"
        );
        let observed = observed.ok_or_else(|| eyre::eyre!("journal object not inspected"))?;
        ensure!(
            self.read_named(name, limit)? == observed,
            "journal object changed"
        );
        self.poisoned = true;
        let pending_name = format!("{name}.pending-{}", self.next_pending);
        self.next_pending = self
            .next_pending
            .checked_add(1)
            .ok_or_else(|| eyre::eyre!("pending counter overflow"))?;
        let mut pending: File = openat(
            self.owner.work(),
            pending_name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        let pending_id = regular_identity(&pending)?;
        pending.write_all(bytes)?;
        pending.sync_all()?;
        if observed.is_some() {
            renameat(
                self.owner.work(),
                pending_name.as_str(),
                self.owner.work(),
                name,
            )?;
        } else {
            renameat_with(
                self.owner.work(),
                pending_name.as_str(),
                self.owner.work(),
                name,
                RenameFlags::NOREPLACE,
            )?;
        }
        self.owner.work().sync_all()?;
        let installed = self
            .read_named(name, limit)?
            .ok_or_else(|| eyre::eyre!("journal object disappeared"))?;
        ensure!(
            installed.identity == pending_id && installed.bytes == bytes,
            "journal replacement uncertain"
        );
        self.poisoned = false;
        Ok(installed)
    }
}

impl crate::transfer::reverse_journal_persistence::JournalBackend for LinuxJournalBackend<'_> {
    fn claim_initialization_and_sync(&mut self) -> Result<()> {
        ensure!(!self.poisoned, "journal backend needs inspection");
        self.owner.recheck()?;
        self.poisoned = true;
        let name = format!("reverse-{}.initializing", self.owner.transaction_id());
        let mut marker: File = openat(
            self.owner.work(),
            name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        regular_identity(&marker)?;
        marker.write_all(b"teamy-mover-reverse-initialization-v1\n")?;
        marker.write_all(self.owner.transaction_id().as_bytes())?;
        marker.sync_all()?;
        self.owner.work().sync_all()?;
        self.poisoned = false;
        Ok(())
    }

    fn read_log(&mut self) -> Result<Option<Vec<u8>>> {
        ensure!(!self.poisoned, "journal backend needs inspection");
        let name = format!("reverse-{}.journal", self.owner.transaction_id());
        let value = self.read_named(&name, 1024 * 1024)?;
        self.log = Some(value.clone());
        Ok(value.map(|item| item.bytes))
    }

    fn read_head(&mut self) -> Result<Option<Vec<u8>>> {
        ensure!(!self.poisoned, "journal backend needs inspection");
        let name = format!("reverse-{}.head", self.owner.transaction_id());
        let value = self.read_named(&name, 552)?;
        self.head = Some(value.clone());
        Ok(value.map(|item| item.bytes))
    }

    fn replace_log_and_sync(&mut self, bytes: &[u8]) -> Result<()> {
        let name = format!("reverse-{}.journal", self.owner.transaction_id());
        let value = self.replace_named(&name, 1024 * 1024, bytes, self.log.clone())?;
        self.log = Some(Some(value));
        Ok(())
    }

    fn replace_head_and_sync(&mut self, bytes: &[u8]) -> Result<()> {
        let name = format!("reverse-{}.head", self.owner.transaction_id());
        let value = self.replace_named(&name, 552, bytes, self.head.clone())?;
        self.head = Some(Some(value));
        Ok(())
    }
}

impl std::fmt::Debug for RecoveryLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryLock").finish_non_exhaustive()
    }
}

fn acquire_lock(
    parents: &QualifiedParents,
    transaction_id: &str,
    create: bool,
) -> Result<(File, Identity, String)> {
    ensure!(
        safe_transaction_id(transaction_id),
        "invalid transaction ID"
    );
    ensure!(
        directory_identity(&parents.work)? == parents.work_id,
        "work parent changed"
    );
    ensure!(
        directory_identity(&parents.destination)? == parents.destination_id,
        "destination changed"
    );
    ensure!(
        parents.work_id.device == parents.destination_id.device,
        "different filesystems"
    );
    let lock_name = format!("reverse-{transaction_id}.lock");
    let create_flag = if create {
        OFlags::CREATE
    } else {
        OFlags::empty()
    };
    let lock: File = openat(
        &parents.work,
        lock_name.as_str(),
        create_flag | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
    )?
    .into();
    let lock_id = regular_identity(&lock)?;
    let meta = lock.metadata()?;
    ensure!(
        meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
        "unsafe lock ownership or permissions"
    );
    flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
    let named = statat(&parents.work, lock_name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
    ensure!(
        named.st_dev == lock_id.device && named.st_ino == lock_id.inode && named.st_nlink == 1,
        "lock identity changed"
    );
    Ok((lock, lock_id, lock_name))
}

impl RecoveryLock {
    /// Acquire the same existing lock as execution and validate its ownership
    /// record for local inspection. This does not reconcile a journal or permit
    /// a retry, publication or receipt.
    ///
    /// # Errors
    /// Rejects missing or conflicting records, lock contention or I/O failure.
    pub fn acquire(parents: QualifiedParents, transaction_id: &str) -> Result<Self> {
        let (lock, _id, _name) = acquire_lock(&parents, transaction_id, false)?;
        let owner_name = format!("reverse-{transaction_id}.owner");
        let owner: File = openat(
            &parents.work,
            owner_name.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?
        .into();
        regular_identity(&owner)?;
        let meta = owner.metadata()?;
        ensure!(
            meta.uid() == rustix::process::geteuid().as_raw() && meta.mode() & 0o077 == 0,
            "unsafe ownership record"
        );
        let mut contents = Vec::new();
        (&owner).take(128).read_to_end(&mut contents)?;
        let expected = format!("teamy-mover-reverse-owner-v1\n{transaction_id}");
        ensure!(contents == expected.as_bytes(), "invalid ownership record");
        Ok(Self {
            _parents: parents,
            _lock: lock,
            _owner: owner,
        })
    }
}

impl LinuxPreStage {
    /// Acquire one stable lock and create its ownership record, leaving all
    /// stage and journal objects absent for ordered journal initialization.
    ///
    /// # Errors
    /// Rejects expired or mismatched approval, existing ownership or I/O errors.
    pub fn begin(
        parents: QualifiedParents,
        binding: crate::transfer::linux_reverse_journal::Binding,
        deadline: Instant,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Self> {
        binding.manifest()?;
        verify_time_and_cancellation(binding.expires_unix(), deadline, cancelled)?;
        let destination = binding.destination_parent();
        ensure!(
            destination.device == parents.destination_id.device
                && destination.inode == parents.destination_id.inode,
            "destination binding mismatch"
        );
        let transaction_id = binding.transaction_id().to_owned();
        let (lock, lock_id, lock_name) = acquire_lock(&parents, &transaction_id, true)?;
        let owner_name = format!("reverse-{transaction_id}.owner");
        let mut owner: File = openat(
            &parents.work,
            owner_name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        regular_identity(&owner)?;
        owner.write_all(b"teamy-mover-reverse-owner-v1\n")?;
        owner.write_all(transaction_id.as_bytes())?;
        owner.sync_all()?;
        parents.work.sync_all()?;
        verify_time_and_cancellation(binding.expires_unix(), deadline, cancelled)?;
        Ok(Self {
            parents,
            lock,
            lock_id,
            lock_name,
            owner,
            transaction_id,
            binding,
        })
    }

    fn recheck(&self) -> Result<()> {
        ensure!(
            directory_identity(&self.parents.work)? == self.parents.work_id
                && directory_identity(&self.parents.destination)? == self.parents.destination_id,
            "parent identity changed"
        );
        ensure!(
            regular_identity(&self.lock)? == self.lock_id,
            "lock identity changed"
        );
        let named = statat(
            &self.parents.work,
            self.lock_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        ensure!(
            named.st_dev == self.lock_id.device
                && named.st_ino == self.lock_id.inode
                && named.st_nlink == 1,
            "lock name changed"
        );
        let owner_id = regular_identity(&self.owner)?;
        let owner_name = format!("reverse-{}.owner", self.transaction_id);
        let named_owner = statat(
            &self.parents.work,
            owner_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        ensure!(
            named_owner.st_dev == owner_id.device
                && named_owner.st_ino == owner_id.inode
                && named_owner.st_nlink == 1,
            "ownership record changed"
        );
        Ok(())
    }

    /// Borrow the local journal/head backend while retaining the stable lock.
    /// The independent anchor must be supplied by separately qualified code.
    ///
    /// # Errors
    /// Rejects changed ownership, lock or parent identities.
    pub fn journal_backend(&self) -> Result<LinuxJournalBackend<'_>> {
        self.recheck()?;
        Ok(LinuxJournalBackend {
            owner: JournalOwner::BeforeStage(self),
            log: None,
            head: None,
            next_pending: 0,
            poisoned: false,
        })
    }

    /// Issue stage-creation evidence only after the exact lock owner's initial
    /// journal, head and independently qualified anchor have been rechecked.
    /// QualifiedAnchor has no production constructor until its backing store
    /// has passed the required independent qualification.
    ///
    /// # Errors
    /// Rejects a different owner or binding, invalid state, expiry, cancellation,
    /// or uncertain persistence.
    pub fn persisted_approval<A: crate::transfer::reverse_journal_persistence::HeadAnchor>(
        &self,
        store: &mut crate::transfer::reverse_journal_persistence::JournalStore<'_, LinuxJournalBackend<'_>, QualifiedAnchor<A>>,
        deadline: Instant,
        cancelled: &impl Fn() -> bool,
    ) -> Result<PersistedApproval> {
        use crate::transfer::linux_reverse_journal::Phase;
        ensure!(store.backend().belongs_to_pre_stage(self) && store.matches_binding(&self.binding), "journal owner or binding mismatch");
        self.recheck()?;
        verify_time_and_cancellation(self.binding.expires_unix(), deadline, cancelled)?;
        let state = store.inspect()?;
        ensure!(state.matches_binding(&self.binding) && state.phase() == Phase::Approved && state.stage().is_none() && state.files().len() == 0, "initial journal not ready");
        self.recheck()?;
        verify_time_and_cancellation(self.binding.expires_unix(), deadline, cancelled)?;
        Ok(PersistedApproval { binding: self.binding.clone() })
    }

    /// Create the stage only after the initial journal and independent head
    /// have been persisted and a matching non-forgeable proof is established.
    /// No production proof constructor exists until anchor qualification.
    ///
    /// # Errors
    /// Rejects mismatched proof, cancellation, expiry, collision or I/O errors.
    pub fn create_stage(
        self,
        approval: PersistedApproval,
        deadline: Instant,
        cancelled: &impl Fn() -> bool,
    ) -> Result<LinuxReverseStage> {
        ensure!(
            approval.binding == self.binding,
            "journal approval mismatch"
        );
        self.recheck()?;
        verify_time_and_cancellation(self.binding.expires_unix(), deadline, cancelled)?;
        let stage_name = format!("reverse-{}.stage", self.transaction_id);
        mkdirat(&self.parents.work, stage_name.as_str(), Mode::RWXU)?;
        let stage: File = openat(
            &self.parents.work,
            stage_name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        let stage_id = directory_identity(&stage)?;
        ensure!(
            stage_id.device == self.parents.destination_id.device,
            "stage is on a different filesystem"
        );
        self.parents.work.sync_all()?;
        verify_time_and_cancellation(self.binding.expires_unix(), deadline, cancelled)?;
        Ok(LinuxReverseStage {
            parents: self.parents,
            lock: self.lock,
            lock_id: self.lock_id,
            lock_name: self.lock_name,
            owner: self.owner,
            stage,
            stage_id,
            stage_name,
            transaction_id: self.transaction_id,
            published: false,
            published_name: None,
        })
    }
}

impl LinuxReverseStage {
    /// Acquire the transaction's stable nonblocking OS lock, then exclusively
    /// create and sync an ownership record before creating the stage. An
    /// existing ownership record blocks a new attempt, even after process exit.
    ///
    /// A qualified parent is essential: no filesystem permission or same-UID
    /// isolation proof is inferred from these individual operations.
    ///
    /// # Errors
    /// Returns an error for an unsafe ID, altered identity, occupied record,
    /// contention, unsafe lock file, unsupported operation, or I/O failure.
    #[cfg(test)]
    fn begin(parents: QualifiedParents, transaction_id: &str) -> Result<Self> {
        let (lock, lock_id, lock_name) = acquire_lock(&parents, transaction_id, true)?;
        let owner_name = format!("reverse-{transaction_id}.owner");
        let mut owner: File = openat(
            &parents.work,
            owner_name.as_str(),
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        regular_identity(&owner)?;
        owner.write_all(b"teamy-mover-reverse-owner-v1\n")?;
        owner.write_all(transaction_id.as_bytes())?;
        owner.sync_all()?;
        parents.work.sync_all()?;
        let stage_name = format!("reverse-{transaction_id}.stage");
        mkdirat(&parents.work, stage_name.as_str(), Mode::RWXU)?;
        let stage: File = openat(
            &parents.work,
            stage_name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        let stage_id = directory_identity(&stage)?;
        ensure!(
            stage_id.device == parents.destination_id.device,
            "stage is on a different filesystem"
        );
        parents.work.sync_all()?;
        Ok(Self {
            parents,
            lock,
            lock_id,
            lock_name,
            owner,
            stage,
            stage_id,
            stage_name,
            transaction_id: transaction_id.to_owned(),
            published: false,
            published_name: None,
        })
    }

    /// Create one already-approved portable output name exclusively within the
    /// held stage. This does not prove the entry belongs to a manifest.
    ///
    /// # Errors
    /// Returns an error on invalid name, collision, identity change or I/O.
    pub fn create_file(&self, approved_name: &str) -> Result<File> {
        ensure!(!self.published, "stage already published");
        ensure!(
            crate::transfer::manifest::valid_component(approved_name),
            "invalid output name"
        );
        self.recheck()?;
        let file: File = openat(
            &self.stage,
            approved_name,
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?
        .into();
        ensure!(
            regular_identity(&file)?.device == self.stage_id.device,
            "file is on a different filesystem"
        );
        Ok(file)
    }

    /// Borrow an atomic journal/head backend under this stage's held lock.
    /// The initial journal must already have been synchronized before stage
    /// creation; this adapter does not provide an independent anchor.
    ///
    /// # Errors
    /// Rejects changed retained identities or an uncertain publication attempt.
    pub fn journal_backend(&self) -> Result<LinuxJournalBackend<'_>> {
        self.recheck()?;
        Ok(LinuxJournalBackend {
            owner: JournalOwner::WithStage(self),
            log: None,
            head: None,
            next_pending: 0,
            poisoned: false,
        })
    }

    /// Re-enumerate and hash the exact locally approved set under retained
    /// handles, and compare every identity with the inspected journal state.
    /// This is not a commit permit. Caller must keep the lock and qualifying
    /// protections throughout; a timeout does not stop a blocked syscall.
    ///
    /// # Errors
    /// Rejects unapproved, missing or changed entries, mismatched journal
    /// assertions, expiry, cancellation, timeout, or filesystem errors.
    pub fn verify_exact_set(
        &self,
        binding: &crate::transfer::linux_reverse_journal::Binding,
        state: &crate::transfer::linux_reverse_journal::InspectedState,
        deadline: Instant,
        cancelled: &impl Fn() -> bool,
    ) -> Result<VerifiedStage> {
        use crate::transfer::linux_reverse_journal::Phase;
        use crate::transfer::verified_stream::FileVerifier;
        use crate::transfer::verified_stream::MAX_CHUNK_BYTES;
        use std::collections::BTreeMap;
        use std::collections::BTreeSet;

        self.recheck()?;
        verify_time_and_cancellation(binding.expires_unix(), deadline, cancelled)?;
        ensure!(
            state.matches_binding(binding),
            "journal approval binding mismatch"
        );
        ensure!(
            binding.transaction_id() == self.transaction_id,
            "transaction mismatch"
        );
        let parent = binding.destination_parent();
        ensure!(
            parent.device == self.parents.destination_id.device
                && parent.inode == self.parents.destination_id.inode,
            "destination binding mismatch"
        );
        if self.published {
            ensure!(
                self.published_name.as_deref() == Some(binding.final_name())
                    && matches!(state.phase(), Phase::CommitIntent | Phase::Published),
                "publication not observed or journal phase invalid"
            );
        } else {
            ensure!(
                matches!(state.phase(), Phase::Receiving | Phase::Verified | Phase::CommitIntent),
                "journal phase not ready"
            );
        }
        let journal_stage = state
            .stage()
            .ok_or_else(|| eyre::eyre!("missing stage identity"))?;
        ensure!(
            journal_stage.device == self.stage_id.device
                && journal_stage.inode == self.stage_id.inode,
            "stage binding mismatch"
        );
        let manifest = binding.manifest()?;
        let expected: BTreeMap<_, _> = manifest.files().map(|file| (file.name(), file)).collect();
        let staged: BTreeMap<_, _> = state.files().collect();
        ensure!(
            expected.len() == manifest.files().len() && staged.len() == expected.len(),
            "journal file set incomplete"
        );
        let mut names = BTreeSet::new();
        let mut dir = rustix::fs::Dir::read_from(&self.stage)?;
        while let Some(entry) = dir.read() {
            verify_time_and_cancellation(binding.expires_unix(), deadline, cancelled)?;
            let entry = entry?;
            let name = entry
                .file_name()
                .to_str()
                .map_err(|_| eyre::eyre!("non-UTF-8 stage entry"))?;
            if name == "." || name == ".." {
                continue;
            }
            ensure!(
                expected.contains_key(name) && names.insert(name.to_owned()),
                "unexpected stage entry"
            );
        }
        ensure!(names.len() == expected.len(), "stage file set incomplete");
        for (name, approved) in expected {
            verify_time_and_cancellation(binding.expires_unix(), deadline, cancelled)?;
            let expected_id = staged
                .get(approved.id())
                .ok_or_else(|| eyre::eyre!("missing journal file identity"))?;
            let mut file: File = openat(
                &self.stage,
                name,
                OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )?
            .into();
            let id = regular_identity(&file)?;
            ensure!(
                id.device == expected_id.device
                    && id.inode == expected_id.inode
                    && id.device == self.stage_id.device,
                "file identity mismatch"
            );
            let before = file.metadata()?;
            ensure!(
                before.uid() == rustix::process::geteuid().as_raw()
                    && before.mode() & 0o077 == 0
                    && before.len() == approved.size(),
                "unsafe staged file"
            );
            file.sync_all()?;
            let mut verifier = FileVerifier::new(approved, std::io::sink());
            let mut buffer = [0_u8; MAX_CHUNK_BYTES];
            loop {
                verify_time_and_cancellation(binding.expires_unix(), deadline, cancelled)?;
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                verifier.push(&buffer[..count])?;
            }
            verifier.finish()?;
            let after = file.metadata()?;
            ensure!(
                regular_identity(&file)? == id
                    && after.len() == before.len()
                    && after.mtime() == before.mtime()
                    && after.mtime_nsec() == before.mtime_nsec()
                    && after.ctime() == before.ctime()
                    && after.ctime_nsec() == before.ctime_nsec(),
                "file changed during verification"
            );
        }
        self.stage.sync_all()?;
        let mut final_names = BTreeSet::new();
        let mut dir = rustix::fs::Dir::read_from(&self.stage)?;
        while let Some(entry) = dir.read() {
            verify_time_and_cancellation(binding.expires_unix(), deadline, cancelled)?;
            let entry = entry?;
            let name = entry
                .file_name()
                .to_str()
                .map_err(|_| eyre::eyre!("non-UTF-8 stage entry"))?;
            if name == "." || name == ".." {
                continue;
            }
            ensure!(final_names.insert(name.to_owned()), "duplicate stage entry");
        }
        ensure!(final_names == names, "stage file set changed");
        self.recheck()?;
        verify_time_and_cancellation(binding.expires_unix(), deadline, cancelled)?;
        Ok(VerifiedStage {
            stage: self.stage_id,
            transaction_id: self.transaction_id.clone(),
        })
    }

    fn recheck(&self) -> Result<()> {
        ensure!(
            directory_identity(&self.parents.work)? == self.parents.work_id,
            "work parent changed"
        );
        ensure!(
            directory_identity(&self.parents.destination)? == self.parents.destination_id,
            "destination changed"
        );
        ensure!(
            directory_identity(&self.stage)? == self.stage_id,
            "stage changed"
        );
        ensure!(
            regular_identity(&self.lock)? == self.lock_id,
            "lock changed"
        );
        regular_identity(&self.owner)?;
        let named = statat(
            &self.parents.work,
            self.lock_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        ensure!(
            named.st_dev == self.lock_id.device
                && named.st_ino == self.lock_id.inode
                && named.st_nlink == 1,
            "lock name changed"
        );
        if !self.published {
            let stage = statat(
                &self.parents.work,
                self.stage_name.as_str(),
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
            ensure!(
                stage.st_dev == self.stage_id.device && stage.st_ino == self.stage_id.inode,
                "stage name changed"
            );
        } else {
            let name = self
                .published_name
                .as_deref()
                .ok_or_else(|| eyre::eyre!("publication outcome requires inspection"))?;
            let published = statat(&self.parents.destination, name, AtFlags::SYMLINK_NOFOLLOW)?;
            ensure!(
                published.st_dev == self.stage_id.device && published.st_ino == self.stage_id.inode,
                "published name changed"
            );
        }
        Ok(())
    }

    /// Verify the complete set, persist the verified and commit-intent states,
    /// then reverify before issuing a single-use rename permit. Both the anchor
    /// and quiescent-writer evidence lack production constructors until they
    /// have been independently qualified.
    ///
    /// # Errors
    /// Rejects mismatched owner, approval, active writers, invalid state,
    /// failed verification or persistence, cancellation, expiry or timeout.
    pub fn persist_commit_intent<A: crate::transfer::reverse_journal_persistence::HeadAnchor>(
        &self,
        store: &mut crate::transfer::reverse_journal_persistence::JournalStore<'_, LinuxJournalBackend<'_>, QualifiedAnchor<A>>,
        binding: &crate::transfer::linux_reverse_journal::Binding,
        quiescent: &QuiescentStage,
        deadline: Instant,
        cancelled: &impl Fn() -> bool,
    ) -> Result<PersistedIntent> {
        use crate::transfer::linux_reverse_journal::{Phase, Transition};
        ensure!(store.backend().belongs_to_stage(self) && store.matches_binding(binding), "journal owner or binding mismatch");
        ensure!(quiescent.stage == self.stage_id && quiescent.transaction_id == self.transaction_id, "staging writers not qualified");
        let state = store.inspect()?;
        ensure!(state.phase() == Phase::Receiving, "journal phase not ready");
        self.verify_exact_set(binding, &state, deadline, cancelled)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        store.advance(Transition::Advance(Phase::Verified), now)?;
        let state = store.inspect()?;
        self.verify_exact_set(binding, &state, deadline, cancelled)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        store.advance(Transition::Advance(Phase::CommitIntent), now)?;
        let state = store.inspect()?;
        self.verify_exact_set(binding, &state, deadline, cancelled)?;
        Ok(PersistedIntent {
            transaction_id: self.transaction_id.clone(),
            stage: self.stage_id,
            destination: self.parents.destination_id,
            final_name: binding.final_name().to_owned(),
            expires_unix: binding.expires_unix(),
            evidence: IntentEvidence::Persisted { binding: binding.clone(), state },
        })
    }

    /// Publish a stage only with independently established, persisted intent.
    /// Before calling, the qualified owner must recheck exact manifest entries,
    /// identities, lengths and hashes, and must not dispatch after cancellation
    /// or expiry. A success is observed publication, not a durability or receipt
    /// claim: the caller must reverify the exact set, identities and hashes
    /// afterward. Inspect on any failure because rename may have happened.
    ///
    /// # Errors
    /// Rejects mismatched intent, invalid final name, a collision, or I/O error.
    pub fn publish(
        &mut self,
        intent: PersistedIntent,
        deadline: Instant,
        cancelled: &impl Fn() -> bool,
    ) -> Result<()> {
        ensure!(!self.published, "stage already published");
        verify_time_and_cancellation(intent.expires_unix, deadline, cancelled)?;
        ensure!(
            intent.transaction_id == self.transaction_id
                && intent.stage == self.stage_id
                && intent.destination == self.parents.destination_id,
            "intent binding mismatch"
        );
        ensure!(
            crate::transfer::manifest::valid_component(&intent.final_name),
            "invalid final name"
        );
        match &intent.evidence {
            IntentEvidence::Persisted { binding, state } => {
                self.verify_exact_set(binding, state, deadline, cancelled)?;
            }
            #[cfg(test)]
            IntentEvidence::Fixture => {}
        }
        self.recheck()?;
        verify_time_and_cancellation(intent.expires_unix, deadline, cancelled)?;
        // Once dispatched, even an error is treated as uncertain; never allow
        // another mutation or retry in this instance.
        self.published = true;
        renameat_with(
            &self.parents.work,
            self.stage_name.as_str(),
            &self.parents.destination,
            intent.final_name.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        let final_dir: File = openat(
            &self.parents.destination,
            intent.final_name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        ensure!(
            directory_identity(&final_dir)? == self.stage_id,
            "published identity mismatch"
        );
        self.published_name = Some(intent.final_name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TX: &str = "0123456789abcdef0123456789abcdef";

    fn deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(10)
    }

    // Synthetic test constructor only; a mode check is not a production
    // qualification of ancestry, mount or same-UID isolation.
    fn parents(root: &std::path::Path) -> QualifiedParents {
        let work = File::open(root.join("work")).unwrap();
        let destination = File::open(root.join("destination")).unwrap();
        QualifiedParents {
            work_id: directory_identity(&work).unwrap(),
            destination_id: directory_identity(&destination).unwrap(),
            work,
            destination,
        }
    }

    fn fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("work")).unwrap();
        std::fs::create_dir(root.path().join("destination")).unwrap();
        root
    }

    fn intent(stage: &LinuxReverseStage, name: &str) -> PersistedIntent {
        PersistedIntent {
            transaction_id: stage.transaction_id.clone(),
            stage: stage.stage_id,
            destination: stage.parents.destination_id,
            final_name: name.to_owned(),
            expires_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 600,
        }
    }

    #[test]
    fn stable_lock_and_owner_record_prevent_second_owner() {
        let root = fixture();
        let stage = LinuxReverseStage::begin(parents(root.path()), TX).unwrap();
        assert!(LinuxReverseStage::begin(parents(root.path()), TX).is_err());
        assert!(RecoveryLock::acquire(parents(root.path()), TX).is_err());
        drop(stage);
        // A crashed or finished owner never permits a fresh stage with the
        // same transaction; recovery must inspect the existing record.
        assert!(LinuxReverseStage::begin(parents(root.path()), TX).is_err());
        assert!(
            root.path()
                .join("work")
                .join(format!("reverse-{TX}.owner"))
                .exists()
        );
        let recovery = RecoveryLock::acquire(parents(root.path()), TX).unwrap();
        assert!(RecoveryLock::acquire(parents(root.path()), TX).is_err());
        assert!(LinuxReverseStage::begin(parents(root.path()), TX).is_err());
        drop(recovery);
        assert!(RecoveryLock::acquire(parents(root.path()), TX).is_ok());
    }

    #[test]
    fn output_creation_is_exclusive_and_only_simple_components() {
        let root = fixture();
        let stage = LinuxReverseStage::begin(parents(root.path()), TX).unwrap();
        let mut file = stage.create_file("sample.bin").unwrap();
        file.write_all(b"synthetic").unwrap();
        assert!(stage.create_file("sample.bin").is_err());
        assert!(stage.create_file("../outside").is_err());
        assert!(!root.path().join("outside").exists());
    }

    #[test]
    fn no_replace_collision_preserves_both_and_forbids_retry() {
        let root = fixture();
        let mut stage = LinuxReverseStage::begin(parents(root.path()), TX).unwrap();
        std::fs::create_dir(root.path().join("destination").join("result")).unwrap();
        std::fs::write(
            root.path()
                .join("destination")
                .join("result")
                .join("existing"),
            b"keep",
        )
        .unwrap();
        let proof = intent(&stage, "result");
        assert!(stage.publish(proof, deadline(), &|| false).is_err());
        assert_eq!(
            std::fs::read(
                root.path()
                    .join("destination")
                    .join("result")
                    .join("existing")
            )
            .unwrap(),
            b"keep"
        );
        assert!(
            root.path()
                .join("work")
                .join(format!("reverse-{TX}.stage"))
                .exists()
        );
        let proof = intent(&stage, "other");
        assert!(stage.publish(proof, deadline(), &|| false).is_err());
        assert!(!root.path().join("destination").join("other").exists());
    }

    #[test]
    fn bound_intent_renames_without_claiming_durability() {
        let root = fixture();
        let mut stage = LinuxReverseStage::begin(parents(root.path()), TX).unwrap();
        let mut output = stage.create_file("sample.bin").unwrap();
        output.write_all(b"synthetic").unwrap();
        output.sync_all().unwrap();
        let cancelled = intent(&stage, "result");
        assert!(stage.publish(cancelled, deadline(), &|| true).is_err());
        let mut expired = intent(&stage, "result");
        expired.expires_unix = 0;
        assert!(stage.publish(expired, deadline(), &|| false).is_err());
        assert!(!root.path().join("destination").join("result").exists());
        let bad = intent(&stage, "../bad");
        assert!(stage.publish(bad, deadline(), &|| false).is_err());
        let proof = intent(&stage, "result");
        stage.publish(proof, deadline(), &|| false).unwrap();
        assert_eq!(
            std::fs::read(
                root.path()
                    .join("destination")
                    .join("result")
                    .join("sample.bin")
            )
            .unwrap(),
            b"synthetic"
        );
        assert!(stage.create_file("later.bin").is_err());
    }

    #[test]
    fn symlink_lock_is_rejected_without_touching_target() {
        use std::os::unix::fs::symlink;
        let root = fixture();
        let target = root.path().join("target");
        std::fs::write(&target, b"untouched").unwrap();
        symlink(
            &target,
            root.path().join("work").join(format!("reverse-{TX}.lock")),
        )
        .unwrap();
        assert!(LinuxReverseStage::begin(parents(root.path()), TX).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"untouched");
    }

    #[test]
    fn corrupt_owner_record_cannot_be_used_for_recovery() {
        let root = fixture();
        let stage = LinuxReverseStage::begin(parents(root.path()), TX).unwrap();
        drop(stage);
        let owner = root.path().join("work").join(format!("reverse-{TX}.owner"));
        std::fs::write(owner, b"broken").unwrap();
        assert!(RecoveryLock::acquire(parents(root.path()), TX).is_err());
        assert!(LinuxReverseStage::begin(parents(root.path()), TX).is_err());
    }

    #[test]
    fn journal_backend_rejects_unobserved_or_changed_file() {
        use crate::transfer::reverse_journal_persistence::JournalBackend;
        let root = fixture();
        let stage = LinuxReverseStage::begin(parents(root.path()), TX).unwrap();
        let mut backend = stage.journal_backend().unwrap();
        assert!(backend.replace_log_and_sync(b"first").is_err());
        assert!(backend.read_log().unwrap().is_none());
        backend.replace_log_and_sync(b"first").unwrap();
        assert_eq!(backend.read_log().unwrap().unwrap(), b"first");
        assert!(backend.read_head().unwrap().is_none());
        backend.replace_head_and_sync(b"head").unwrap();
        assert_eq!(backend.read_head().unwrap().unwrap(), b"head");
        let log = root
            .path()
            .join("work")
            .join(format!("reverse-{TX}.journal"));
        std::fs::write(log, b"changed").unwrap();
        assert!(backend.replace_log_and_sync(b"second").is_err());
    }

    #[test]
    fn verifies_exact_set_and_detects_unexpected_files_and_cancellation() {
        use crate::transfer::linux_reverse_journal::Approval;
        use crate::transfer::linux_reverse_journal::Binding;
        use crate::transfer::linux_reverse_journal::Identity as JournalIdentity;
        use crate::transfer::linux_reverse_journal::Phase;
        use crate::transfer::linux_reverse_journal::Transition;
        use crate::transfer::reverse_journal_persistence::HeadAnchor;
        use crate::transfer::reverse_journal_persistence::JournalStore;
        use sha2::Digest;
        use sha2::Sha256;
        use std::time::Duration;

        struct SyntheticAnchor(Option<crate::transfer::linux_reverse_journal::Head>);
        impl HeadAnchor for SyntheticAnchor {
            fn read_anchor(
                &mut self,
            ) -> Result<Option<crate::transfer::linux_reverse_journal::Head>> {
                Ok(self.0.clone())
            }
            fn advance_anchor_and_sync(
                &mut self,
                previous: Option<&crate::transfer::linux_reverse_journal::Head>,
                next: &crate::transfer::linux_reverse_journal::Head,
            ) -> Result<()> {
                ensure!(self.0.as_ref() == previous, "anchor changed");
                self.0 = Some(next.clone());
                Ok(())
            }
        }
        let root = fixture();
        let stage = LinuxReverseStage::begin(parents(root.path()), TX).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let hash = format!("{:x}", Sha256::digest(b"hello"));
        let raw = format!(
            r#"{{"aggregate_bytes":5,"expires_unix":{},"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{hash}","size":5}}],"transaction_id":"{TX}","version":1}}"#,
            now + 600
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let binding = Binding::from_approval(&Approval {
            protocol: "teamy-mover-reverse-v1",
            direction: "windows-to-linux",
            manifest: raw.as_bytes(),
            manifest_sha256: &digest,
            transaction_id: TX,
            client_pin: &"1".repeat(64),
            server_pin: &"2".repeat(64),
            destination_parent: JournalIdentity {
                device: stage.parents.destination_id.device,
                inode: stage.parents.destination_id.inode,
            },
            final_name: "result",
            now_unix: now,
        })
        .unwrap();
        let mut file = stage.create_file("one.bin").unwrap();
        file.write_all(b"hello").unwrap();
        file.sync_all().unwrap();
        let file_id = regular_identity(&file).unwrap();
        drop(file);
        let mut backend = stage.journal_backend().unwrap();
        let mut anchor = SyntheticAnchor(None);
        let mut store = JournalStore::initialize(&mut backend, &mut anchor, &binding, now).unwrap();
        store
            .advance(
                Transition::Stage(JournalIdentity {
                    device: stage.stage_id.device,
                    inode: stage.stage_id.inode,
                }),
                now,
            )
            .unwrap();
        store
            .advance(Transition::Advance(Phase::Receiving), now)
            .unwrap();
        store
            .advance(
                Transition::File {
                    id: "one".to_owned(),
                    identity: JournalIdentity {
                        device: file_id.device,
                        inode: file_id.inode,
                    },
                },
                now,
            )
            .unwrap();
        let state = store.inspect().unwrap();
        let wrong_binding = Binding::from_approval(&Approval {
            protocol: "teamy-mover-reverse-v1",
            direction: "windows-to-linux",
            manifest: raw.as_bytes(),
            manifest_sha256: &digest,
            transaction_id: TX,
            client_pin: &"3".repeat(64),
            server_pin: &"2".repeat(64),
            destination_parent: JournalIdentity {
                device: stage.parents.destination_id.device,
                inode: stage.parents.destination_id.inode,
            },
            final_name: "result",
            now_unix: now,
        })
        .unwrap();
        assert!(
            stage
                .verify_exact_set(
                    &wrong_binding,
                    &state,
                    Instant::now() + Duration::from_secs(10),
                    &|| false
                )
                .is_err()
        );
        let proof = stage
            .verify_exact_set(
                &binding,
                &state,
                Instant::now() + Duration::from_secs(10),
                &|| false,
            )
            .unwrap();
        assert!(proof.matches_stage(&stage));
        assert!(
            stage
                .verify_exact_set(
                    &binding,
                    &state,
                    Instant::now() + Duration::from_secs(10),
                    &|| true
                )
                .is_err()
        );
        stage.create_file("extra.bin").unwrap();
        assert!(
            stage
                .verify_exact_set(
                    &binding,
                    &state,
                    Instant::now() + Duration::from_secs(10),
                    &|| false
                )
                .is_err()
        );
    }
    #[test]
    fn initializes_journal_before_stage_creation() {
        use crate::transfer::linux_reverse_journal::Approval;
        use crate::transfer::linux_reverse_journal::Binding;
        use crate::transfer::linux_reverse_journal::Identity as JournalIdentity;
        use crate::transfer::reverse_journal_persistence::HeadAnchor;
        use crate::transfer::reverse_journal_persistence::JournalStore;
        use sha2::Digest;
        use sha2::Sha256;
        use std::time::Duration;

        struct SyntheticAnchor(Option<crate::transfer::linux_reverse_journal::Head>);
        impl HeadAnchor for SyntheticAnchor {
            fn read_anchor(
                &mut self,
            ) -> Result<Option<crate::transfer::linux_reverse_journal::Head>> {
                Ok(self.0.clone())
            }
            fn advance_anchor_and_sync(
                &mut self,
                previous: Option<&crate::transfer::linux_reverse_journal::Head>,
                next: &crate::transfer::linux_reverse_journal::Head,
            ) -> Result<()> {
                ensure!(self.0.as_ref() == previous, "anchor changed");
                self.0 = Some(next.clone());
                Ok(())
            }
        }
        let root = fixture();
        let parents = parents(root.path());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let hash = format!("{:x}", Sha256::digest(b"hello"));
        let raw = format!(
            r#"{{"aggregate_bytes":5,"expires_unix":{},"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{hash}","size":5}}],"transaction_id":"{TX}","version":1}}"#,
            now + 600
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let binding = Binding::from_approval(&Approval {
            protocol: "teamy-mover-reverse-v1",
            direction: "windows-to-linux",
            manifest: raw.as_bytes(),
            manifest_sha256: &digest,
            transaction_id: TX,
            client_pin: &"1".repeat(64),
            server_pin: &"2".repeat(64),
            destination_parent: JournalIdentity {
                device: parents.destination_id.device,
                inode: parents.destination_id.inode,
            },
            final_name: "result",
            now_unix: now,
        })
        .unwrap();
        let pre = LinuxPreStage::begin(
            parents,
            binding.clone(),
            Instant::now() + Duration::from_secs(10),
            &|| false,
        )
        .unwrap();
        let stage_path = root.path().join("work").join(format!("reverse-{TX}.stage"));
        assert!(!stage_path.exists());
        // This private fixture wrapper is not an operational anchor qualifier.
        let mut anchor = QualifiedAnchor { anchor: SyntheticAnchor(None) };
        let approval = {
            let mut backend = pre.journal_backend().unwrap();
            let mut store =
                JournalStore::initialize(&mut backend, &mut anchor, &binding, now).unwrap();
            assert!(store.inspect().unwrap().stage().is_none());
            assert!(!stage_path.exists());
            pre.persisted_approval(&mut store, Instant::now() + Duration::from_secs(10), &|| false).unwrap()
        };
        let stage = pre
            .create_stage(
                approval,
                Instant::now() + Duration::from_secs(10),
                &|| false,
            )
            .unwrap();
        assert_eq!(directory_identity(&stage.stage).unwrap(), stage.stage_id);
        assert!(stage_path.exists());
    }
}
