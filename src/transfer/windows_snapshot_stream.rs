//! Retained-handle Windows snapshot streaming for the reverse service.
//!
//! Production qualification remains gated on approved trust and transport.

use super::manifest::ApprovedManifest;
use super::reverse_server::QualifiedReverseSource;
use super::reverse_server::sealed;
use super::windows_source::InspectedPrivateSnapshot;
use eyre::Result;
use eyre::ensure;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

const IDLE: u8 = 0;
const ACTIVE: u8 = 1;
const POISONED: u8 = 2;

/// Retained transaction protections, checked before a successful terminal.
/// The production constructor requires matching retained source evidence.
pub(crate) trait SnapshotProtection: Send + 'static {
    fn post_check(&mut self, check: &dyn Fn() -> Result<()>) -> Result<()>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reading,
    EndOfStream,
    Checked,
}

struct Core<G> {
    id: String,
    manifest: ApprovedManifest,
    snapshot: InspectedPrivateSnapshot,
    protection: G,
    phase: Phase,
    authorization_not_before: Option<u64>,
}

/// A single-flight stream over a retained snapshot and its transaction guards.
/// Private fields and the absent production constructor keep it unqualified.
pub(crate) struct RetainedSnapshotStream<G> {
    id: String,
    core: Arc<Mutex<Core<G>>>,
    gate: Arc<AtomicU8>,
}

impl<G> std::fmt::Debug for RetainedSnapshotStream<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetainedSnapshotStream")
            .finish_non_exhaustive()
    }
}

struct Flight {
    gate: Arc<AtomicU8>,
    completed: bool,
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.gate.store(
            if self.completed { IDLE } else { POISONED },
            Ordering::Release,
        );
    }
}

impl<G: super::windows_source::SourcePlatformEvidence>
    RetainedSnapshotStream<super::windows_source::SourceEvidenceHandle<G>>
{
    /// Construct from an already rechecked, uniquely owned snapshot. The
    /// caller must bind the ID and establish its cursor under the worker gate.
    pub(crate) fn from_bound_snapshot(
        qualification: &super::windows_source::SourceQualification,
        id: String,
        manifest: ApprovedManifest,
        snapshot: InspectedPrivateSnapshot,
        protection: super::windows_source::SourceEvidenceHandle<G>,
    ) -> Result<Self> {
        qualification.validate_snapshot(&id, &manifest, &snapshot)?;
        protection.verify_qualification(qualification)?;
        let authorization_not_before = qualification.authorization_not_before()?;
        Ok(Self {
            id: id.clone(),
            core: Arc::new(Mutex::new(Core {
                id,
                manifest,
                snapshot,
                protection,
                phase: Phase::Reading,
                authorization_not_before,
            })),
            gate: Arc::new(AtomicU8::new(IDLE)),
        })
    }
}

impl<G: SnapshotProtection> RetainedSnapshotStream<G> {
    async fn run<T: Send + 'static>(
        &mut self,
        work: impl FnOnce(&mut Core<G>, &dyn Fn() -> Result<()>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        ensure!(
            self.gate
                .compare_exchange(IDLE, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "snapshot I/O busy or requires inspection"
        );
        let mut flight = Flight {
            gate: Arc::clone(&self.gate),
            completed: false,
        };
        let worker_gate = Arc::clone(&self.gate);
        let core = Arc::clone(&self.core);
        let result = tokio::task::spawn_blocking(move || {
            let mut core = core
                .lock()
                .map_err(|_error| eyre::eyre!("snapshot worker unavailable"))?;
            let expires = core.manifest.expires_unix();
            let not_before = core.authorization_not_before;
            let check = || -> Result<()> {
                super::windows_acl::ensure_not_impersonating()?;
                ensure!(
                    worker_gate.load(Ordering::Acquire) == ACTIVE,
                    "snapshot I/O cancelled"
                );
                let now = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs();
                ensure!(now < expires, "snapshot approval expired");
                ensure!(
                    not_before.is_none_or(|start| now >= start),
                    "snapshot approval not yet valid"
                );
                Ok(())
            };
            check()?;
            let value = work(&mut core, &check)?;
            check()?;
            Ok::<_, eyre::Report>(value)
        })
        .await??;
        flight.completed = true;
        Ok(result)
    }
}

impl<G: SnapshotProtection> sealed::Sealed for RetainedSnapshotStream<G> {}

impl<G: SnapshotProtection> QualifiedReverseSource for RetainedSnapshotStream<G> {
    fn id(&self) -> &str {
        &self.id
    }

    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        self.run(|core, check| {
            ensure!(
                core.phase == Phase::Reading,
                "snapshot not in reading state"
            );
            let approved = core
                .manifest
                .files()
                .find(|file| file.id() == core.id)
                .ok_or_else(|| eyre::eyre!("snapshot ID not approved"))?;
            let chunk = core.snapshot.read_next_chunk(approved, check)?;
            if chunk.is_none() {
                core.phase = Phase::EndOfStream;
            }
            Ok(chunk)
        })
        .await
    }

    async fn post_check(&mut self) -> Result<()> {
        self.run(|core, check| {
            ensure!(
                core.phase == Phase::EndOfStream,
                "snapshot stream not finished"
            );
            core.protection.post_check(check)?;
            let approved = core
                .manifest
                .files()
                .find(|file| file.id() == core.id)
                .ok_or_else(|| eyre::eyre!("snapshot ID not approved"))?;
            core.snapshot.recheck_with_check(approved, check)?;
            core.protection.post_check(check)?;
            core.phase = Phase::Checked;
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::manifest::parse_approved_manifest;
    use crate::transfer::windows_acl::create_synthetic_private_directory;
    use crate::transfer::windows_lock::directory_identity;
    use sha2::Digest;
    use sha2::Sha256;
    use std::fs::File;

    struct SyntheticProtection(tempfile::TempDir, bool);
    impl SnapshotProtection for SyntheticProtection {
        fn post_check(&mut self, check: &dyn Fn() -> Result<()>) -> Result<()> {
            check()?;
            ensure!(self.0.path().is_dir(), "synthetic guard unavailable");
            ensure!(!self.1, "synthetic protection failure");
            Ok(())
        }
    }

    fn fixture_with_failure(fail_post_check: bool) -> RetainedSnapshotStream<SyntheticProtection> {
        fixture_with_content(b"synthetic source", fail_post_check)
    }

    fn fixture_with_content(
        contents: &[u8],
        fail_post_check: bool,
    ) -> RetainedSnapshotStream<SyntheticProtection> {
        let root = tempfile::tempdir().unwrap();
        let private = create_synthetic_private_directory(&root.path().join("private")).unwrap();
        let parent = directory_identity(&private).unwrap();
        let source_path = root.path().join("source.bin");
        std::fs::write(&source_path, contents).unwrap();
        let transaction = "0123456789abcdef0123456789abcdef";
        let file_hash = format!("{:x}", Sha256::digest(contents));
        let raw = format!(
            r#"{{"aggregate_bytes":{},"expires_unix":4102444800,"file_count":1,"files":[{{"id":"one","name":"one.bin","sha256":"{file_hash}","size":{}}}],"transaction_id":"{transaction}","version":1}}"#,
            contents.len(),
            contents.len()
        );
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let manifest = parse_approved_manifest(raw.as_bytes(), &digest, transaction, 1).unwrap();
        let snapshot = InspectedPrivateSnapshot::capture(
            &private,
            parent,
            "snapshot.bin",
            &mut File::open(source_path).unwrap(),
            manifest.files().next().unwrap(),
        )
        .unwrap();
        RetainedSnapshotStream {
            id: "one".to_owned(),
            core: Arc::new(Mutex::new(Core {
                id: "one".to_owned(),
                manifest,
                snapshot,
                protection: SyntheticProtection(root, fail_post_check),
                phase: Phase::Reading,
                authorization_not_before: None,
            })),
            gate: Arc::new(AtomicU8::new(IDLE)),
        }
    }

    fn fixture() -> RetainedSnapshotStream<SyntheticProtection> {
        fixture_with_failure(false)
    }

    #[tokio::test]
    async fn streams_snapshot_and_checks_retained_state_after_eof() {
        let mut source = fixture();
        assert_eq!(
            source.next_chunk().await.unwrap().unwrap(),
            b"synthetic source"
        );
        assert!(source.next_chunk().await.unwrap().is_none());
        source.post_check().await.unwrap();
        assert!(source.next_chunk().await.is_err());
    }

    #[tokio::test]
    async fn snapshot_refuses_chunk_before_authorization_start() {
        let mut source = fixture();
        source.core.lock().unwrap().authorization_not_before = Some(4102444800);
        assert!(source.next_chunk().await.is_err());
        assert!(source.next_chunk().await.is_err());
    }

    #[tokio::test]
    async fn empty_approved_snapshot_emits_no_data_and_checks_after_eof() {
        let mut source = fixture_with_content(b"", false);
        assert!(source.next_chunk().await.unwrap().is_none());
        source.post_check().await.unwrap();
    }

    #[tokio::test]
    async fn exact_chunk_and_one_byte_over_have_independent_lengths() {
        for length in [
            super::super::verified_stream::MAX_CHUNK_BYTES,
            super::super::verified_stream::MAX_CHUNK_BYTES + 1,
        ] {
            let contents = vec![42; length];
            let mut source = fixture_with_content(&contents, false);
            let mut read = Vec::new();
            while let Some(chunk) = source.next_chunk().await.unwrap() {
                assert!(chunk.len() <= super::super::verified_stream::MAX_CHUNK_BYTES);
                read.extend_from_slice(&chunk);
            }
            assert_eq!(read, contents);
            source.post_check().await.unwrap();
        }
    }

    #[tokio::test]
    async fn separate_retained_snapshots_keep_independent_cursors() {
        let first = vec![7; super::super::verified_stream::MAX_CHUNK_BYTES + 1];
        let second = vec![8; super::super::verified_stream::MAX_CHUNK_BYTES + 1];
        let mut left = fixture_with_content(&first, false);
        let mut right = fixture_with_content(&second, false);
        assert_eq!(
            left.next_chunk().await.unwrap().unwrap(),
            first[..first.len() - 1]
        );
        assert_eq!(
            right.next_chunk().await.unwrap().unwrap(),
            second[..second.len() - 1]
        );
        assert_eq!(left.next_chunk().await.unwrap().unwrap(), [7]);
        assert_eq!(right.next_chunk().await.unwrap().unwrap(), [8]);
        assert!(left.next_chunk().await.unwrap().is_none());
        assert!(right.next_chunk().await.unwrap().is_none());
        left.post_check().await.unwrap();
        right.post_check().await.unwrap();
    }

    #[tokio::test]
    async fn post_check_before_eof_poisoned_and_prevents_reads() {
        let mut source = fixture();
        assert!(source.post_check().await.is_err());
        assert!(source.next_chunk().await.is_err());
    }

    #[tokio::test]
    async fn failed_guard_post_check_prevents_success_and_retry() {
        let mut source = fixture_with_failure(true);
        assert!(source.next_chunk().await.unwrap().is_some());
        assert!(source.next_chunk().await.unwrap().is_none());
        assert!(source.post_check().await.is_err());
        assert!(source.post_check().await.is_err());
    }

    #[tokio::test]
    async fn cancelled_waiter_poisoned_while_worker_retains_snapshot() {
        let mut source = fixture();
        let gate = Arc::clone(&source.gate);
        let core = Arc::downgrade(&source.core);
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let task = tokio::spawn(async move {
            source
                .run(move |_core, _check| {
                    let _sent = started.send(());
                    wait.recv()?;
                    Ok(())
                })
                .await
        });
        ready.await.unwrap();
        task.abort();
        let _cancelled = task.await;
        assert_eq!(gate.load(Ordering::Acquire), POISONED);
        assert!(core.upgrade().is_some());
        release.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while core.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
