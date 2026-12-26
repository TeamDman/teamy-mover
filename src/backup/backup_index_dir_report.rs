use super::BackupLedgerStore;
use super::FileHashBundle;
use super::NtfsFileIdentity;
use crate::mobile_serve::is_symlink_or_reparse;
use eyre::Context;
use eyre::ensure;
use facet::Facet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;
use teamy_cancellation::CancellationScope;

/// Summary returned after indexing an existing desktop directory into the backup ledger.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct BackupIndexDirReport {
    /// Canonicalized root directory that was scanned.
    pub root_dir: String,
    /// Backup ledger NDJSON file updated.
    pub ledger_path: String,
    /// Regular non-symlink files discovered under `root_dir`.
    pub files_scanned: usize,
    /// Files newly hashed and appended to the ledger.
    pub files_newly_indexed: usize,
    /// Files skipped because the ledger already holds a matching path + size + timestamp/NTFS entry.
    pub files_already_current: usize,
    /// Automatic metadata-edit lineage links appended during indexing.
    pub lineage_links_added: usize,
    /// Entries skipped due to non-regular types, symlinks, staging prefixes, or unreadable files.
    pub files_skipped: usize,
    /// Total bytes streamed through `SHA-256` during this indexing run.
    pub bytes_hashed: u64,
}

impl BackupIndexDirReport {
    /// Recursively index regular files under `root_dir` into `ledger` so previously backed-up
    /// directories (such as a local `OneDrive` Camera Roll) seed the ledger with zero re-uploads.
    ///
    /// Already-recorded files whose `(size_bytes, modified_unix_ms)` and NTFS identity are
    /// unchanged are skipped without re-hashing.
    ///
    /// # Errors
    /// Returns an error if `root_dir` is invalid, unreadable, cancelled, or ledger append fails.
    #[expect(
        clippy::too_many_lines,
        reason = "Sequential recursive directory indexing procedure belongs in one readable pass"
    )]
    pub fn execute(
        root_dir: &Path,
        ledger: &mut BackupLedgerStore,
        origin_device: &str,
        cancellation: &CancellationScope,
    ) -> eyre::Result<Self> {
        let root_meta = fs::symlink_metadata(root_dir)
            .with_context(|| format!("directory does not exist: '{}'", root_dir.display()))?;
        ensure!(
            !is_symlink_or_reparse(&root_meta) && root_meta.is_dir(),
            "root_dir must be a real non-symlink directory: '{}'",
            root_dir.display()
        );
        let canonical_root = fs::canonicalize(root_dir)
            .with_context(|| format!("failed to canonicalize '{}'", root_dir.display()))?;

        let mut report = Self {
            root_dir: canonical_root.display().to_string(),
            ledger_path: ledger.path().display().to_string(),
            files_scanned: 0,
            files_newly_indexed: 0,
            files_already_current: 0,
            lineage_links_added: 0,
            files_skipped: 0,
            bytes_hashed: 0,
        };

        let mut stack: Vec<PathBuf> = vec![canonical_root];
        while let Some(dir) = stack.pop() {
            cancellation.bail_if_cancelled()?;
            let read_dir = match fs::read_dir(&dir) {
                Ok(iter) => iter,
                Err(err) => {
                    tracing::warn!(dir = %dir.display(), %err, "Skipping unreadable directory");
                    report.files_skipped = report.files_skipped.saturating_add(1);
                    continue;
                }
            };

            let mut entries: Vec<PathBuf> = Vec::new();
            for entry_res in read_dir {
                match entry_res {
                    Ok(entry) => entries.push(entry.path()),
                    Err(_) => {
                        report.files_skipped = report.files_skipped.saturating_add(1);
                    }
                }
            }
            entries.sort();

            for path in entries {
                cancellation.bail_if_cancelled()?;
                if let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && name.starts_with(".teamy-mover-upload-")
                {
                    report.files_skipped = report.files_skipped.saturating_add(1);
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    report.files_skipped = report.files_skipped.saturating_add(1);
                    continue;
                };
                if is_symlink_or_reparse(&meta) {
                    report.files_skipped = report.files_skipped.saturating_add(1);
                    continue;
                }
                if meta.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !meta.is_file() {
                    report.files_skipped = report.files_skipped.saturating_add(1);
                    continue;
                }

                report.files_scanned = report.files_scanned.saturating_add(1);
                let path_str = path.display().to_string();
                let size_bytes = meta.len();
                let modified_unix_ms = meta
                    .modified()
                    .ok()
                    .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
                    .and_then(|dur| i64::try_from(dur.as_millis()).ok());
                let ntfs_identity = NtfsFileIdentity::read_from_path(&path);

                if let Some(existing) = ledger.latest_for_path(&path_str)
                    && existing.size_bytes == size_bytes
                    && existing.modified_unix_ms == modified_unix_ms
                    && (existing.ntfs_identity.is_none() || existing.ntfs_identity == ntfs_identity)
                {
                    report.files_already_current = report.files_already_current.saturating_add(1);
                    continue;
                }

                let hashes = match FileHashBundle::compute_from_path(&path) {
                    Ok(bundle) => bundle,
                    Err(err) => {
                        tracing::warn!(file = %path.display(), %err, "Skipping unreadable file during backup index");
                        report.files_skipped = report.files_skipped.saturating_add(1);
                        continue;
                    }
                };
                let lineage_added = ledger.record_present(
                    &hashes.file_sha256,
                    &hashes.media_payload_hash,
                    hashes.size_bytes,
                    &path_str,
                    ntfs_identity,
                    modified_unix_ms,
                    origin_device,
                )?;
                report.files_newly_indexed = report.files_newly_indexed.saturating_add(1);
                report.bytes_hashed = report.bytes_hashed.saturating_add(hashes.size_bytes);
                if lineage_added {
                    report.lineage_links_added = report.lineage_links_added.saturating_add(1);
                }
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teamy_cancellation::CancellationToken;
    use tempfile::TempDir;

    #[test]
    fn index_dir_seeds_ledger_and_skips_unchanged_files_on_repeat_run() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let camera_dir = tmp.path().join("CameraRoll");
        let nested = camera_dir.join("2026");
        fs::create_dir_all(&nested)?;
        fs::write(camera_dir.join("a.txt"), b"photo-placeholder-a")?;
        fs::write(nested.join("b.txt"), b"photo-placeholder-b")?;

        let ledger_path = tmp.path().join("ledger.ndjson");
        let mut ledger = BackupLedgerStore::open(&ledger_path)?;
        let token = CancellationToken::new();

        let first = token.with_scope(|scope| {
            BackupIndexDirReport::execute(&camera_dir, &mut ledger, "desktop-seed", &scope)
        })?;
        assert_eq!(first.files_scanned, 2);
        assert_eq!(first.files_newly_indexed, 2);
        assert_eq!(first.files_already_current, 0);
        assert!(first.bytes_hashed > 0);

        let second = token.with_scope(|scope| {
            BackupIndexDirReport::execute(&camera_dir, &mut ledger, "desktop-seed", &scope)
        })?;
        assert_eq!(second.files_scanned, 2);
        assert_eq!(second.files_newly_indexed, 0);
        assert_eq!(second.files_already_current, 2);
        assert_eq!(second.bytes_hashed, 0);
        Ok(())
    }
}
