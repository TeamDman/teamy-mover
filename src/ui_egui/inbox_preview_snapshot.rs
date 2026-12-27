use super::inbox_preview_entry::InboxPreviewEntry;
use std::cmp::Ordering;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

/// Maximum number of sorted top-level entries retained for rendering in the desktop Inbox preview.
pub(crate) const MAX_INBOX_PREVIEW_ENTRIES: usize = 200;

/// Off-render-thread snapshot of the active Inbox directory contents and exact top-level totals.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct InboxPreviewSnapshot {
    /// Active inbox directory path that was scanned.
    pub(crate) inbox_path: PathBuf,
    /// Whether `inbox_path` currently exists on disk.
    pub(crate) exists: bool,
    /// Exact count of visible top-level items (files + subdirectories).
    pub(crate) total_entries: usize,
    /// Exact count of visible top-level files.
    pub(crate) total_files: usize,
    /// Exact count of visible top-level subdirectories.
    pub(crate) total_dirs: usize,
    /// Exact sum of top-level file byte sizes.
    pub(crate) total_bytes: u64,
    /// `true` when `total_entries > entries.len()` due to the preview entry display cap.
    pub(crate) truncated: bool,
    /// Bounded preview list sorted directories-first, then newest-modified, then name.
    pub(crate) entries: Vec<InboxPreviewEntry>,
    /// Optional human-readable error if the inbox directory could not be inspected.
    pub(crate) error: Option<String>,
}

impl InboxPreviewSnapshot {
    /// Scan `inbox_path` synchronously (call only on a background worker thread), computing exact
    /// top-level item/file/directory counts and total bytes while bounding retained display rows
    /// to `max_entries`.
    #[must_use]
    pub(crate) fn scan(inbox_path: &Path, max_entries: usize) -> Self {
        let meta = match fs::symlink_metadata(inbox_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Self {
                    inbox_path: inbox_path.to_path_buf(),
                    exists: false,
                    ..Self::default()
                };
            }
            Err(error) => {
                return Self {
                    inbox_path: inbox_path.to_path_buf(),
                    exists: false,
                    error: Some(format!("Could not inspect inbox: {error}")),
                    ..Self::default()
                };
            }
        };

        if !meta.is_dir() {
            return Self {
                inbox_path: inbox_path.to_path_buf(),
                exists: true,
                error: Some("Configured inbox path is not a directory".to_owned()),
                ..Self::default()
            };
        }

        let read_dir = match fs::read_dir(inbox_path) {
            Ok(iter) => iter,
            Err(error) => {
                return Self {
                    inbox_path: inbox_path.to_path_buf(),
                    exists: true,
                    error: Some(format!("Could not read inbox directory: {error}")),
                    ..Self::default()
                };
            }
        };

        let mut total_entries = 0_usize;
        let mut total_files = 0_usize;
        let mut total_dirs = 0_usize;
        let mut total_bytes = 0_u64;
        let prune_threshold = max_entries.saturating_mul(4).max(max_entries);
        let mut entries = Vec::with_capacity(max_entries.min(64));

        for item in read_dir {
            let Ok(entry) = item else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".teamy-mover-upload-") || name.starts_with(".teamy-mover-backup-")
            {
                continue;
            }
            let entry_path = entry.path();
            let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            let is_dir = entry_meta.is_dir();
            let size_bytes = if is_dir { 0 } else { entry_meta.len() };
            let modified_unix_ms = entry_meta
                .modified()
                .ok()
                .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
                .and_then(|dur| u64::try_from(dur.as_millis()).ok())
                .unwrap_or(0);

            total_entries += 1;
            if is_dir {
                total_dirs += 1;
            } else {
                total_files += 1;
                total_bytes = total_bytes.saturating_add(size_bytes);
            }

            if max_entries > 0 {
                entries.push(InboxPreviewEntry {
                    name,
                    path: entry_path,
                    is_dir,
                    size_bytes,
                    modified_unix_ms,
                });
                if entries.len() > prune_threshold {
                    entries.sort_by(compare_preview_entries);
                    entries.truncate(max_entries);
                }
            }
        }

        entries.sort_by(compare_preview_entries);
        entries.truncate(max_entries);
        let truncated = total_entries > entries.len();

        Self {
            inbox_path: inbox_path.to_path_buf(),
            exists: true,
            total_entries,
            total_files,
            total_dirs,
            total_bytes,
            truncated,
            entries,
            error: None,
        }
    }

    /// Concise summary pill label describing the current inbox state (e.g. `Empty`, `3 items · 1.2 MiB`).
    #[must_use]
    pub(crate) fn summary_pill(&self) -> String {
        if self.error.is_some() {
            return "Unavailable".to_owned();
        }
        if !self.exists {
            return "Not created yet".to_owned();
        }
        if self.total_entries == 0 {
            return "Empty".to_owned();
        }
        let item_word = if self.total_entries == 1 {
            "item"
        } else {
            "items"
        };
        if self.total_files > 0 {
            format!(
                "{} {item_word} · {}",
                self.total_entries,
                format_byte_size(self.total_bytes)
            )
        } else {
            let folder_word = if self.total_dirs == 1 {
                "folder"
            } else {
                "folders"
            };
            format!("{} {folder_word}", self.total_dirs)
        }
    }

    /// Non-blocking switch-safety message shown when the user enters a different inbox path.
    #[must_use]
    pub(crate) fn switch_safety_message(&self) -> (String, bool) {
        if let Some(ref error) = self.error {
            return (
                format!(
                    "Could not inspect current inbox ({error}); existing files remain in place when switching."
                ),
                false,
            );
        }
        if !self.exists || self.total_entries == 0 {
            return ("Current inbox is empty — safe to switch.".to_owned(), true);
        }

        let content_summary = match (self.total_files, self.total_dirs) {
            (files, 0) => {
                let word = if files == 1 { "file" } else { "files" };
                format!("{files} {word} ({})", format_byte_size(self.total_bytes))
            }
            (0, dirs) => {
                let word = if dirs == 1 { "folder" } else { "folders" };
                format!("{dirs} {word}")
            }
            (files, dirs) => {
                let file_word = if files == 1 { "file" } else { "files" };
                let dir_word = if dirs == 1 { "folder" } else { "folders" };
                format!(
                    "{files} {file_word} and {dirs} {dir_word} ({})",
                    format_byte_size(self.total_bytes)
                )
            }
        };
        (
            format!(
                "Current inbox contains {content_summary}; existing files remain in place when switching."
            ),
            false,
        )
    }
}

fn compare_preview_entries(lhs: &InboxPreviewEntry, rhs: &InboxPreviewEntry) -> Ordering {
    rhs.is_dir
        .cmp(&lhs.is_dir)
        .then_with(|| rhs.modified_unix_ms.cmp(&lhs.modified_unix_ms))
        .then_with(|| {
            lhs.name
                .to_ascii_lowercase()
                .cmp(&rhs.name.to_ascii_lowercase())
        })
        .then_with(|| lhs.name.cmp(&rhs.name))
}

/// Format a byte count into a concise human-readable IEC unit string (`B`, `KiB`, `MiB`, `GiB`).
#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "Human-readable byte size formatting displays 1 decimal digit where f64 precision is exact enough"
)]
pub(crate) fn format_byte_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else if (bytes as f64) < GIB {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else {
        format!("{:.2} GiB", bytes as f64 / GIB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn scans_inbox_sorting_dirs_first_summing_exact_totals_and_skipping_internal_files()
    -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let inbox = tmp.path().join("inbox");

        // Non-existent inbox reports exists=false cleanly without error.
        let missing = InboxPreviewSnapshot::scan(&inbox, 200);
        assert!(!missing.exists);
        assert_eq!(missing.total_entries, 0);
        assert_eq!(missing.error, None);
        assert!(missing.switch_safety_message().1);

        fs::create_dir_all(inbox.join("sub-b"))?;
        fs::create_dir_all(inbox.join("sub-a"))?;
        fs::write(inbox.join("alpha.txt"), vec![b'a'; 100])?;
        fs::write(inbox.join("beta.bin"), vec![b'b'; 250])?;
        fs::write(inbox.join("gamma.bin"), vec![b'c'; 500])?;
        // Transient upload staging files are excluded just like /v1/list.
        fs::write(inbox.join(".teamy-mover-upload-123-1.part"), b"staging")?;

        // Bounded scan at 3 entries still reports exact totals for all 5 visible entries.
        let bounded = InboxPreviewSnapshot::scan(&inbox, 3);
        assert!(bounded.exists);
        assert_eq!(bounded.error, None);
        assert_eq!(bounded.total_entries, 5);
        assert_eq!(bounded.total_dirs, 2);
        assert_eq!(bounded.total_files, 3);
        assert_eq!(bounded.total_bytes, 850);
        assert!(bounded.truncated);
        assert_eq!(bounded.entries.len(), 3);
        assert!(bounded.entries[0].is_dir);
        assert!(bounded.entries[1].is_dir);
        assert!(!bounded.entries[2].is_dir);
        assert!(!bounded.switch_safety_message().1);
        assert!(
            bounded
                .switch_safety_message()
                .0
                .contains("3 files and 2 folders (850 B)")
        );

        let full = InboxPreviewSnapshot::scan(&inbox, 200);
        assert!(!full.truncated);
        assert_eq!(full.entries.len(), 5);
        Ok(())
    }

    #[test]
    fn formats_human_readable_byte_sizes() {
        assert_eq!(format_byte_size(0), "0 B");
        assert_eq!(format_byte_size(512), "512 B");
        assert_eq!(format_byte_size(2048), "2.0 KiB");
        assert_eq!(format_byte_size(34 * 1024 * 1024), "34.0 MiB");
        assert_eq!(format_byte_size(2 * 1024 * 1024 * 1024), "2.00 GiB");
    }
}
