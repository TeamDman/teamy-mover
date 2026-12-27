use crate::mobile_serve::is_symlink_or_reparse;
use std::fs;
use std::path::PathBuf;

/// Off-render-thread existence and top-level item count for one configured read-only share root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ShareFolderStatus {
    /// Root identifier matching `/v1/info` (for example `share-1`, `share-2`).
    pub(crate) root_id: String,
    /// Configured filesystem path of this read-only share folder.
    pub(crate) path: PathBuf,
    /// Whether the folder currently exists as a non-symlink directory.
    pub(crate) exists: bool,
    /// Top-level entry count when readable (`None` if missing or unreadable).
    pub(crate) item_count: Option<usize>,
}

impl ShareFolderStatus {
    /// Inspect `path` synchronously off the UI render thread.
    #[must_use]
    pub(crate) fn scan(root_id: String, path: PathBuf) -> Self {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return Self {
                root_id,
                path,
                exists: false,
                item_count: None,
            };
        };
        if !meta.is_dir() || is_symlink_or_reparse(&meta) {
            return Self {
                root_id,
                path,
                exists: false,
                item_count: None,
            };
        }
        let item_count = fs::read_dir(&path)
            .ok()
            .map(|iter| iter.filter_map(Result::ok).count());
        Self {
            root_id,
            path,
            exists: true,
            item_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn scans_existing_and_missing_share_folders() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let existing = tmp.path().join("Photos");
        fs::create_dir_all(&existing)?;
        fs::write(existing.join("one.jpg"), b"1")?;
        fs::write(existing.join("two.jpg"), b"2")?;

        let ok = ShareFolderStatus::scan("share-1".to_owned(), existing);
        assert_eq!(ok.root_id, "share-1");
        assert!(ok.exists);
        assert_eq!(ok.item_count, Some(2));

        let missing = ShareFolderStatus::scan("share-2".to_owned(), tmp.path().join("Missing"));
        assert!(!missing.exists);
        assert_eq!(missing.item_count, None);
        Ok(())
    }
}
