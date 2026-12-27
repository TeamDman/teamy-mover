use std::path::PathBuf;

/// Single top-level file or folder entry displayed in the desktop Inbox contents preview.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InboxPreviewEntry {
    /// Entry filename relative to the active inbox directory.
    pub(crate) name: String,
    /// Full path to the entry on disk (for Open and Show in Explorer actions).
    pub(crate) path: PathBuf,
    /// Whether this entry is a subdirectory rather than a regular file.
    pub(crate) is_dir: bool,
    /// File size in bytes (`0` for directories).
    pub(crate) size_bytes: u64,
    /// Last-modified timestamp in Unix epoch milliseconds (`0` if unavailable).
    pub(crate) modified_unix_ms: u64,
}
