use facet::Facet;

/// One directory entry returned by `GET /v1/list`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct MobileDirEntry {
    /// Entry filename (single path component).
    pub name: String,
    /// Whether this entry is a subdirectory.
    pub is_dir: bool,
    /// File length in bytes (`0` for directories).
    pub size: u64,
    /// Last-modified timestamp as whole Unix seconds (UTC), or `0` if unavailable.
    pub modified_unix: i64,
}
