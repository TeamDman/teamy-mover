use super::MobileDirEntry;
use facet::Facet;

/// Directory listing returned by `GET /v1/list`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileListResponse {
    /// Root identifier (`inbox` or `share-N`).
    pub root: String,
    /// Normalized forward-slash relative path inside the root (empty string for root).
    pub path: String,
    /// Regular files and non-symlink subdirectories inside this directory.
    pub entries: Vec<MobileDirEntry>,
}
