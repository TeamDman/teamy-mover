use crate::backup::BackupTombstoneRecord;
use facet::Facet;

/// Response body returned by `GET /v1/backup/tombstones`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileTombstoneListResponse {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Latest `created_at_unix_ms` seen across returned tombstones (or requested `since` cursor).
    pub cursor_ms: i64,
    /// Active propagating (`forget-everywhere`) tombstones after the requested cursor.
    pub tombstones: Vec<BackupTombstoneRecord>,
}
