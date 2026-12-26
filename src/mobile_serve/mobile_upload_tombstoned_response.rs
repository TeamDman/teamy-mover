use crate::backup::BackupTombstoneRecord;
use facet::Facet;

/// Structured `409 Conflict` body returned by `POST /v1/upload` when an active propagating
/// tombstone blocks re-uploading an intentionally deleted photo or file.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileUploadTombstonedResponse {
    /// Human-readable conflict summary.
    pub error: String,
    /// Stable machine code (`"tombstoned"`).
    pub code: String,
    /// Active tombstone blocking this upload.
    pub tombstone: BackupTombstoneRecord,
}
