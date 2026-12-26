use crate::backup::TombstoneScope;
use facet::Facet;

/// Request body for `POST /v1/backup/tombstones`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileCreateTombstoneRequest {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Optional 64-hex raw file `SHA-256`.
    #[facet(default)]
    pub file_sha256: Option<String>,
    /// Required 64-hex tag-resilient `media_payload_hash`.
    pub media_payload_hash: String,
    /// Initiating device label.
    pub initiated_by: String,
    /// Deletion propagation scope (`forget-everywhere` by default).
    #[facet(default)]
    pub scope: TombstoneScope,
    /// Human-readable reason for the intentional deletion.
    pub reason: String,
}
