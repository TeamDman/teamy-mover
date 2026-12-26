use super::MobileBackupCheckResult;
use facet::Facet;

/// Response body returned by `POST /v1/backup/check`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileBackupCheckResponse {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Per-item resolution results in the same order as the request items.
    pub results: Vec<MobileBackupCheckResult>,
}
