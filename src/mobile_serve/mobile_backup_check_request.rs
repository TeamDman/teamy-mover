use super::MobileBackupCheckItem;
use facet::Facet;

/// Request body for `POST /v1/backup/check`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileBackupCheckRequest {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Candidate items to resolve against the desktop backup ledger (max 512 per batch).
    pub items: Vec<MobileBackupCheckItem>,
}
