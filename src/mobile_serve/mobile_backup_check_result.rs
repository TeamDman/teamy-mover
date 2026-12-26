use facet::Facet;

/// Resolution outcome for one candidate item in `POST /v1/backup/check`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileBackupCheckResult {
    /// Echoed client correlation identifier.
    pub client_id: String,
    /// `"present"`, `"missing"`, or `"tombstoned"`.
    pub status: String,
    /// Desktop path confirming presence when `status == "present"`.
    #[facet(default)]
    pub existing_path: Option<String>,
    /// `true` when `status == "missing"` because a previously recorded desktop copy disappeared
    /// without an intentional tombstone.
    #[facet(default)]
    pub vanished_unrecorded: bool,
    /// Last recorded desktop path when `vanished_unrecorded == true`.
    #[facet(default)]
    pub last_known_path: Option<String>,
    /// Active tombstone identifier when `status == "tombstoned"`.
    #[facet(default)]
    pub tombstone_id: Option<String>,
    /// Human-readable tombstone reason when `status == "tombstoned"`.
    #[facet(default)]
    pub tombstone_reason: Option<String>,
    /// Initiator label when `status == "tombstoned"`.
    #[facet(default)]
    pub tombstone_by: Option<String>,
    /// Creation Unix milliseconds when `status == "tombstoned"`.
    #[facet(default)]
    pub tombstone_at_ms: Option<i64>,
}
