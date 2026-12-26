use facet::Facet;

/// Request body for `POST /v1/backup/revive`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileReviveRequest {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Tombstone identifier to supersede.
    pub tombstone_id: String,
    /// Initiating device label.
    pub initiated_by: String,
    /// Human-readable reason for keeping and reviving the item.
    pub reason: String,
}
