use super::TombstoneScope;
use facet::Facet;

/// Resolved tombstone record projected from the append-only backup ledger.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct BackupTombstoneRecord {
    /// Stable tombstone identifier.
    pub tombstone_id: String,
    /// Optional raw file `SHA-256`.
    #[facet(default)]
    pub file_sha256: Option<String>,
    /// Tag-resilient media payload `SHA-256`.
    pub media_payload_hash: String,
    /// Device or user label that initiated the deletion.
    pub initiated_by: String,
    /// Scope of deletion (`local-only` or `forget-everywhere`).
    pub scope: TombstoneScope,
    /// Human-readable deletion reason.
    pub reason: String,
    /// Unix timestamp in milliseconds when created.
    pub created_at_unix_ms: i64,
    /// Whether an explicit `Revived` event has superseded this tombstone.
    pub revived: bool,
}

impl BackupTombstoneRecord {
    /// Returns `true` when this tombstone is active and intended to block zombie re-uploads
    /// and propagate deletion review to peers.
    #[must_use]
    pub const fn is_active_propagating(&self) -> bool {
        !self.revived && matches!(self.scope, TombstoneScope::ForgetEverywhere)
    }

    /// Returns `true` when this tombstone matches either `media_payload_hash` or `file_sha256`.
    #[must_use]
    pub fn matches_hashes(
        &self,
        file_sha256: Option<&str>,
        media_payload_hash: Option<&str>,
    ) -> bool {
        if let Some(media) = media_payload_hash
            && self.media_payload_hash.eq_ignore_ascii_case(media)
        {
            return true;
        }
        if let (Some(recorded_file), Some(candidate_file)) = (&self.file_sha256, file_sha256)
            && recorded_file.eq_ignore_ascii_case(candidate_file)
        {
            return true;
        }
        false
    }
}
