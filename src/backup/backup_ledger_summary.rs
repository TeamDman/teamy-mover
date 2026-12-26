use facet::Facet;

/// Summary of the current append-only backup ledger state.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct BackupLedgerSummary {
    /// Path to the ledger NDJSON file.
    pub ledger_path: String,
    /// Total append-only events persisted in the ledger.
    pub total_events: usize,
    /// Distinct `media_payload_hash` identities with at least one present record.
    pub unique_media_present: usize,
    /// Total present path records indexed.
    pub total_present_records: usize,
    /// Active propagating (`forget-everywhere`) tombstones not superseded by `Revived`.
    pub active_tombstones: usize,
    /// Tombstones explicitly superseded by `Revived`.
    pub revived_tombstones: usize,
    /// Recorded file-digest lineage links across metadata edits.
    pub lineage_links: usize,
}
