use super::reconcile_entry_id::ReconcileEntryId;
use super::relative_path::RelativePath;
use facet::Facet;

/// Recorded per-entry failure during apply or verify.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileFailure {
    pub entry_id: ReconcileEntryId,
    pub relative_path: RelativePath,
    pub error: String,
}
