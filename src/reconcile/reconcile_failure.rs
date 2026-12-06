use super::relative_path::RelativePath;
use facet::Facet;

/// Recorded per-entry failure during apply or verify.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileFailure {
    pub entry_id: u64,
    pub relative_path: RelativePath,
    pub error: String,
}
