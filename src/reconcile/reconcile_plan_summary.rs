use facet::Facet;

/// Aggregate counts and byte totals for a reconcile plan.
#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcilePlanSummary {
    pub total_oracle_files: u64,
    pub missing_count: u64,
    pub differing_count: u64,
    pub metadata_only_count: u64,
    pub identical_count: u64,
    pub excluded_count: u64,
    #[facet(default)]
    pub plan_error_count: u64,
    pub skipped_symlink_count: u64,
    pub total_bytes_to_copy: u64,
    pub total_bytes_identical: u64,
    pub total_bytes_quarantine: u64,
}
