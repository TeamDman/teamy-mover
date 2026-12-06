use facet::Facet;

/// Aggregate counts and byte totals for a delete plan.
#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeletePlanSummary {
    pub total_files: u64,
    pub delete_count: u64,
    pub excluded_count: u64,
    pub plan_error_count: u64,
    pub skipped_symlink_count: u64,
    pub total_bytes_to_delete: u64,
}
