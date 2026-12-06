use super::reconcile_failure::ReconcileFailure;
use facet::Facet;

/// Summary report emitted by `reconcile apply`.
#[derive(Facet, Debug)]
pub struct ReconcileApplyReport {
    pub plan_file: String,
    pub state_file: String,
    pub completed_total: u64,
    pub applied_this_run: u64,
    pub metadata_only_applied: u64,
    pub resumed_already_completed: u64,
    pub skipped_identical: u64,
    pub skipped_excluded: u64,
    pub skipped_overwrites: u64,
    pub quarantined_this_run: u64,
    pub bytes_written_this_run: u64,
    pub bytes_skipped_equal_in_place: u64,
    pub cancelled: bool,
    pub failed: Vec<ReconcileFailure>,
}
