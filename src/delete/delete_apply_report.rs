use super::delete_mode::DeleteMode;
use crate::reconcile::PlanFilePath;
use crate::reconcile::ReconcileFailure;
use crate::reconcile::StateFilePath;
use facet::Facet;

/// Summary report emitted by `delete apply`.
#[derive(Facet, Debug)]
pub struct DeleteApplyReport {
    pub plan_file: PlanFilePath,
    pub state_file: StateFilePath,
    pub mode: DeleteMode,
    pub completed_total: u64,
    pub deleted_this_run: u64,
    pub resumed_already_completed: u64,
    pub skipped_excluded: u64,
    pub skipped_plan_errors: u64,
    pub skipped_untargeted: u64,
    pub bytes_deleted_this_run: u64,
    pub empty_dirs_pruned: u64,
    pub cancelled: bool,
    pub failed: Vec<ReconcileFailure>,
}
