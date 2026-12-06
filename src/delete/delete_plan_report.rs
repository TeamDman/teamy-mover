use super::delete_mode::DeleteMode;
use super::delete_plan_summary::DeletePlanSummary;
use super::delete_root_path::DeleteRootPath;
use crate::reconcile::PlanFilePath;
use crate::reconcile::ReconcileFailure;
use crate::reconcile::RelativePath;
use facet::Facet;

/// Summary report emitted by `delete plan`.
#[derive(Facet, Debug)]
pub struct DeletePlanReport {
    pub plan_file: PlanFilePath,
    pub root: DeleteRootPath,
    pub mode: DeleteMode,
    pub summary: DeletePlanSummary,
    pub plan_errors_preview: Vec<ReconcileFailure>,
    pub skipped_symlinks: Vec<RelativePath>,
}
