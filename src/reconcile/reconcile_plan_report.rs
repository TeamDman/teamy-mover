use super::destination_path::DestinationPath;
use super::oracle_path::OraclePath;
use super::plan_file_path::PlanFilePath;
use super::preservation_policy::PreservationPolicy;
use super::quarantine_config::QuarantineConfig;
use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_summary::ReconcilePlanSummary;
use super::relative_path::RelativePath;
use super::write_policy::WritePolicy;
use facet::Facet;

/// Summary report emitted by `reconcile plan`.
#[derive(Facet, Debug)]
pub struct ReconcilePlanReport {
    pub plan_file: PlanFilePath,
    pub oracle_root: OraclePath,
    pub destination_root: DestinationPath,
    pub quarantine: QuarantineConfig,
    pub write_policy: WritePolicy,
    pub preservation: PreservationPolicy,
    pub summary: ReconcilePlanSummary,
    pub differing_preview: Vec<RelativePath>,
    pub metadata_only_preview: Vec<RelativePath>,
    pub plan_errors_preview: Vec<ReconcileFailure>,
    pub skipped_symlinks: Vec<RelativePath>,
}
