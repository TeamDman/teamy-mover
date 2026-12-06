use super::destination_path::DestinationPath;
use super::oracle_path::OraclePath;
use super::preservation_policy::PreservationPolicy;
use super::quarantine_config::QuarantineConfig;
use super::reconcile_plan_summary::ReconcilePlanSummary;
use super::write_mode::WriteMode;
use facet::Facet;

/// Summary report emitted by `reconcile plan`.
#[derive(Facet, Debug)]
pub struct ReconcilePlanReport {
    pub plan_file: String,
    pub oracle_root: OraclePath,
    pub destination_root: DestinationPath,
    pub quarantine: QuarantineConfig,
    pub write_mode: WriteMode,
    pub preservation: PreservationPolicy,
    pub summary: ReconcilePlanSummary,
    pub differing_preview: Vec<String>,
    pub metadata_only_preview: Vec<String>,
    pub skipped_symlinks: Vec<String>,
}
