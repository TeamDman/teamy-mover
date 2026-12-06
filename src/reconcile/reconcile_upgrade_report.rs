use super::plan_file_path::PlanFilePath;
use super::quarantine_config::QuarantineConfig;
use super::write_policy::WritePolicy;
use facet::Facet;

/// Summary report emitted by `reconcile upgrade`.
#[derive(Facet, Debug)]
pub struct ReconcileUpgradeReport {
    pub input_plan_file: PlanFilePath,
    pub output_plan_file: PlanFilePath,
    pub previous_version: u32,
    pub new_version: u32,
    pub write_policy: WritePolicy,
    pub quarantine: QuarantineConfig,
    pub entry_count: u64,
}
