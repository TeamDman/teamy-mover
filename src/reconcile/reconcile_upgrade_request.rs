use super::existing_file_write_mode::ExistingFileWriteMode;
use super::missing_file_write_mode::MissingFileWriteMode;
use super::plan_file_path::PlanFilePath;
use super::quarantine_config::QuarantineConfig;
use super::quarantine_mode::QuarantineMode;
use super::reconcile_plan_v2::RECONCILE_PLAN_V2;
use super::reconcile_plan_v2::ReconcilePlanV2;
use super::reconcile_upgrade_report::ReconcileUpgradeReport;
use eyre::Result;
use eyre::bail;
use facet::Facet;

/// Serializable domain request to upgrade a reconcile plan to v2 and/or update its policy fields.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileUpgradeRequest {
    pub plan_file: PlanFilePath,
    pub output_plan_file: PlanFilePath,
    pub missing_write_mode: Option<MissingFileWriteMode>,
    pub existing_write_mode: Option<ExistingFileWriteMode>,
    pub quarantine_mode: Option<QuarantineMode>,
}

impl ReconcileUpgradeRequest {
    /// Load a v1 or v2 reconcile plan, upgrade it to v2, apply any requested policy updates,
    /// and save it atomically to `output_plan_file`.
    ///
    /// # Errors
    /// Returns an error if the plan cannot be parsed, an unsupported version is encountered,
    /// `--quarantine-mode` is set on a plan with quarantine disabled, or atomic saving fails.
    pub fn execute(&self) -> Result<ReconcileUpgradeReport> {
        let (previous_version, mut plan) = ReconcilePlanV2::load_for_upgrade(&self.plan_file)?;

        if let Some(missing) = self.missing_write_mode {
            plan.write_policy.missing = missing;
        }
        if let Some(existing) = self.existing_write_mode {
            plan.write_policy.existing = existing;
        }
        if let Some(mode_override) = self.quarantine_mode {
            match &mut plan.quarantine {
                QuarantineConfig::Enabled { mode, .. } => {
                    *mode = mode_override;
                }
                QuarantineConfig::Disabled => {
                    bail!(
                        "cannot set quarantine_mode on plan '{}' because quarantine is disabled",
                        self.plan_file.display()
                    );
                }
            }
        }

        plan.save_atomic(&self.output_plan_file)?;

        Ok(ReconcileUpgradeReport {
            input_plan_file: self.plan_file.clone(),
            output_plan_file: self.output_plan_file.clone(),
            previous_version,
            new_version: RECONCILE_PLAN_V2,
            write_policy: plan.write_policy,
            quarantine: plan.quarantine,
            entry_count: plan.entries.len() as u64,
        })
    }
}
