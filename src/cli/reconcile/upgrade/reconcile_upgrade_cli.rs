use crate::cli::output::CliOutput;
use crate::reconcile::ExistingFileWriteMode;
use crate::reconcile::MissingFileWriteMode;
use crate::reconcile::PlanFilePath;
use crate::reconcile::QuarantineMode;
use crate::reconcile::ReconcileUpgradeRequest;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ReconcileUpgradeArgs {
    /// Path to an existing v1 or v2 reconcile plan JSON.
    #[facet(args::named)]
    pub plan_file: String,

    /// Optional output path for the upgraded v2 plan (defaults to replacing `--plan-file` atomically).
    #[facet(args::named, default)]
    pub output_plan_file: Option<String>,

    /// Set the write mode for missing destination files (temp-rename or direct-create).
    #[facet(args::named, default)]
    pub missing_write_mode: Option<MissingFileWriteMode>,

    /// Set the write mode for existing differing destination files (in-place-patch or temp-rename).
    #[facet(args::named, default)]
    pub existing_write_mode: Option<ExistingFileWriteMode>,

    /// Update the quarantine mode on a plan that has quarantine enabled (copy, rename, or auto).
    #[facet(args::named, default)]
    pub quarantine_mode: Option<QuarantineMode>,
}

impl ReconcileUpgradeArgs {
    #[must_use]
    pub fn into_request(self) -> ReconcileUpgradeRequest {
        let plan_file = PlanFilePath::new(self.plan_file);
        let output_plan_file = self
            .output_plan_file
            .map_or_else(|| plan_file.clone(), PlanFilePath::new);
        ReconcileUpgradeRequest {
            plan_file,
            output_plan_file,
            missing_write_mode: self.missing_write_mode,
            existing_write_mode: self.existing_write_mode,
            quarantine_mode: self.quarantine_mode,
        }
    }

    /// # Errors
    /// Returns an error if the plan cannot be loaded, upgraded, or saved.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let request = self.into_request();
        let report = request.execute()?;
        Ok(CliOutput::facet(report, None))
    }
}
