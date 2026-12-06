use crate::cli::output::CliOutput;
use crate::reconcile::ExistingFileWriteMode;
use crate::reconcile::MissingFileWriteMode;
use crate::reconcile::PlanFilePath;
use crate::reconcile::QuarantineMode;
use crate::reconcile::ReconcileApplyRequest;
use crate::reconcile::StateFilePath;
use crate::reconcile::TargetPrefix;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use teamy_cancellation::CancellationScope;

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ReconcileApplyArgs {
    /// Path to the versioned reconcile plan JSON created by `reconcile plan`.
    #[facet(args::named)]
    pub plan_file: String,

    /// Optional resumable state JSON path (defaults to `<plan-file>.state.json`).
    #[facet(args::named, default)]
    pub state_file: Option<String>,

    /// Only create files missing at destination; skip entries that would overwrite existing files.
    #[facet(args::named, default)]
    pub only_missing: bool,

    /// Stop immediately on the first file error instead of recording failures and continuing.
    #[facet(args::named, default)]
    pub fail_fast: bool,

    /// Override the plan's quarantine mode at runtime (copy, rename, or auto).
    #[facet(args::named, default)]
    pub quarantine_mode: Option<QuarantineMode>,

    /// Override the plan's missing-file write mode at runtime (temp-rename or direct-create).
    #[facet(args::named, default)]
    pub missing_write_mode: Option<MissingFileWriteMode>,

    /// Override the plan's existing-file write mode at runtime (in-place-patch or temp-rename).
    #[facet(args::named, default)]
    pub existing_write_mode: Option<ExistingFileWriteMode>,

    /// Only apply entries matching these relative paths or prefixes (repeatable, like `terraform apply -target`).
    #[facet(args::named, default)]
    pub target: Vec<String>,

    /// Acknowledge that the plan recorded skipped planning errors (e.g. locked files) and proceed applying remaining entries.
    #[facet(args::named, default)]
    pub allow_plan_errors: bool,
}

impl ReconcileApplyArgs {
    #[must_use]
    pub fn into_request(self) -> ReconcileApplyRequest {
        let plan_file = PlanFilePath::new(self.plan_file);
        let state_file = self
            .state_file
            .map_or_else(|| plan_file.default_state_file(), StateFilePath::new);
        let targets = self
            .target
            .iter()
            .filter_map(|raw| TargetPrefix::parse(raw))
            .collect();
        ReconcileApplyRequest {
            plan_file,
            state_file,
            only_missing: self.only_missing,
            fail_fast: self.fail_fast,
            quarantine_mode_override: self.quarantine_mode,
            missing_write_mode_override: self.missing_write_mode,
            existing_write_mode_override: self.existing_write_mode,
            targets,
            allow_plan_errors: self.allow_plan_errors,
        }
    }

    /// # Errors
    /// Returns an error if the plan or state file cannot be loaded/saved or `--fail-fast` triggers.
    pub async fn invoke(self, cancellation_scope: &CancellationScope) -> eyre::Result<CliOutput> {
        let request = self.into_request();
        let report = request.execute_async(cancellation_scope).await?;
        Ok(CliOutput::facet(report, None))
    }
}
