use crate::cli::output::CliOutput;
use crate::reconcile::PlanFilePath;
use crate::reconcile::QuarantineMode;
use crate::reconcile::ReconcileApplyRequest;
use crate::reconcile::StateFilePath;
use crate::reconcile::WriteMode;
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

    /// Override the plan's write mode at runtime (temp-rename or in-place-patch).
    #[facet(args::named, default)]
    pub write_mode: Option<WriteMode>,
}

impl ReconcileApplyArgs {
    #[must_use]
    pub fn into_request(self) -> ReconcileApplyRequest {
        let plan_file = PlanFilePath::new(self.plan_file);
        let state_file = self
            .state_file
            .map_or_else(|| plan_file.default_state_file(), StateFilePath::new);
        ReconcileApplyRequest {
            plan_file,
            state_file,
            only_missing: self.only_missing,
            fail_fast: self.fail_fast,
            quarantine_mode_override: self.quarantine_mode,
            write_mode_override: self.write_mode,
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
