use crate::cli::output::CliOutput;
use crate::delete::DeleteMode;
use crate::delete::DeletePlanRequest;
use crate::delete::DeleteRootPath;
use crate::reconcile::ExcludePrefix;
use crate::reconcile::PlanFilePath;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use teamy_cancellation::CancellationScope;

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct DeletePlanArgs {
    /// Directory planned for deletion (protected system/profile roots are rejected).
    #[facet(args::named)]
    pub root: String,

    /// Output path for the versioned delete plan JSON.
    #[facet(args::named)]
    pub plan_file: String,

    /// Deletion strategy: `recycle-bin` (default, recoverable) or `permanent`.
    #[facet(args::named, default)]
    pub mode: DeleteMode,

    /// Relative path prefixes to exclude from deletion (repeatable).
    #[facet(args::named, default)]
    pub exclude: Vec<String>,

    /// Abort planning immediately on the first per-file error instead of recording it as skipped.
    #[facet(args::named, default)]
    pub fail_fast: bool,
}

impl DeletePlanArgs {
    #[must_use]
    pub fn into_request(self) -> DeletePlanRequest {
        let exclude_prefixes = self
            .exclude
            .iter()
            .filter_map(|raw| ExcludePrefix::parse(raw))
            .collect();
        DeletePlanRequest {
            root: DeleteRootPath::new(self.root),
            plan_file: PlanFilePath::new(self.plan_file),
            mode: self.mode,
            exclude_prefixes,
            fail_fast: self.fail_fast,
        }
    }

    /// # Errors
    /// Returns an error if the target root is invalid/protected or saving the plan fails.
    pub async fn invoke(self, cancellation_scope: &CancellationScope) -> eyre::Result<CliOutput> {
        let request = self.into_request();
        let report = request.execute_async(cancellation_scope).await?;
        Ok(CliOutput::facet(report, None))
    }
}
