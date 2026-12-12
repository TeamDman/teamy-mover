use crate::cli::output::CliOutput;
use crate::delete::DeleteApplyRequest;
use crate::logging_init::TerminalLoggingHandle;
use crate::reconcile::PlanFilePath;
use crate::reconcile::StateFilePath;
use crate::reconcile::TargetPrefix;
use crate::ui::run_delete_apply_with_inline_ui;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use teamy_cancellation::CancellationScope;

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "CLI command schema exposes independent boolean flags directly"
)]
pub struct DeleteApplyArgs {
    /// Path to the versioned delete plan JSON created by `delete plan`.
    #[facet(args::named)]
    pub plan_file: String,

    /// Optional resumable state JSON path (defaults to `<plan-file>.state.json`).
    #[facet(args::named, default)]
    pub state_file: Option<String>,

    /// Stop immediately on the first file error instead of recording failures and continuing.
    #[facet(args::named, default)]
    pub fail_fast: bool,

    /// Only delete entries matching these relative paths or prefixes (repeatable).
    #[facet(args::named, default)]
    pub target: Vec<String>,

    /// Acknowledge that the delete plan recorded skipped planning errors and proceed with remaining entries.
    #[facet(args::named, default)]
    pub allow_plan_errors: bool,

    /// Keep empty subdirectories instead of pruning them after deleting all planned files.
    #[facet(args::named, default)]
    pub keep_empty_dirs: bool,

    /// Disable the inline Ratatui progress UI on stderr and use plain tracing output.
    #[facet(args::named, default)]
    pub no_ui: bool,
}

impl DeleteApplyArgs {
    #[must_use]
    pub fn into_request(self) -> DeleteApplyRequest {
        let plan_file = PlanFilePath::new(self.plan_file);
        let state_file = self
            .state_file
            .map_or_else(|| plan_file.default_state_file(), StateFilePath::new);
        let targets = self
            .target
            .iter()
            .filter_map(|raw| TargetPrefix::parse(raw))
            .collect();
        DeleteApplyRequest {
            plan_file,
            state_file,
            fail_fast: self.fail_fast,
            targets,
            allow_plan_errors: self.allow_plan_errors,
            prune_empty_dirs: !self.keep_empty_dirs,
        }
    }

    /// # Errors
    /// Returns an error if the plan fails validation, has unacknowledged plan errors, or `--fail-fast` triggers.
    pub async fn invoke(
        self,
        terminal_logging: &TerminalLoggingHandle,
        cancellation_scope: &CancellationScope,
    ) -> eyre::Result<CliOutput> {
        let no_ui = self.no_ui;
        let request = self.into_request();
        let report =
            run_delete_apply_with_inline_ui(request, no_ui, terminal_logging, cancellation_scope)
                .await?;
        Ok(CliOutput::facet(report, None))
    }
}
