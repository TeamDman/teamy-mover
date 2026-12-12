use super::apply::DeleteApplyArgs;
use super::plan::DeletePlanArgs;
use super::recycle_bin::RecycleBinArgs;
use crate::cli::output::CliOutput;
use crate::logging_init::TerminalLoggingHandle;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use teamy_cancellation::CancellationScope;

/// Plan and apply Recycle Bin or permanent deletions, and inspect/restore/purge Recycle Bin items.
#[derive(Facet, Arbitrary, Debug, PartialEq)]
pub struct DeleteArgs {
    #[facet(args::subcommand)]
    pub command: DeleteCommand,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum DeleteCommand {
    /// Build a read-only versioned deletion plan (recycle-bin by default, or permanent).
    Plan(DeletePlanArgs),
    /// Apply a saved deletion plan with resumable checkpoints and cooperative cancellation.
    Apply(DeleteApplyArgs),
    /// List, restore, or purge items currently in the Windows Recycle Bin.
    RecycleBin(RecycleBinArgs),
}

impl DeleteArgs {
    /// # Errors
    /// Returns an error if the selected delete subcommand fails.
    pub async fn invoke(
        self,
        terminal_logging: &TerminalLoggingHandle,
        cancellation_scope: &CancellationScope,
    ) -> eyre::Result<CliOutput> {
        match self.command {
            DeleteCommand::Plan(args) => args.invoke(cancellation_scope).await,
            DeleteCommand::Apply(args) => args.invoke(terminal_logging, cancellation_scope).await,
            DeleteCommand::RecycleBin(args) => args.invoke(),
        }
    }
}
