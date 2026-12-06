use super::apply::ReconcileApplyArgs;
use super::plan::ReconcilePlanArgs;
use super::upgrade::ReconcileUpgradeArgs;
use super::verify::ReconcileVerifyArgs;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use teamy_cancellation::CancellationScope;

/// Plan, apply, and byte-verify offline-oracle copy reconciliations.
#[derive(Facet, Arbitrary, Debug, PartialEq)]
pub struct ReconcileArgs {
    #[facet(args::subcommand)]
    pub command: ReconcileCommand,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ReconcileCommand {
    /// Build a read-only byte-compared reconcile plan from an offline oracle directory.
    Plan(ReconcilePlanArgs),
    /// Upgrade a saved reconcile plan to v2 and/or update its write/quarantine policy fields.
    Upgrade(ReconcileUpgradeArgs),
    /// Apply a saved reconcile plan with quarantine, resumable state, and post-write byte verification.
    Apply(ReconcileApplyArgs),
    /// Independently verify destination files byte-for-byte against the oracle from a saved plan.
    Verify(ReconcileVerifyArgs),
}

impl ReconcileArgs {
    /// # Errors
    /// Returns an error if the selected reconcile subcommand fails.
    pub async fn invoke(self, cancellation_scope: &CancellationScope) -> eyre::Result<CliOutput> {
        match self.command {
            ReconcileCommand::Plan(args) => args.invoke(cancellation_scope).await,
            ReconcileCommand::Upgrade(args) => args.invoke(),
            ReconcileCommand::Apply(args) => args.invoke(cancellation_scope).await,
            ReconcileCommand::Verify(args) => args.invoke(cancellation_scope).await,
        }
    }
}
