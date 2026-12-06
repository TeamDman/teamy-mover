use crate::cli::output::CliOutput;
use crate::reconcile;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ReconcileVerifyArgs {
    /// Path to the versioned reconcile plan JSON to verify byte-for-byte against the oracle.
    #[facet(args::named)]
    pub plan_file: String,
}

impl ReconcileVerifyArgs {
    /// # Errors
    /// Returns an error if the plan cannot be loaded or cancellation is requested.
    pub fn invoke(self, cancellation_scope: &CancellationScope) -> eyre::Result<CliOutput> {
        let report = reconcile::verify_plan(&PathBuf::from(self.plan_file), cancellation_scope)?;
        Ok(CliOutput::facet(report, None))
    }
}
