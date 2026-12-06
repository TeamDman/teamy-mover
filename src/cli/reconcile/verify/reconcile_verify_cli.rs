use crate::cli::output::CliOutput;
use crate::reconcile::PlanFilePath;
use crate::reconcile::ReconcileVerifyRequest;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use teamy_cancellation::CancellationScope;

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ReconcileVerifyArgs {
    /// Path to the versioned reconcile plan JSON to verify byte-for-byte against the oracle.
    #[facet(args::named)]
    pub plan_file: String,
}

impl ReconcileVerifyArgs {
    #[must_use]
    pub fn into_request(self) -> ReconcileVerifyRequest {
        ReconcileVerifyRequest {
            plan_file: PlanFilePath::new(self.plan_file),
        }
    }

    /// # Errors
    /// Returns an error if the plan cannot be loaded or cancellation is requested.
    pub async fn invoke(self, cancellation_scope: &CancellationScope) -> eyre::Result<CliOutput> {
        let request = self.into_request();
        let report = request.execute_async(cancellation_scope).await?;
        Ok(CliOutput::facet(report, None))
    }
}
