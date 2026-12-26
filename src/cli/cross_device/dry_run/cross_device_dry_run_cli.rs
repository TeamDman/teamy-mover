use crate::cli::output::CliOutput;
use crate::cross_device::CrossDeviceCopyPlan;
use crate::cross_device::CrossDeviceDryRunReport;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::Path;

/// Evaluate a saved cross-device copy plan with read-only metadata and NTFS ADS checks.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct CrossDeviceDryRunArgs {
    /// Path to a versioned cross-device copy plan JSON file.
    #[facet(args::named)]
    pub plan_file: String,
}

impl CrossDeviceDryRunArgs {
    /// Load `self.plan_file` and emit its [`CrossDeviceDryRunReport`] without modifying any files.
    ///
    /// # Errors
    /// Returns an error if reading or parsing `plan_file` fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let plan = CrossDeviceCopyPlan::load(Path::new(&self.plan_file))?;
        let report = CrossDeviceDryRunReport::evaluate(&plan)?;
        if !report.ready {
            tracing::warn!(
                invalid_actions = report.actions.iter().filter(|a| !a.valid).count(),
                "cross-device dry-run completed with blocking ADS or metadata issues"
            );
        }
        let budget = crate::elapsed_duration::plan_budget(&self.plan_file, report.actions.len(), 5);
        Ok(CliOutput::facet(report, budget))
    }
}
