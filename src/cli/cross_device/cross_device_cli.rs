use super::dry_run::CrossDeviceDryRunArgs;
use super::plan_copy::CrossDevicePlanCopyArgs;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;

/// Create and dry-run cross-device copy plans with explicit NTFS Alternate Data Stream policies.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
pub struct CrossDeviceArgs {
    #[facet(args::subcommand)]
    pub command: CrossDeviceCommand,
}

#[expect(
    clippy::large_enum_variant,
    reason = "CLI subcommand enum is parsed once per invocation"
)]
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum CrossDeviceCommand {
    /// Create a new versioned cross-device copy plan JSON without overwriting existing files.
    PlanCopy(CrossDevicePlanCopyArgs),
    /// Run a read-only dry-run validating local source metadata and NTFS ADS policy rules.
    DryRun(CrossDeviceDryRunArgs),
}

impl CrossDeviceArgs {
    /// Dispatch the selected `cross-device` subcommand.
    ///
    /// # Errors
    /// Returns an error if creating, reading, or validating the plan fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        match self.command {
            CrossDeviceCommand::PlanCopy(args) => args.invoke(),
            CrossDeviceCommand::DryRun(args) => args.invoke(),
        }
    }
}
