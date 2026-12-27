use super::add::ConfigShareAddArgs;
use super::clear::ConfigShareClearArgs;
use super::list::ConfigShareListArgs;
use super::remove::ConfigShareRemoveArgs;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;

/// Manage configured read-only desktop share directories exposed by `teamy-mover serve` and
/// `teamy-mover clipboard`.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
pub struct ConfigShareArgs {
    #[facet(args::subcommand)]
    pub command: ConfigShareCommand,
}

#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ConfigShareCommand {
    /// Validate and add a read-only desktop share directory to saved config.
    Add(ConfigShareAddArgs),
    /// Remove a configured read-only desktop share directory from saved config.
    Remove(ConfigShareRemoveArgs),
    /// List configured read-only desktop share directories.
    List(ConfigShareListArgs),
    /// Clear all configured read-only desktop share directories from saved config.
    Clear(ConfigShareClearArgs),
}

impl ConfigShareArgs {
    /// Dispatch the selected `config share` subcommand.
    ///
    /// # Errors
    /// Returns an error if reading, validating, or saving the configuration fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        match self.command {
            ConfigShareCommand::Add(args) => args.invoke(),
            ConfigShareCommand::Remove(args) => args.invoke(),
            ConfigShareCommand::List(args) => args.invoke(),
            ConfigShareCommand::Clear(args) => args.invoke(),
        }
    }
}
