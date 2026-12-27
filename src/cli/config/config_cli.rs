use super::connection_string::ConfigConnectionStringArgs;
use super::reset::ConfigResetArgs;
use super::set::ConfigSetArgs;
use super::share::ConfigShareArgs;
use super::show::ConfigShowArgs;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;

/// Inspect and manage persistent `teamy-mover serve` defaults, shared folders, and Android
/// connection strings.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
pub struct ConfigArgs {
    #[facet(args::subcommand)]
    pub command: ConfigCommand,
}

#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ConfigCommand {
    /// Display the effective serve configuration and resolved default paths (never prints raw tokens).
    Show(ConfigShowArgs),
    /// Update and persist serve configuration settings (inbox, token/ledger paths, port, title, Tailscale origin).
    Set(ConfigSetArgs),
    /// Manage configured read-only desktop share directories exposed to the Android client.
    Share(ConfigShareArgs),
    /// Print or copy the Android `teamy-mover:v1` connection string using saved config and Tailscale Serve origin.
    ConnectionString(ConfigConnectionStringArgs),
    /// Remove the saved `serve-config.json` profile file without deleting user files, tokens, or ledgers.
    Reset(ConfigResetArgs),
}

impl ConfigArgs {
    /// Dispatch the selected `config` subcommand.
    ///
    /// # Errors
    /// Returns an error if loading, validating, updating, or rendering the configuration fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        match self.command {
            ConfigCommand::Show(args) => args.invoke(),
            ConfigCommand::Set(args) => args.invoke(),
            ConfigCommand::Share(args) => args.invoke(),
            ConfigCommand::ConnectionString(args) => args.invoke(),
            ConfigCommand::Reset(args) => args.invoke(),
        }
    }
}
