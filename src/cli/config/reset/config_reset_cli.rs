use crate::cli::output::CliOutput;
use crate::mobile_serve::ServeConfigResetReport;
use crate::mobile_serve::ServeProfileConfig;
use arbitrary::Arbitrary;
use eyre::Context;
use facet::Facet;
use figue as args;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::Duration;

/// Remove the saved `serve-config.json` profile file without deleting user files, bearer tokens,
/// or backup ledgers.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigResetArgs {
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
}

impl ConfigResetArgs {
    /// Delete only the configuration JSON file if present and emit [`ServeConfigResetReport`].
    ///
    /// # Errors
    /// Returns an error if removing an existing configuration file fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let removed = match fs::remove_file(&config_path) {
            Ok(()) => true,
            Err(error) if error.kind() == ErrorKind::NotFound => false,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed removing serve config '{}'", config_path.display())
                });
            }
        };
        Ok(CliOutput::facet(
            ServeConfigResetReport {
                config_file: config_path.display().to_string(),
                removed,
            },
            Some(Duration::from_secs(2)),
        ))
    }
}
