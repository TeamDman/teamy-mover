use crate::cli::output::CliOutput;
use crate::mobile_serve::ServeConfigReport;
use crate::mobile_serve::ServeProfileConfig;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use std::time::Duration;

/// Display the effective persistent serve configuration without printing bearer token contents.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigShowArgs {
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
}

impl ConfigShowArgs {
    /// Load `serve-config.json` (or defaults) and emit a redacted [`ServeConfigReport`].
    ///
    /// # Errors
    /// Returns an error if an existing configuration file cannot be read or fails validation.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let loaded = ServeProfileConfig::load_optional(&config_path)?;
        let config_exists = loaded.is_some();
        let profile = loaded.unwrap_or_default();
        let report = ServeConfigReport::from_profile(&config_path, config_exists, &profile);
        Ok(CliOutput::facet(report, Some(Duration::from_secs(2))))
    }
}
