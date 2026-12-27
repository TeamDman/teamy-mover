use crate::cli::output::CliOutput;
use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::ServeShareListReport;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use std::time::Duration;

/// List all saved read-only desktop share directories.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigShareListArgs {
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
}

impl ConfigShareListArgs {
    /// Load saved config and emit its configured `read_dirs`.
    ///
    /// # Errors
    /// Returns an error if an existing configuration file cannot be read or fails validation.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let profile = ServeProfileConfig::load_or_default(&config_path)?;
        Ok(CliOutput::facet(
            ServeShareListReport {
                config_file: config_path.display().to_string(),
                action: "list".to_owned(),
                changed: false,
                read_dirs: profile.read_dirs,
            },
            Some(Duration::from_secs(2)),
        ))
    }
}
