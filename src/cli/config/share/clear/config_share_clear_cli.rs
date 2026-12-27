use crate::cli::output::CliOutput;
use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::ServeShareListReport;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use std::time::Duration;

/// Clear all saved read-only desktop share directories.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigShareClearArgs {
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
}

impl ConfigShareClearArgs {
    /// Clear `read_dirs`, persist the updated profile, and emit the empty share list.
    ///
    /// # Errors
    /// Returns an error if loading or saving the configuration file fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let mut profile = ServeProfileConfig::load_or_default(&config_path)?;
        let removed_count = profile.clear_read_dirs();
        if removed_count > 0 || config_path.exists() {
            profile.save(&config_path)?;
        }
        Ok(CliOutput::facet(
            ServeShareListReport {
                config_file: config_path.display().to_string(),
                action: "clear".to_owned(),
                changed: removed_count > 0,
                read_dirs: profile.read_dirs,
            },
            Some(Duration::from_secs(2)),
        ))
    }
}
