use crate::cli::output::CliOutput;
use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::ServeShareListReport;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

/// Remove a directory from the saved read-only share list.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigShareRemoveArgs {
    /// Directory path to remove from the saved read-only share list.
    #[facet(args::positional)]
    pub dir: String,
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
}

impl ConfigShareRemoveArgs {
    /// Remove matching entries from `read_dirs`, persist config when present/changed, and emit the
    /// updated share list.
    ///
    /// # Errors
    /// Returns an error if loading or saving the configuration file fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let mut profile = ServeProfileConfig::load_or_default(&config_path)?;
        let removed = profile.remove_read_dir(Path::new(&self.dir));
        if removed || config_path.exists() {
            profile.save(&config_path)?;
        }
        Ok(CliOutput::facet(
            ServeShareListReport {
                config_file: config_path.display().to_string(),
                action: "remove".to_owned(),
                changed: removed,
                read_dirs: profile.read_dirs,
            },
            Some(Duration::from_secs(2)),
        ))
    }
}
