use crate::cli::output::CliOutput;
use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::ServeShareListReport;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

/// Validate an existing directory and add it to the saved read-only share list.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigShareAddArgs {
    /// Existing desktop directory to expose read-only to the Android client.
    #[facet(args::positional)]
    pub dir: String,
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
}

impl ConfigShareAddArgs {
    /// Validate `self.dir`, add it to `read_dirs` if not already present, persist config, and emit
    /// the updated share list.
    ///
    /// # Errors
    /// Returns an error if `self.dir` is not an existing non-symlink directory, is a drive root,
    /// or saving config fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let mut profile = ServeProfileConfig::load_or_default(&config_path)?;
        let added = profile.add_read_dir(Path::new(&self.dir))?;
        profile.save(&config_path)?;
        Ok(CliOutput::facet(
            ServeShareListReport {
                config_file: config_path.display().to_string(),
                action: "add".to_owned(),
                changed: added,
                read_dirs: profile.read_dirs,
            },
            Some(Duration::from_secs(2)),
        ))
    }
}
