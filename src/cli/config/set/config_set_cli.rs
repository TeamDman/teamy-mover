use crate::cli::output::CliOutput;
use crate::mobile_serve::ServeConfigReport;
use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::normalize_tailscale_https_origin;
use arbitrary::Arbitrary;
use eyre::bail;
use eyre::ensure;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use std::time::Duration;

/// Update and persist serve configuration fields in `serve-config.json`.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigSetArgs {
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
    /// Writable desktop inbox directory where uploaded files are published.
    #[facet(args::named)]
    pub inbox_dir: Option<String>,
    /// Path to the 64-hex-character bearer credential file.
    #[facet(args::named)]
    pub token_file: Option<String>,
    /// Path to the append-only NDJSON backup ledger file.
    #[facet(args::named)]
    pub ledger_file: Option<String>,
    /// Loopback TCP port (`127.0.0.1`, `1..=65535`).
    #[facet(args::named)]
    pub port: Option<u16>,
    /// Maximum single-file upload size in MiB (`1..=16384`).
    #[facet(args::named)]
    pub max_upload_mib: Option<u64>,
    /// Desktop display title shown in the desktop UI and Android client.
    #[facet(args::named)]
    pub title: Option<String>,
    /// Remove any saved display title so the default title is used.
    #[facet(args::named, default)]
    pub clear_title: bool,
    /// Tailscale HTTPS origin (`https://<host>.<tailnet>.ts.net[:port]`) for Android connection strings.
    #[facet(args::named)]
    pub tailscale_origin: Option<String>,
    /// Remove any saved Tailscale HTTPS origin so auto-detection is used.
    #[facet(args::named, default)]
    pub clear_tailscale_origin: bool,
}

impl ConfigSetArgs {
    /// Validate requested updates, persist `serve-config.json` atomically, and emit the updated
    /// redacted [`ServeConfigReport`].
    ///
    /// # Errors
    /// Returns an error if conflicting flags or invalid values are provided, or if saving fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        ensure!(
            !(self.title.is_some() && self.clear_title),
            "cannot specify both --title and --clear-title"
        );
        ensure!(
            !(self.tailscale_origin.is_some() && self.clear_tailscale_origin),
            "cannot specify both --tailscale-origin and --clear-tailscale-origin"
        );

        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let mut profile = ServeProfileConfig::load_or_default(&config_path)?;

        if let Some(inbox_dir) = self.inbox_dir {
            let trimmed = inbox_dir.trim();
            ensure!(!trimmed.is_empty(), "--inbox-dir must not be empty");
            profile.inbox_dir = Some(trimmed.to_owned());
        }
        if let Some(token_file) = self.token_file {
            let trimmed = token_file.trim();
            ensure!(!trimmed.is_empty(), "--token-file must not be empty");
            profile.token_file = Some(trimmed.to_owned());
        }
        if let Some(ledger_file) = self.ledger_file {
            let trimmed = ledger_file.trim();
            ensure!(!trimmed.is_empty(), "--ledger-file must not be empty");
            profile.ledger_file = Some(trimmed.to_owned());
        }
        if let Some(port) = self.port {
            ensure!(port != 0, "--port must be between 1 and 65535");
            profile.port = port;
        }
        if let Some(max_upload_mib) = self.max_upload_mib {
            ensure!(
                (1..=16_384).contains(&max_upload_mib),
                "--max-upload-mib must be between 1 and 16384"
            );
            profile.max_upload_mib = max_upload_mib;
        }
        if self.clear_title {
            profile.title = None;
        } else if let Some(title) = self.title {
            let trimmed = title.trim();
            ensure!(
                !trimmed.is_empty()
                    && trimmed.len() <= 128
                    && !trimmed.chars().any(char::is_control),
                "--title must be 1..=128 printable characters"
            );
            profile.title = Some(trimmed.to_owned());
        }
        if self.clear_tailscale_origin {
            profile.tailscale_origin = None;
        } else if let Some(raw_origin) = self.tailscale_origin {
            let Some(valid) = normalize_tailscale_https_origin(&raw_origin) else {
                bail!(
                    "invalid --tailscale-origin `{raw_origin}`: expected `https://<host>.<tailnet>.ts.net[:port]`"
                );
            };
            profile.tailscale_origin = Some(valid);
        }

        profile.save(&config_path)?;
        let report = ServeConfigReport::from_profile(&config_path, true, &profile);
        Ok(CliOutput::facet(report, Some(Duration::from_secs(2))))
    }
}
