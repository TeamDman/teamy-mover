use crate::cli::output::CliOutput;
use crate::cli::serve::run_server_with_clipboard_window;
use crate::mobile_serve::MobileServerConfig;
use crate::mobile_serve::ServeProfileConfig;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

/// Open the desktop clipboard-sharing window backed by an authenticated loopback server.
///
/// Uses the same persistent `serve-config.json` profile as `teamy-mover serve` (shared token,
/// inbox, read-only folders, backup ledger, port, and Tailscale origin). Only clipboard entries
/// you explicitly click **Share** on are published to `/v1/clipboard`.
#[derive(Arbitrary, Debug, Default, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ClipboardArgs {
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
    /// Optional bearer credential file override (defaults to saved config or `<app-data-dir>/mobile-serve-token.txt`).
    #[facet(args::named)]
    pub token_file: Option<String>,
    /// Optional writable inbox directory override (defaults to saved config or `<app-data-dir>/inbox`).
    #[facet(args::named)]
    pub inbox_dir: Option<String>,
    /// Optional append-only NDJSON backup ledger file override (defaults to saved config or `<app-data-dir>/backup-ledger.ndjson`).
    #[facet(args::named)]
    pub ledger_file: Option<String>,
    /// Additional read-only desktop folders exposed for browsing and download (repeatable).
    #[facet(args::named, default)]
    pub read_dir: Vec<String>,
    /// Loopback TCP port override on `127.0.0.1` (defaults to saved config or `7356`).
    #[facet(args::named)]
    pub port: Option<u16>,
    /// Optional desktop display label override shown in the window and Android client.
    #[facet(args::named)]
    pub title: Option<String>,
    /// Optional Tailscale HTTPS origin override (e.g. `https://<host>.<tailnet>.ts.net:8444`) for the one-click connection string.
    #[facet(args::named)]
    pub tailscale_origin: Option<String>,
    /// Ignore saved read-only shares from `serve-config.json` for this run (still honors CLI `--read-dir`).
    #[facet(args::named, default)]
    pub no_saved_shares: bool,
}

impl ClipboardArgs {
    /// Merge saved `serve-config.json` defaults with CLI overrides using the exact same profile
    /// resolution as `teamy-mover serve`.
    ///
    /// # Errors
    /// Returns an error if config loading, validation, directory/token preparation, or opening
    /// configured roots fails.
    pub fn resolve_runtime_config(self) -> eyre::Result<(MobileServerConfig, Option<String>)> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let profile = ServeProfileConfig::load_or_default(&config_path)?;
        profile.build_mobile_server_config(
            self.inbox_dir.as_deref(),
            &self.read_dir,
            !self.no_saved_shares,
            self.token_file.as_deref(),
            self.port,
            None,
            self.title,
            self.ledger_file.as_deref(),
            self.tailscale_origin.as_deref(),
        )
    }

    /// Validate inputs, launch the loopback server on Tokio workers, and run the native `egui`
    /// desktop window on the main OS thread.
    ///
    /// # Errors
    /// Returns an error if config/token preparation, port binding, or the desktop window fails.
    pub fn invoke_window(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let config_path = self
            .config_file
            .as_deref()
            .map_or_else(ServeProfileConfig::default_path, PathBuf::from);
        let saved_profile = ServeProfileConfig::load_or_default(&config_path)?;
        let active_token_file = self
            .token_file
            .as_deref()
            .map_or_else(|| saved_profile.resolve_token_file(), PathBuf::from);
        let extra_cli_read_dirs = self.read_dir.clone();
        let include_saved_shares = !self.no_saved_shares;
        let (config, configured_origin) = saved_profile.build_mobile_server_config(
            self.inbox_dir.as_deref(),
            &self.read_dir,
            include_saved_shares,
            self.token_file.as_deref(),
            self.port,
            None,
            self.title,
            self.ledger_file.as_deref(),
            self.tailscale_origin.as_deref(),
        )?;
        run_server_with_clipboard_window(
            config,
            configured_origin,
            config_path,
            saved_profile,
            active_token_file,
            extra_cli_read_dirs,
            include_saved_shares,
            true,
            cancellation,
        )?;
        Ok(CliOutput::none(None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn clipboard_args_uses_unified_serve_profile_config() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let config_path = tmp.path().join("serve-config.json");
        let inbox = tmp.path().join("inbox");
        let token = tmp.path().join("mobile-serve-token.txt");
        let ledger = tmp.path().join("backup-ledger.ndjson");
        let share = tmp.path().join("Photos");
        fs::create_dir_all(&share)?;

        let mut profile = ServeProfileConfig {
            inbox_dir: Some(inbox.display().to_string()),
            token_file: Some(token.display().to_string()),
            ledger_file: Some(ledger.display().to_string()),
            port: 7444,
            max_upload_mib: 1024,
            title: Some("Unified Desktop".to_owned()),
            tailscale_origin: Some("https://unified.example.ts.net:8444".to_owned()),
            ..ServeProfileConfig::default()
        };
        profile.add_read_dir(&share)?;
        profile.save(&config_path)?;

        let args = ClipboardArgs {
            config_file: Some(config_path.display().to_string()),
            ..ClipboardArgs::default()
        };
        let (cfg, origin) = args.resolve_runtime_config()?;
        assert!(inbox.is_dir());
        assert!(token.is_file());
        assert_eq!(cfg.port(), 7444);
        assert_eq!(cfg.title(), "Unified Desktop");
        assert_eq!(cfg.ledger_path(), ledger.as_path());
        assert_eq!(cfg.roots().len(), 2); // inbox + saved Photos share
        assert_eq!(
            origin.as_deref(),
            Some("https://unified.example.ts.net:8444")
        );
        Ok(())
    }
}
