use crate::cli::output::CliOutput;
use crate::clipboard::SharedClipboardStore;
use crate::mobile_serve::LiveMobileServerConfig;
use crate::mobile_serve::MobileServerConfig;
use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::run_mobile_http_server;
use crate::mobile_serve::serve_on_listener_with_live_state;
use crate::ui_egui::ClipboardServerInfo;
use crate::ui_egui::run_clipboard_window;
use arbitrary::Arbitrary;
use eyre::Context;
use facet::Facet;
use figue as args;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use teamy_cancellation::CancellationScope;
use teamy_cancellation::CancellationToken;
use tokio::net::TcpListener;

/// Serve an authenticated loopback inbox, configured read-only folders, backup ledger, and
/// intentional clipboard sharing for the Android client.
///
/// Loads saved defaults from `serve-config.json` (managed via `teamy-mover config`) so running
/// `teamy-mover serve` or `teamy-mover serve --ui` requires no arguments.
#[derive(Arbitrary, Debug, Default, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ServeArgs {
    /// Writable desktop inbox directory override (defaults to saved config or `<app-data-dir>/inbox`).
    #[facet(args::named)]
    pub inbox_dir: Option<String>,
    /// Additional read-only desktop folders exposed for browsing and download (repeatable).
    #[facet(args::named, default)]
    pub read_dir: Vec<String>,
    /// Bearer credential file override (defaults to saved config or `<app-data-dir>/mobile-serve-token.txt`).
    #[facet(args::named)]
    pub token_file: Option<String>,
    /// Loopback TCP port override on `127.0.0.1` (defaults to saved config or `7356`).
    #[facet(args::named)]
    pub port: Option<u16>,
    /// Maximum single-file upload size override in MiB (defaults to saved config or `2048`).
    #[facet(args::named)]
    pub max_upload_mib: Option<u64>,
    /// Optional desktop display label override shown inside the Android client.
    #[facet(args::named)]
    pub title: Option<String>,
    /// Optional append-only NDJSON backup ledger file override (defaults to saved config or `<app-data-dir>/backup-ledger.ndjson`).
    #[facet(args::named)]
    pub ledger_file: Option<String>,
    /// Optional Tailscale HTTPS origin override (e.g. `https://<host>.<tailnet>.ts.net:8444`).
    #[facet(args::named)]
    pub tailscale_origin: Option<String>,
    /// Optional path to a `serve-config.json` file (defaults to `<app-data-dir>/serve-config.json`).
    #[facet(args::named)]
    pub config_file: Option<String>,
    /// Open the interactive desktop clipboard-sharing window alongside the live server.
    #[facet(args::named, default)]
    pub ui: bool,
    /// Ignore saved read-only shares from `serve-config.json` for this run (still honors CLI `--read-dir`).
    #[facet(args::named, default)]
    pub no_saved_shares: bool,
}

impl ServeArgs {
    /// Merge saved `serve-config.json` defaults with CLI overrides, auto-creating missing
    /// default/saved inbox directories and bearer token files.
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
            self.max_upload_mib,
            self.title,
            self.ledger_file.as_deref(),
            self.tailscale_origin.as_deref(),
        )
    }

    /// Validate inputs and run the headless loopback mobile transfer server until cancelled.
    ///
    /// # Errors
    /// Returns an error if configuration, token, or directories are invalid, or if binding fails.
    pub async fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let (config, _configured_origin) = self.resolve_runtime_config()?;
        run_mobile_http_server(config, cancellation).await?;
        Ok(CliOutput::none(None))
    }

    /// Validate inputs, launch the loopback server on Tokio workers, and run the native `egui`
    /// desktop window on the main OS thread.
    ///
    /// # Errors
    /// Returns an error if configuration, binding, or the desktop window fails.
    pub fn invoke_with_ui(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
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
            self.max_upload_mib,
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
            false,
            cancellation,
        )?;
        Ok(CliOutput::none(None))
    }
}

/// Bind the loopback server on a background multi-thread Tokio runtime and run the desktop `egui`
/// window on the main OS thread, sharing a hot-reloadable [`LiveMobileServerConfig`] and live
/// [`SharedClipboardStore`].
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit launch parameters avoid introducing a convenience-only Options parameter bag"
)]
pub(crate) fn run_server_with_clipboard_window(
    config: MobileServerConfig,
    configured_tailscale_origin: Option<String>,
    config_path: PathBuf,
    saved_profile: ServeProfileConfig,
    active_token_file: PathBuf,
    extra_cli_read_dirs: Vec<String>,
    include_saved_shares: bool,
    standalone_mode: bool,
    cancellation: &CancellationScope,
) -> eyre::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .wrap_err("Failed to build tokio runtime for desktop server")?;

    let port = config.port();
    let listener = runtime.block_on(async move {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .wrap_err_with(|| {
                format!(
                    "could not bind loopback port 127.0.0.1:{port} (use `--port` or run `teamy-mover serve --ui`)"
                )
            })
    })?;
    let listen_addr = listener.local_addr()?;

    tracing::info!(
        listen = %listen_addr,
        inbox = %config.inbox().path().display(),
        roots = config.roots().len(),
        standalone = standalone_mode,
        "Teamy Mover server listening on loopback with desktop window"
    );

    let live_config = LiveMobileServerConfig::open(Arc::new(config))?;
    let shared_store = Arc::new(SharedClipboardStore::new());
    let server_cancel = CancellationToken::new();

    // Forward external Ctrl+C / stop-after cancellation to the HTTP server task.
    let forward_scope = cancellation.clone();
    let forward_token = server_cancel.clone();
    let _forwarder = runtime.spawn(async move {
        forward_scope.cancelled().await;
        forward_token.request_cancel("process cancelled");
    });

    let server_live_config = live_config.clone();
    let server_clipboard = Arc::clone(&shared_store);
    let server_token = server_cancel.clone();
    let server_task = runtime.spawn(async move {
        server_token
            .with_async_scope(|scope| async move {
                serve_on_listener_with_live_state(
                    listener,
                    server_live_config,
                    server_clipboard,
                    &scope,
                )
                .await
            })
            .await
    });

    let server_info = ClipboardServerInfo {
        listen_addr,
        configured_tailscale_origin,
        live_config,
        config_path,
        saved_profile,
        active_token_file,
        extra_cli_read_dirs,
        include_saved_shares,
        standalone_mode,
    };

    let window_result = run_clipboard_window(server_info, shared_store, cancellation);
    server_cancel.request_cancel("desktop window closed");
    let server_result = runtime.block_on(server_task);

    window_result?;
    match server_result {
        Ok(inner) => inner?,
        Err(join_err) => {
            return Err(eyre::eyre!("mobile HTTP server task panicked: {join_err}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn serve_args_merges_saved_config_cli_overrides_and_no_saved_shares() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let config_path = tmp.path().join("serve-config.json");
        let saved_inbox = tmp.path().join("inbox");
        let saved_token = tmp.path().join("mobile-serve-token.txt");
        let saved_ledger = tmp.path().join("backup-ledger.ndjson");
        let share_one = tmp.path().join("ShareOne");
        let share_two = tmp.path().join("ShareTwo");
        fs::create_dir_all(&share_one)?;
        fs::create_dir_all(&share_two)?;

        let mut profile = ServeProfileConfig {
            inbox_dir: Some(saved_inbox.display().to_string()),
            token_file: Some(saved_token.display().to_string()),
            ledger_file: Some(saved_ledger.display().to_string()),
            port: 7410,
            max_upload_mib: 512,
            title: Some("Saved Profile".to_owned()),
            tailscale_origin: Some("https://saved.example.ts.net:8444".to_owned()),
            ..ServeProfileConfig::default()
        };
        profile.add_read_dir(&share_one)?;
        profile.save(&config_path)?;

        // Default invocation uses saved profile, auto-creates inbox + token, and merges extra CLI share.
        let args = ServeArgs {
            config_file: Some(config_path.display().to_string()),
            read_dir: vec![share_two.display().to_string()],
            ..ServeArgs::default()
        };
        let (cfg, origin) = args.resolve_runtime_config()?;
        assert!(saved_inbox.is_dir());
        assert!(saved_token.is_file());
        assert_eq!(cfg.port(), 7410);
        assert_eq!(cfg.max_upload_bytes(), 512 * 1024 * 1024);
        assert_eq!(cfg.title(), "Saved Profile");
        assert_eq!(cfg.ledger_path(), saved_ledger.as_path());
        assert_eq!(cfg.roots().len(), 3);
        assert_eq!(origin.as_deref(), Some("https://saved.example.ts.net:8444"));

        // `--no-saved-shares` plus explicit overrides.
        let override_args = ServeArgs {
            config_file: Some(config_path.display().to_string()),
            read_dir: vec![share_two.display().to_string()],
            port: Some(7422),
            max_upload_mib: Some(64),
            title: Some("Override Title".to_owned()),
            tailscale_origin: Some("https://override.example.ts.net:8444".to_owned()),
            no_saved_shares: true,
            ..ServeArgs::default()
        };
        let (override_cfg, override_origin) = override_args.resolve_runtime_config()?;
        assert_eq!(override_cfg.port(), 7422);
        assert_eq!(override_cfg.max_upload_bytes(), 64 * 1024 * 1024);
        assert_eq!(override_cfg.title(), "Override Title");
        assert_eq!(override_cfg.roots().len(), 2);
        assert_eq!(
            override_origin.as_deref(),
            Some("https://override.example.ts.net:8444")
        );
        Ok(())
    }
}
