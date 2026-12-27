use crate::cli::output::CliOutput;
use crate::clipboard::SharedClipboardStore;
use crate::mobile_serve::MobileServerConfig;
use crate::mobile_serve::normalize_tailscale_https_origin;
use crate::mobile_serve::run_mobile_http_server;
use crate::mobile_serve::serve_on_listener_with_clipboard;
use crate::ui_egui::ClipboardServerInfo;
use crate::ui_egui::run_clipboard_window;
use arbitrary::Arbitrary;
use eyre::Context;
use facet::Facet;
use figue as args;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use teamy_cancellation::CancellationScope;
use teamy_cancellation::CancellationToken;
use tokio::net::TcpListener;

/// Serve an authenticated loopback inbox, optional read-only folders, backup ledger, and
/// intentional clipboard sharing for the Android client.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ServeArgs {
    /// Writable desktop inbox directory where uploaded files are published without clobbering.
    #[facet(args::named)]
    pub inbox_dir: String,
    /// Additional read-only desktop folders exposed for browsing and download (repeatable).
    #[facet(args::named, default)]
    pub read_dir: Vec<String>,
    /// File containing a random 64-hex-character bearer credential.
    #[facet(args::named)]
    pub token_file: String,
    /// TCP port on IPv4 loopback (`127.0.0.1`). Expose remotely only with `tailscale serve`.
    #[facet(args::named, default = 7356)]
    pub port: u16,
    /// Maximum single-file upload size in MiB (default 2048 MiB).
    #[facet(args::named, default = 2048)]
    pub max_upload_mib: u64,
    /// Optional desktop display label shown inside the Android client.
    #[facet(args::named)]
    pub title: Option<String>,
    /// Optional append-only NDJSON backup ledger file path (defaults inside `--inbox-dir`).
    #[facet(args::named)]
    pub ledger_file: Option<String>,
    /// Open the interactive desktop clipboard-sharing window alongside the live server.
    #[facet(args::named, default)]
    pub ui: bool,
    /// Optional Tailscale HTTPS origin (e.g. `https://<host>.<tailnet>.ts.net:8444`) used for the one-click connection string in `--ui` mode.
    #[facet(args::named)]
    pub tailscale_origin: Option<String>,
}

impl ServeArgs {
    /// Validate inputs and run the headless loopback mobile transfer server until cancelled.
    ///
    /// # Errors
    /// Returns an error if configuration, token, or directories are invalid, or if binding fails.
    pub async fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let config = MobileServerConfig::load(
            Path::new(&self.inbox_dir),
            &self.read_dir,
            Path::new(&self.token_file),
            self.port,
            self.max_upload_mib,
            self.title,
            self.ledger_file.as_deref().map(Path::new),
        )?;
        run_mobile_http_server(config, cancellation).await?;
        Ok(CliOutput::none(None))
    }

    /// Validate inputs, launch the loopback server on Tokio workers, and run the native `egui`
    /// desktop window on the main OS thread.
    ///
    /// # Errors
    /// Returns an error if configuration, binding, or the desktop window fails.
    pub fn invoke_with_ui(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let configured_origin = match self.tailscale_origin {
            Some(raw) => {
                let Some(valid) = normalize_tailscale_https_origin(&raw) else {
                    return Err(eyre::eyre!(
                        "invalid --tailscale-origin `{raw}`: expected `https://<host>.<tailnet>.ts.net[:port]`"
                    ));
                };
                Some(valid)
            }
            None => None,
        };
        let config = MobileServerConfig::load(
            Path::new(&self.inbox_dir),
            &self.read_dir,
            Path::new(&self.token_file),
            self.port,
            self.max_upload_mib,
            self.title,
            self.ledger_file.as_deref().map(Path::new),
        )?;
        run_server_with_clipboard_window(config, configured_origin, false, cancellation)?;
        Ok(CliOutput::none(None))
    }
}

/// Bind the loopback server on a background multi-thread Tokio runtime and run the desktop `egui`
/// clipboard-sharing window on the main OS thread, sharing the same live [`SharedClipboardStore`].
pub(crate) fn run_server_with_clipboard_window(
    config: MobileServerConfig,
    configured_tailscale_origin: Option<String>,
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
        "Teamy Mover server listening on loopback with desktop clipboard window"
    );

    let config = Arc::new(config);
    let shared_store = Arc::new(SharedClipboardStore::new());
    let server_cancel = CancellationToken::new();

    // Forward external Ctrl+C / stop-after cancellation to the HTTP server task.
    let forward_scope = cancellation.clone();
    let forward_token = server_cancel.clone();
    let _forwarder = runtime.spawn(async move {
        forward_scope.cancelled().await;
        forward_token.request_cancel("process cancelled");
    });

    let server_config = Arc::clone(&config);
    let server_clipboard = Arc::clone(&shared_store);
    let server_token = server_cancel.clone();
    let server_task = runtime.spawn(async move {
        server_token
            .with_async_scope(|scope| async move {
                serve_on_listener_with_clipboard(listener, server_config, server_clipboard, &scope)
                    .await
            })
            .await
    });

    let server_info = ClipboardServerInfo {
        listen_addr,
        title: config.title().to_owned(),
        configured_tailscale_origin,
        config,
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
