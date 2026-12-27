use crate::cli::output::CliOutput;
use crate::cli::serve::run_server_with_clipboard_window;
use crate::clipboard::default_app_data_dir;
use crate::mobile_serve::MobileServerConfig;
use crate::mobile_serve::normalize_tailscale_https_origin;
use arbitrary::Arbitrary;
use eyre::Context;
use facet::Facet;
use figue as args;
use std::fs;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

const DEFAULT_CLIPBOARD_TOKEN_FILENAME: &str = "clipboard-server.token";
const DEFAULT_CLIPBOARD_INBOX_DIRNAME: &str = "inbox";
const DEFAULT_MAX_UPLOAD_MIB: u64 = 2048;

/// Open the desktop clipboard-sharing window backed by an authenticated loopback server.
///
/// Only clipboard entries you explicitly click **Share** on are published to `/v1/clipboard`.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ClipboardArgs {
    /// Optional file containing a 64-hex-character bearer credential.
    /// Defaults to a local token inside the user's app data directory (generated on first run).
    #[facet(args::named)]
    pub token_file: Option<String>,
    /// Optional writable inbox directory (defaults inside the user's app data directory).
    #[facet(args::named)]
    pub inbox_dir: Option<String>,
    /// TCP port on IPv4 loopback (`127.0.0.1`). Expose remotely only with `tailscale serve`.
    #[facet(args::named, default = 7356)]
    pub port: u16,
    /// Optional desktop display label shown in the window and Android client.
    #[facet(args::named)]
    pub title: Option<String>,
    /// Optional Tailscale HTTPS origin (e.g. `https://<host>.<tailnet>.ts.net:8444`) for the one-click connection string.
    #[facet(args::named)]
    pub tailscale_origin: Option<String>,
}

impl ClipboardArgs {
    /// Validate inputs, launch the loopback server on Tokio workers, and run the native `egui`
    /// desktop window on the main OS thread.
    ///
    /// # Errors
    /// Returns an error if config/token preparation, port binding, or the desktop window fails.
    pub fn invoke_window(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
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

        let app_dir = default_app_data_dir();
        let token_path = self.token_file.map_or_else(
            || app_dir.join(DEFAULT_CLIPBOARD_TOKEN_FILENAME),
            PathBuf::from,
        );
        if !token_path.exists() {
            MobileServerConfig::ensure_token_file(&token_path)?;
        }

        let inbox_path = self.inbox_dir.map_or_else(
            || app_dir.join(DEFAULT_CLIPBOARD_INBOX_DIRNAME),
            PathBuf::from,
        );
        fs::create_dir_all(&inbox_path).with_context(|| {
            format!(
                "could not create clipboard server inbox directory {}",
                inbox_path.display()
            )
        })?;

        let config = MobileServerConfig::load(
            &inbox_path,
            &[],
            &token_path,
            self.port,
            DEFAULT_MAX_UPLOAD_MIB,
            self.title,
            None,
        )?;

        run_server_with_clipboard_window(config, configured_origin, true, cancellation)?;
        Ok(CliOutput::none(None))
    }
}
