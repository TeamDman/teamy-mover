use crate::mobile_serve::LiveMobileServerConfig;
use crate::mobile_serve::ServeProfileConfig;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Live loopback server metadata and persistent profile context surfaced inside the desktop window.
#[derive(Clone, Debug)]
pub struct ClipboardServerInfo {
    /// Bound loopback socket address (`127.0.0.1:<port>`).
    pub listen_addr: SocketAddr,
    /// Optional Tailscale HTTPS origin supplied via CLI (`--tailscale-origin`) or saved config.
    pub configured_tailscale_origin: Option<String>,
    /// Live hot-reloadable server configuration and backup ledger handle shared with HTTP workers.
    pub live_config: LiveMobileServerConfig,
    /// Exact `serve-config.json` path edited by the desktop UI.
    pub config_path: PathBuf,
    /// Persistent profile loaded from `config_path` (or defaults if absent) when the window opened.
    pub saved_profile: ServeProfileConfig,
    /// Effective bearer token file path loaded by the running server at startup.
    pub active_token_file: PathBuf,
    /// Additional ad-hoc `--read-dir` paths supplied on the CLI for this run.
    pub extra_cli_read_dirs: Vec<String>,
    /// Whether saved `read_dirs` from `serve-config.json` are included (`!no_saved_shares`).
    pub include_saved_shares: bool,
    /// Whether this window launched its own embedded server (`teamy-mover clipboard`) vs `serve --ui`.
    pub standalone_mode: bool,
}
