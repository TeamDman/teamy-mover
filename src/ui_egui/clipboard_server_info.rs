use crate::mobile_serve::MobileServerConfig;
use std::net::SocketAddr;
use std::sync::Arc;

/// Live loopback server metadata surfaced inside the desktop clipboard window.
#[derive(Clone, Debug)]
pub struct ClipboardServerInfo {
    /// Bound loopback socket address (`127.0.0.1:<port>`).
    pub listen_addr: SocketAddr,
    /// Configured display title for this desktop peer.
    pub title: String,
    /// Optional Tailscale HTTPS origin supplied via CLI (`--tailscale-origin`).
    pub configured_tailscale_origin: Option<String>,
    /// Active server configuration used to construct one-click connection strings on user action.
    pub config: Arc<MobileServerConfig>,
    /// Whether this window launched its own embedded server (`teamy-mover clipboard`) vs `serve --ui`.
    pub standalone_mode: bool,
}
