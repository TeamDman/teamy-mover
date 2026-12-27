use facet::Facet;

/// Structured JSON payload emitted by `teamy-mover config connection-string`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct ConnectionStringReport {
    /// Normalized Tailscale HTTPS origin (`https://<host>.<tailnet>.ts.net[:port]`).
    pub origin: String,
    /// One-line Android connection string (`teamy-mover:v1 <origin> <64-hex-token>`).
    pub connection_string: String,
    /// Whether the connection string was copied to the system clipboard (`--copy`).
    pub copied: bool,
}
