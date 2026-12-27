use super::MobileRootInfo;
use facet::Facet;

/// Server capability summary returned by `GET /v1/info`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileInfoResponse {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Display title configured for this desktop peer.
    pub title: String,
    /// Maximum single-file upload size accepted by `POST /v1/upload`.
    pub max_upload_bytes: u64,
    /// Configured roots (inbox first, followed by optional read-only shares).
    pub roots: Vec<MobileRootInfo>,
    /// Indicates that `/v1/backup/*` idempotency and tombstone endpoints are enabled.
    #[facet(default)]
    pub backup_enabled: bool,
    /// Indicates that `/v1/clipboard` intentional clipboard sharing endpoints are enabled.
    #[facet(default)]
    pub clipboard_enabled: bool,
}
