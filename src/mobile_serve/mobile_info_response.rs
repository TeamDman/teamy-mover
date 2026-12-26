use super::MobileRootInfo;
use facet::Facet;

/// Server capability summary returned by `GET /v1/info`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct MobileInfoResponse {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Display title configured for this desktop peer.
    pub title: String,
    /// Maximum single-file upload size accepted by `POST /v1/upload`.
    pub max_upload_bytes: u64,
    /// Configured roots (inbox first, followed by optional read-only shares).
    pub roots: Vec<MobileRootInfo>,
}
