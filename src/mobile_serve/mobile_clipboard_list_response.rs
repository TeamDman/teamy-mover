use crate::clipboard::SharedClipboardEntry;
use facet::Facet;

/// Authenticated response returned by `GET /v1/clipboard`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileClipboardListResponse {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Intentionally shared clipboard entries ordered newest-first.
    pub items: Vec<SharedClipboardEntry>,
}
