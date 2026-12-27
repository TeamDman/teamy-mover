use facet::Facet;

/// Authenticated response body for `DELETE /v1/clipboard?id=<id>` and `POST /v1/clipboard/delete`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileDeleteClipboardResponse {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Identifier requested for removal.
    pub id: String,
    /// Whether an existing shared clipboard entry was removed.
    pub removed: bool,
}
