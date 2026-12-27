use facet::Facet;

/// Authenticated request body for `POST /v1/clipboard/delete`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileDeleteClipboardRequest {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// Identifier of the intentionally shared clipboard entry to remove.
    pub id: String,
}
