use facet::Facet;

/// Authenticated request body for `POST /v1/clipboard`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileShareClipboardRequest {
    /// Wire protocol version (`1`).
    pub version: u32,
    /// UTF-8 clipboard text to intentionally share (non-empty, <= 256 KiB).
    pub text: String,
    /// Optional peer source (`"phone"` or `"desktop"`; defaults to `"phone"` on HTTP POST).
    #[facet(default)]
    pub source: Option<String>,
    /// Optional short label attached to the entry (<= 128 bytes).
    #[facet(default)]
    pub label: Option<String>,
}
