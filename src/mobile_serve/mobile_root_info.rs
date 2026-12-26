use facet::Facet;

/// One browseable root exposed by `teamy-mover serve`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct MobileRootInfo {
    /// Stable URL-safe identifier (`inbox`, `share-1`, ...).
    pub id: String,
    /// Human-readable display label shown in the Android client.
    pub label: String,
    /// Whether this root accepts uploads (`true` only for the inbox root).
    pub writable: bool,
}
