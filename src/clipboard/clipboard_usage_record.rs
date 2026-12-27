use facet::Facet;

/// Privacy-preserving usage counter keyed solely by content SHA-256 (never stores raw text).
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct ClipboardUsageRecord {
    /// Lowercase 64-character hexadecimal SHA-256 digest of the clipboard snippet.
    pub sha256: String,
    /// Number of times this digest was copied, re-copied, or intentionally shared.
    pub usage_count: u64,
    /// Unix epoch timestamp in milliseconds of the most recent recorded use.
    pub last_used_unix_ms: u64,
}
