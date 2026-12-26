use arbitrary::Arbitrary;
use facet::Facet;

/// Explicit policy controlling how Windows NTFS Alternate Data Streams (ADS) are handled
/// when planning copies between devices or filesystems.
#[derive(Arbitrary, Clone, Copy, Debug, Default, Eq, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum AdsPolicy {
    /// Preserve every named ADS; fails closed when a non-ADS target (such as Android or Linux)
    /// would lose any named stream present on the source.
    PreserveAll,
    /// Allow dropping explicitly allowlisted ephemeral streams (`Zone.Identifier`), while
    /// failing closed on any non-ephemeral custom ADS targeting a non-ADS filesystem.
    #[default]
    DropEphemeral,
    /// Fail closed if the source file carries any named ADS at all (strictest transfer gate).
    FailOnAnyAds,
}

impl AdsPolicy {
    /// Returns `true` when `stream_name` (without leading `:` or trailing `:$DATA`) is in the
    /// explicit ephemeral-metadata allowlist safe to drop under [`Self::DropEphemeral`].
    #[must_use]
    pub fn is_ephemeral_stream(stream_name: &str) -> bool {
        stream_name.eq_ignore_ascii_case("Zone.Identifier")
    }
}
