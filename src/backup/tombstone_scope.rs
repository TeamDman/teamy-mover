use arbitrary::Arbitrary;
use facet::Facet;

/// Propagation scope of an intentional deletion tombstone.
#[derive(Arbitrary, Clone, Copy, Debug, Default, Eq, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum TombstoneScope {
    /// Delete only on the initiating device; peers keep their own copies and are not asked to trash.
    LocalOnly,
    /// Intentional deletion meant to propagate: desktop refuses zombie re-uploads and mobile
    /// clients surface the item for local trash or explicit keep-and-revive review.
    #[default]
    ForgetEverywhere,
}
