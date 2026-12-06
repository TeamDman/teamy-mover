use arbitrary::Arbitrary;
use facet::Facet;

/// Unique identifier for an item currently in the OS Recycle Bin (e.g. `C:$I1A2B3C.txt`).
#[derive(Arbitrary, Facet, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[facet(transparent)]
pub struct RecycleBinItemId(String);

impl RecycleBinItemId {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
