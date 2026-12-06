use facet::Facet;

/// Stable 1-based identifier for an entry within a reconcile plan.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[facet(transparent)]
pub struct ReconcileEntryId(u64);

impl ReconcileEntryId {
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}
