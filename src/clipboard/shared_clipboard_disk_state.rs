use super::SharedClipboardEntry;
use facet::Facet;

/// Versioned on-disk schema for optional persistence of intentionally shared clipboard entries.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub(super) struct SharedClipboardDiskState {
    pub(super) version: u32,
    pub(super) entries: Vec<SharedClipboardEntry>,
}
