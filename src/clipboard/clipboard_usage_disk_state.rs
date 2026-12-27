use super::ClipboardUsageRecord;
use facet::Facet;

/// Versioned on-disk container for hash-only clipboard usage metrics.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub(super) struct ClipboardUsageDiskState {
    pub(super) version: u32,
    pub(super) records: Vec<ClipboardUsageRecord>,
}
