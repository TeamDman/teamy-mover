use arbitrary::Arbitrary;
use facet::Facet;

/// Deletion strategy recorded in a delete plan (`recycle-bin` is the safe default).
#[derive(Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum DeleteMode {
    /// Move planned files to the OS Recycle Bin (recoverable).
    #[default]
    RecycleBin,
    /// Permanently remove planned files to reclaim disk space immediately.
    Permanent,
}
