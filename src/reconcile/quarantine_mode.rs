use arbitrary::Arbitrary;
use facet::Facet;

/// Strategy for quarantining an existing destination file before overwriting it.
#[derive(Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum QuarantineMode {
    /// Copy existing destination files to quarantine and byte-verify before overwriting.
    #[default]
    Copy,
    /// Move existing destination files to quarantine via OS rename (same-volume only).
    Rename,
    /// Attempt OS rename first, falling back to byte-verified copy across volumes.
    Auto,
}
