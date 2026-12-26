use super::BackupTombstoneRecord;
use facet::Facet;

/// Outcome of checking one candidate photo or file against the desktop backup ledger.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields, rename_all = "kebab-case")]
#[repr(u8)]
pub enum BackupCheckVerdict {
    /// Confirmed on desktop storage via recorded path plus size or NTFS file identity.
    Present {
        /// Verified path currently holding this file on desktop.
        existing_path: String,
    },
    /// Intentionally deleted with `forget-everywhere` scope and not superseded by `Revived`.
    Tombstoned {
        /// Active propagating tombstone blocking zombie re-upload.
        tombstone: BackupTombstoneRecord,
    },
    /// Not currently present on desktop and not actively tombstoned.
    Missing {
        /// `true` when the ledger previously saw a desktop copy that vanished without an
        /// intentional tombstone (never auto-converted into a tombstone).
        vanished_unrecorded: bool,
        /// Most recent desktop path observed before vanishing, if any.
        #[facet(default)]
        last_known_path: Option<String>,
    },
}
