use super::TombstoneScope;
use facet::Facet;

/// Append-only event stored in the photo/file backup ledger (`version = 1`).
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields, rename_all = "kebab-case")]
#[repr(u8)]
pub enum BackupLedgerEvent {
    /// Confirmed file present on desktop storage with cryptographic and NTFS identity.
    Present {
        /// Lowercase hex `SHA-256` of the raw file bytes at observation time.
        file_sha256: String,
        /// Tag-resilient media payload `SHA-256` (equals `file_sha256` for non-JPEG files).
        media_payload_hash: String,
        /// Exact byte size at observation time.
        size_bytes: u64,
        /// Canonical or absolute path on desktop storage.
        path: String,
        /// Optional Windows volume serial number.
        #[facet(default)]
        volume_serial: Option<u32>,
        /// Optional Windows 64-bit NTFS file index (`FRN`).
        #[facet(default)]
        file_index: Option<u64>,
        /// Optional file modification timestamp in Unix milliseconds.
        #[facet(default)]
        modified_unix_ms: Option<i64>,
        /// Originating device identifier or label (for example `mobile-upload` or `desktop-index`).
        origin_device: String,
        /// Unix timestamp in milliseconds when this event was recorded.
        recorded_at_unix_ms: i64,
    },
    /// Records that a derived raw file digest (for example after Explorer XMP/EXIF tagging)
    /// descended from an earlier raw file digest sharing the same `media_payload_hash`.
    Lineage {
        /// Earlier raw file `SHA-256`.
        origin_file_sha256: String,
        /// Newer raw file `SHA-256`.
        derived_file_sha256: String,
        /// Shared tag-resilient media payload `SHA-256`.
        media_payload_hash: String,
        /// Short human-readable explanation (for example `windows-tag-edit`).
        reason: String,
        /// Unix timestamp in milliseconds when this lineage link was recorded.
        recorded_at_unix_ms: i64,
    },
    /// Records an intentional user deletion with explicit propagation semantics.
    Tombstone {
        /// Stable unique identifier for this tombstone (referenced by `Revived`).
        tombstone_id: String,
        /// Optional raw file `SHA-256` of the deleted file.
        #[facet(default)]
        file_sha256: Option<String>,
        /// Tag-resilient media payload `SHA-256` identifying the deleted photo across tag edits.
        media_payload_hash: String,
        /// Device or user label that initiated the deletion.
        initiated_by: String,
        /// Whether deletion is local-only or intended to propagate across peers.
        scope: TombstoneScope,
        /// Human-readable reason (for example `blurry-photo`).
        reason: String,
        /// Unix timestamp in milliseconds when the tombstone was created.
        created_at_unix_ms: i64,
    },
    /// Explicitly supersedes an earlier tombstone so peers may keep and re-upload the media.
    Revived {
        /// Identifier of the superseded tombstone.
        tombstone_id: String,
        /// Device or user label that chose to revive the item.
        initiated_by: String,
        /// Human-readable reason (for example `keep-from-phone`).
        reason: String,
        /// Unix timestamp in milliseconds when the revival was recorded.
        created_at_unix_ms: i64,
    },
}
