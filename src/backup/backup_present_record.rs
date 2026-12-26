use super::NtfsFileIdentity;
use facet::Facet;
use std::fs;
use std::path::Path;

/// Projected record of a file known to have been stored on desktop.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct BackupPresentRecord {
    /// Lowercase hex raw file `SHA-256`.
    pub file_sha256: String,
    /// Tag-resilient media payload `SHA-256`.
    pub media_payload_hash: String,
    /// Recorded file size in bytes.
    pub size_bytes: u64,
    /// Recorded desktop path.
    pub path: String,
    /// Optional NTFS `(volume_serial, file_index)` captured at observation time.
    #[facet(default)]
    pub ntfs_identity: Option<NtfsFileIdentity>,
    /// Optional modification time in Unix milliseconds.
    #[facet(default)]
    pub modified_unix_ms: Option<i64>,
    /// Device or command that recorded this presence.
    pub origin_device: String,
    /// Unix timestamp in milliseconds when this presence was recorded.
    pub recorded_at_unix_ms: i64,
}

impl BackupPresentRecord {
    /// Fast Tier-1 presence check against the local filesystem:
    /// returns `true` when `self.path` still exists as a regular file and either its byte size
    /// still matches `self.size_bytes` or its NTFS `(volume_serial, file_index)` still matches
    /// (preserving presence across in-place Explorer tag writes).
    #[must_use]
    pub fn exists_on_disk_fast(&self) -> bool {
        let candidate = Path::new(&self.path);
        let Ok(meta) = fs::metadata(candidate) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        if meta.len() == self.size_bytes {
            return true;
        }
        if let Some(expected_ntfs) = self.ntfs_identity
            && let Some(actual_ntfs) = NtfsFileIdentity::read_from_path(candidate)
            && actual_ntfs == expected_ntfs
        {
            return true;
        }
        false
    }
}
