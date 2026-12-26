use facet::Facet;

/// One candidate photo or file sent by a client to `POST /v1/backup/check`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct MobileBackupCheckItem {
    /// Client-local correlation identifier (such as an Android `MediaStore._ID` or document URI).
    pub client_id: String,
    /// Optional 64-hex lowercase raw file `SHA-256`.
    #[facet(default)]
    pub file_sha256: Option<String>,
    /// Optional 64-hex lowercase tag-resilient `media_payload_hash`.
    #[facet(default)]
    pub media_payload_hash: Option<String>,
    /// Optional byte length on the client device.
    #[facet(default)]
    pub size_bytes: Option<u64>,
    /// Optional display filename for diagnostics.
    #[facet(default)]
    pub filename: Option<String>,
}
