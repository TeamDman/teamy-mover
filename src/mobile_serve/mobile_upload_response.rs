use facet::Facet;

/// Receipt returned by `POST /v1/upload` after atomic non-clobbering publication.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct MobileUploadResponse {
    /// Final filename written inside the inbox root (may include a numeric suffix to avoid clobbering).
    pub saved_name: String,
    /// Exact byte length written and verified.
    pub bytes: u64,
    /// Lowercase hex SHA-256 digest computed over the received stream.
    pub sha256: String,
}
