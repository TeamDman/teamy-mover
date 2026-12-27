use super::ServeProfileConfig;
use facet::Facet;
use std::path::Path;

/// Human- and machine-readable summary of the effective persistent `teamy-mover serve` profile.
///
/// Raw bearer token contents are never included in this report.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct ServeConfigReport {
    /// Path to the JSON configuration file inspected or updated.
    pub config_file: String,
    /// Whether `config_file` currently exists on disk.
    pub config_exists: bool,
    /// Effective writable desktop inbox directory path.
    pub resolved_inbox_dir: String,
    /// Ordered, deduplicated read-only desktop share directories.
    pub read_dirs: Vec<String>,
    /// Effective bearer token file path (token contents are never printed here).
    pub resolved_token_file: String,
    /// Whether `resolved_token_file` currently exists on disk.
    pub token_exists: bool,
    /// Effective append-only backup ledger NDJSON file path.
    pub resolved_ledger_file: String,
    /// Effective loopback TCP port (`127.0.0.1`).
    pub port: u16,
    /// Effective single-file upload limit in MiB.
    pub max_upload_mib: u64,
    /// Optional configured desktop display title.
    pub title: Option<String>,
    /// Optional configured Tailscale HTTPS origin (`https://<host>.<tailnet>.ts.net[:port]`).
    pub tailscale_origin: Option<String>,
}

impl ServeConfigReport {
    /// Build a redacted inspection report from `profile` and its `config_file` location.
    #[must_use]
    pub fn from_profile(
        config_file: &Path,
        config_exists: bool,
        profile: &ServeProfileConfig,
    ) -> Self {
        let inbox = profile.resolve_inbox_dir();
        let token = profile.resolve_token_file();
        let ledger = profile.resolve_ledger_file();
        Self {
            config_file: config_file.display().to_string(),
            config_exists,
            resolved_inbox_dir: inbox.display().to_string(),
            read_dirs: profile.read_dirs.clone(),
            resolved_token_file: token.display().to_string(),
            token_exists: token.exists(),
            resolved_ledger_file: ledger.display().to_string(),
            port: profile.port,
            max_upload_mib: profile.max_upload_mib,
            title: profile.title.clone(),
            tailscale_origin: profile.tailscale_origin.clone(),
        }
    }
}
