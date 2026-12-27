use super::MobileServerConfig;
use super::MobileShareRoot;
use super::normalize_tailscale_https_origin;
use crate::paths::default_app_data_dir;
use crate::paths::display_canonical_path;
use crate::paths::normalized_path_key;
use eyre::Context;
use eyre::bail;
use eyre::ensure;
use facet::Facet;
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

/// Current JSON schema version for `serve-config.json`.
pub const SERVE_PROFILE_SCHEMA_VERSION: u32 = 1;
/// Default loopback TCP port (`127.0.0.1`) for `teamy-mover serve` and `teamy-mover clipboard`.
pub const DEFAULT_SERVE_PORT: u16 = 7356;
/// Default maximum single-file upload size in MiB.
pub const DEFAULT_MAX_UPLOAD_MIB: u64 = 2048;
/// Default profile filename inside the per-user app data directory.
pub const SERVE_CONFIG_FILENAME: &str = "serve-config.json";
/// Default writable inbox subdirectory name inside the per-user app data directory.
pub const DEFAULT_INBOX_DIRNAME: &str = "inbox";
/// Default bearer credential filename inside the per-user app data directory.
pub const DEFAULT_TOKEN_FILENAME: &str = "mobile-serve-token.txt";
/// Default append-only backup ledger filename inside the per-user app data directory.
pub const DEFAULT_LEDGER_FILENAME: &str = "backup-ledger.ndjson";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Persistent per-user configuration profile for `teamy-mover serve` and `teamy-mover clipboard`.
///
/// Stored at `<app-data-dir>/serve-config.json` (on Windows,
/// `%LOCALAPPDATA%\TeamDman\teamy-mover\serve-config.json`). Bearer token secrets are never
/// stored in this file — only the path to the token file is optionally configured.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct ServeProfileConfig {
    /// On-disk schema version (`1`).
    pub version: u32,
    /// Optional custom writable inbox directory (defaults to `<app-data-dir>/inbox`).
    #[facet(default)]
    pub inbox_dir: Option<String>,
    /// Ordered, deduplicated read-only desktop folders exposed for browsing and download.
    #[facet(default)]
    pub read_dirs: Vec<String>,
    /// Optional custom bearer token file path (defaults to `<app-data-dir>/mobile-serve-token.txt`).
    #[facet(default)]
    pub token_file: Option<String>,
    /// Optional custom append-only backup ledger file path (defaults to `<app-data-dir>/backup-ledger.ndjson`).
    #[facet(default)]
    pub ledger_file: Option<String>,
    /// Loopback TCP port (`127.0.0.1`).
    #[facet(default = 7356)]
    pub port: u16,
    /// Maximum single-file upload size in MiB (`1..=16384`).
    #[facet(default = 2048)]
    pub max_upload_mib: u64,
    /// Optional desktop display title shown in the desktop UI and Android client.
    #[facet(default)]
    pub title: Option<String>,
    /// Optional Tailscale HTTPS origin (`https://<host>.<tailnet>.ts.net[:port]`).
    #[facet(default)]
    pub tailscale_origin: Option<String>,
}

impl Default for ServeProfileConfig {
    fn default() -> Self {
        Self {
            version: SERVE_PROFILE_SCHEMA_VERSION,
            inbox_dir: None,
            read_dirs: Vec::new(),
            token_file: None,
            ledger_file: None,
            port: DEFAULT_SERVE_PORT,
            max_upload_mib: DEFAULT_MAX_UPLOAD_MIB,
            title: None,
            tailscale_origin: None,
        }
    }
}

impl ServeProfileConfig {
    /// Default path to `serve-config.json` inside the per-user app data directory.
    #[must_use]
    pub fn default_path() -> PathBuf {
        default_app_data_dir().join(SERVE_CONFIG_FILENAME)
    }

    /// Load and validate `serve-config.json` from `path`, returning `Ok(None)` when absent.
    ///
    /// # Errors
    /// Returns an error if the file exists but cannot be read, contains malformed JSON, has an
    /// unsupported schema version, or violates field invariants.
    pub fn load_optional(path: &Path) -> eyre::Result<Option<Self>> {
        let raw = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).wrap_err_with(|| {
                    format!("failed reading serve config at '{}'", path.display())
                });
            }
        };
        let mut parsed: Self = facet_json::from_str(&raw).map_err(|err| {
            eyre::eyre!("invalid serve config JSON at '{}': {err}", path.display())
        })?;
        parsed.normalize_and_validate()?;
        Ok(Some(parsed))
    }

    /// Load `serve-config.json` from `path`, falling back to [`Self::default`] when absent.
    ///
    /// # Errors
    /// Returns an error if the file exists but cannot be read or fails validation.
    pub fn load_or_default(path: &Path) -> eyre::Result<Self> {
        Ok(Self::load_optional(path)?.unwrap_or_default())
    }

    /// Validate and atomically persist this profile to `path` via a sibling temporary file and rename.
    ///
    /// # Errors
    /// Returns an error if validation fails, the parent directory cannot be created, serialization
    /// fails, or the atomic replacement fails.
    pub fn save(&self, path: &Path) -> eyre::Result<()> {
        let mut validated = self.clone();
        validated.normalize_and_validate()?;

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed creating serve config directory '{}'",
                    parent.display()
                )
            })?;
        }
        let encoded = facet_json::to_string_pretty(&validated)
            .map_err(|err| eyre::eyre!("failed serializing serve config: {err}"))?;

        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(".serve-config-{}-{seq}.tmp", std::process::id());
        let temp_path = path.parent().map_or_else(
            || PathBuf::from(&temp_name),
            |parent| parent.join(&temp_name),
        );

        let write_result: eyre::Result<()> = (|| {
            fs::write(&temp_path, encoded)?;
            fs::rename(&temp_path, path)?;
            Ok(())
        })();
        if write_result.is_err() {
            let _cleanup = fs::remove_file(&temp_path);
        }
        write_result.with_context(|| format!("failed saving serve config '{}'", path.display()))
    }

    /// Resolve the effective writable inbox directory path.
    #[must_use]
    pub fn resolve_inbox_dir(&self) -> PathBuf {
        self.inbox_dir.as_deref().map_or_else(
            || default_app_data_dir().join(DEFAULT_INBOX_DIRNAME),
            PathBuf::from,
        )
    }

    /// Resolve the effective bearer credential file path.
    #[must_use]
    pub fn resolve_token_file(&self) -> PathBuf {
        self.token_file.as_deref().map_or_else(
            || default_app_data_dir().join(DEFAULT_TOKEN_FILENAME),
            PathBuf::from,
        )
    }

    /// Resolve the effective append-only backup ledger file path.
    #[must_use]
    pub fn resolve_ledger_file(&self) -> PathBuf {
        self.ledger_file.as_deref().map_or_else(
            || default_app_data_dir().join(DEFAULT_LEDGER_FILENAME),
            PathBuf::from,
        )
    }

    /// Validate that `path` is an existing non-symlink directory (and not a drive/volume root),
    /// normalize it, and append it to `read_dirs` if not already present.
    ///
    /// Deduplication is case-insensitive on Windows. Returns `Ok(true)` when newly added or
    /// `Ok(false)` when an equivalent directory was already configured.
    ///
    /// # Errors
    /// Returns an error if `path` does not exist, is not a directory, is a symlink/reparse point,
    /// or is a filesystem root.
    pub fn add_read_dir(&mut self, path: &Path) -> eyre::Result<bool> {
        let root = MobileShareRoot::open("share".to_owned(), None, path, false)?;
        let normalized = display_canonical_path(root.path());
        let candidate_key = normalized_path_key(&normalized);

        let already_present = self.read_dirs.iter().any(|existing| {
            normalized_path_key(existing) == candidate_key
                || canonical_key_if_exists(Path::new(existing)).as_deref()
                    == Some(candidate_key.as_str())
        });
        if already_present {
            return Ok(false);
        }
        self.read_dirs.push(normalized);
        Ok(true)
    }

    /// Remove any configured read-only share matching `path` (case-insensitively on Windows).
    ///
    /// Matches both the raw path text (so directories deleted after configuration can still be
    /// removed) and the canonical path when `path` exists on disk. Returns `true` if removed.
    pub fn remove_read_dir(&mut self, path: &Path) -> bool {
        let raw_key = normalized_path_key(&path.display().to_string());
        let canonical_key = canonical_key_if_exists(path);

        let before = self.read_dirs.len();
        self.read_dirs.retain(|existing| {
            let existing_raw = normalized_path_key(existing);
            if existing_raw == raw_key {
                return false;
            }
            if let Some(ref target_canon) = canonical_key {
                if existing_raw == *target_canon {
                    return false;
                }
                if canonical_key_if_exists(Path::new(existing)).as_deref()
                    == Some(target_canon.as_str())
                {
                    return false;
                }
            }
            true
        });
        self.read_dirs.len() < before
    }

    /// Remove all configured read-only share directories, returning the count removed.
    pub fn clear_read_dirs(&mut self) -> usize {
        let count = self.read_dirs.len();
        self.read_dirs.clear();
        count
    }

    /// Combine saved `read_dirs` (when `include_saved` is `true`) with ad-hoc CLI `--read-dir`
    /// paths, deduplicating case-insensitively on Windows while preserving order.
    #[must_use]
    pub fn merge_read_dirs(&self, extra_read_dirs: &[String], include_saved: bool) -> Vec<String> {
        let mut merged = Vec::new();
        let mut seen = HashSet::new();

        let saved_iter = if include_saved {
            self.read_dirs.as_slice()
        } else {
            &[]
        };

        for raw in saved_iter.iter().chain(extra_read_dirs.iter()) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let key = canonical_key_if_exists(Path::new(trimmed))
                .unwrap_or_else(|| normalized_path_key(trimmed));
            if seen.insert(key) {
                merged.push(trimmed.to_owned());
            }
        }
        merged
    }

    /// Merge CLI overrides over this saved profile and defaults, auto-creating default/saved
    /// inbox directories and missing bearer token files, and return the validated
    /// [`MobileServerConfig`] together with the effective optional Tailscale HTTPS origin.
    ///
    /// # Errors
    /// Returns an error if any override or saved value is invalid, directory/token preparation
    /// fails, or any configured root cannot be opened.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit override parameters avoid introducing a convenience-only Options parameter bag"
    )]
    pub fn build_mobile_server_config(
        &self,
        inbox_dir_override: Option<&str>,
        extra_read_dirs: &[String],
        include_saved_shares: bool,
        token_file_override: Option<&str>,
        port_override: Option<u16>,
        max_upload_mib_override: Option<u64>,
        title_override: Option<String>,
        ledger_file_override: Option<&str>,
        tailscale_origin_override: Option<&str>,
    ) -> eyre::Result<(MobileServerConfig, Option<String>)> {
        let effective_origin = match tailscale_origin_override {
            Some(raw) => {
                let Some(valid) = normalize_tailscale_https_origin(raw) else {
                    bail!(
                        "invalid --tailscale-origin `{raw}`: expected `https://<host>.<tailnet>.ts.net[:port]`"
                    );
                };
                Some(valid)
            }
            None => self.tailscale_origin.clone(),
        };

        let port = port_override.unwrap_or(self.port);
        let max_upload_mib = max_upload_mib_override.unwrap_or(self.max_upload_mib);
        let title = title_override.or_else(|| self.title.clone());

        let inbox_path = inbox_dir_override.map_or_else(|| self.resolve_inbox_dir(), PathBuf::from);
        if inbox_dir_override.is_none() {
            ensure_directory_exists_when_missing(&inbox_path, "inbox directory")?;
        }

        let token_path =
            token_file_override.map_or_else(|| self.resolve_token_file(), PathBuf::from);
        if !token_path.exists() {
            MobileServerConfig::ensure_token_file(&token_path)?;
        }

        let ledger_path =
            ledger_file_override.map_or_else(|| self.resolve_ledger_file(), PathBuf::from);

        let merged_read_dirs = self.merge_read_dirs(extra_read_dirs, include_saved_shares);

        let config = MobileServerConfig::load(
            &inbox_path,
            &merged_read_dirs,
            &token_path,
            port,
            max_upload_mib,
            title,
            Some(&ledger_path),
        )?;
        Ok((config, effective_origin))
    }

    /// Resolve the Tailscale HTTPS origin and build `teamy-mover:v1 <origin> <token>` from this
    /// profile plus optional overrides, using `probe_origin` only when no explicit or saved
    /// Tailscale origin is present.
    ///
    /// # Errors
    /// Returns an error if overrides are invalid, the token file cannot be created or validated,
    /// or no Tailscale HTTPS origin is configured or detected.
    pub fn resolve_connection_string_with_probe<F>(
        &self,
        tailscale_origin_override: Option<&str>,
        port_override: Option<u16>,
        token_file_override: Option<&str>,
        probe_origin: F,
    ) -> eyre::Result<(String, String)>
    where
        F: FnOnce(u16) -> Option<String>,
    {
        let explicit_origin = match tailscale_origin_override {
            Some(raw) => {
                let Some(valid) = normalize_tailscale_https_origin(raw) else {
                    bail!(
                        "invalid --tailscale-origin `{raw}`: expected `https://<host>.<tailnet>.ts.net[:port]`"
                    );
                };
                Some(valid)
            }
            None => None,
        };

        let effective_port = port_override.unwrap_or(self.port);
        ensure!(effective_port != 0, "port must be between 1 and 65535");

        let token_path =
            token_file_override.map_or_else(|| self.resolve_token_file(), PathBuf::from);
        MobileServerConfig::ensure_token_file(&token_path)?;

        let origin = explicit_origin
            .or_else(|| {
                self.tailscale_origin
                    .as_deref()
                    .and_then(normalize_tailscale_https_origin)
            })
            .or_else(|| {
                probe_origin(effective_port)
                    .as_deref()
                    .and_then(normalize_tailscale_https_origin)
            })
            .ok_or_else(|| {
                eyre::eyre!(
                    "no Tailscale HTTPS origin is configured or detected for loopback port {effective_port}.\n\
                     Expose the server with:\n  tailscale serve --bg --https=8444 http://127.0.0.1:{effective_port}\n\
                     Or pass `--tailscale-origin https://<host>.<tailnet>.ts.net:8444` \
                     (or save it with `teamy-mover config set --tailscale-origin https://<host>.<tailnet>.ts.net:8444`)."
                )
            })?;

        let connection_string =
            MobileServerConfig::connection_string_for_token_file(&token_path, &origin)?;
        Ok((origin, connection_string))
    }

    /// Normalize and validate all fields of this profile.
    ///
    /// # Errors
    /// Returns an error if the schema version, port, upload limit, title, paths, or Tailscale
    /// origin fail validation.
    pub fn normalize_and_validate(&mut self) -> eyre::Result<()> {
        ensure!(
            self.version == SERVE_PROFILE_SCHEMA_VERSION,
            "unsupported serve config schema version {} (expected {SERVE_PROFILE_SCHEMA_VERSION})",
            self.version
        );
        ensure!(self.port != 0, "port must be between 1 and 65535");
        ensure!(
            (1..=16_384).contains(&self.max_upload_mib),
            "max-upload-mib must be between 1 and 16384"
        );
        if let Some(ref mut inbox) = self.inbox_dir {
            *inbox = inbox.trim().to_owned();
            ensure!(!inbox.is_empty(), "inbox_dir must not be empty");
        }
        if let Some(ref mut token) = self.token_file {
            *token = token.trim().to_owned();
            ensure!(!token.is_empty(), "token_file must not be empty");
        }
        if let Some(ref mut ledger) = self.ledger_file {
            *ledger = ledger.trim().to_owned();
            ensure!(!ledger.is_empty(), "ledger_file must not be empty");
        }
        if let Some(ref mut title) = self.title {
            *title = title.trim().to_owned();
            ensure!(
                !title.is_empty() && title.len() <= 128 && !title.chars().any(char::is_control),
                "title must be 1..=128 printable characters"
            );
        }
        if let Some(ref mut origin) = self.tailscale_origin {
            let Some(normalized) = normalize_tailscale_https_origin(origin) else {
                bail!(
                    "invalid tailscale_origin `{origin}`: expected `https://<host>.<tailnet>.ts.net[:port]`"
                );
            };
            *origin = normalized;
        }
        let mut seen = HashSet::new();
        let mut deduped = Vec::with_capacity(self.read_dirs.len());
        for dir in &self.read_dirs {
            let trimmed = dir.trim();
            ensure!(
                !trimmed.is_empty(),
                "read_dirs must not contain empty paths"
            );
            let key = normalized_path_key(trimmed);
            if seen.insert(key) {
                deduped.push(trimmed.to_owned());
            }
        }
        self.read_dirs = deduped;
        Ok(())
    }
}

fn canonical_key_if_exists(path: &Path) -> Option<String> {
    let canonical = fs::canonicalize(path).ok()?;
    Some(normalized_path_key(&display_canonical_path(&canonical)))
}

fn ensure_directory_exists_when_missing(path: &Path, label: &str) -> eyre::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => fs::create_dir_all(path)
            .with_context(|| format!("could not create {label} '{}'", path.display())),
        Err(error) => {
            Err(error).with_context(|| format!("could not inspect {label} '{}'", path.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile_serve::ServeConfigReport;
    use tempfile::TempDir;

    #[test]
    fn default_paths_match_unified_app_data_dir_layout() {
        let profile = ServeProfileConfig::default();
        let app_dir = default_app_data_dir();
        assert_eq!(profile.version, 1);
        assert_eq!(profile.port, 7356);
        assert_eq!(profile.max_upload_mib, 2048);
        assert_eq!(
            ServeProfileConfig::default_path(),
            app_dir.join("serve-config.json")
        );
        assert_eq!(profile.resolve_inbox_dir(), app_dir.join("inbox"));
        assert_eq!(
            profile.resolve_token_file(),
            app_dir.join("mobile-serve-token.txt")
        );
        assert_eq!(
            profile.resolve_ledger_file(),
            app_dir.join("backup-ledger.ndjson")
        );
    }

    #[test]
    fn round_trips_config_and_deduplicates_read_dirs() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let config_path = tmp.path().join("serve-config.json");
        let share_a = tmp.path().join("Photos");
        let share_b = tmp.path().join("Docs");
        let file_not_dir = tmp.path().join("note.txt");
        fs::create_dir_all(&share_a)?;
        fs::create_dir_all(&share_b)?;
        fs::write(&file_not_dir, b"hello")?;

        assert_eq!(ServeProfileConfig::load_optional(&config_path)?, None);

        let mut profile = ServeProfileConfig::load_or_default(&config_path)?;
        profile.port = 7400;
        profile.max_upload_mib = 512;
        profile.title = Some("Lab Workstation".to_owned());
        profile.tailscale_origin = Some("https://Peer.Example.ts.net:8444/".to_owned());

        assert!(profile.add_read_dir(&share_a)?);
        // Adding the exact same directory again is deduplicated.
        assert!(!profile.add_read_dir(&share_a)?);
        if cfg!(windows) {
            let alternate_case = PathBuf::from(share_a.display().to_string().to_uppercase());
            assert!(!profile.add_read_dir(&alternate_case)?);
        }
        assert!(profile.add_read_dir(&share_b)?);

        // Rejects non-existent paths and regular files.
        let _ = profile
            .add_read_dir(&tmp.path().join("missing"))
            .unwrap_err();
        let _ = profile.add_read_dir(&file_not_dir).unwrap_err();

        profile.save(&config_path)?;

        let loaded = ServeProfileConfig::load_optional(&config_path)?.expect("saved config");
        assert_eq!(loaded.port, 7400);
        assert_eq!(loaded.max_upload_mib, 512);
        assert_eq!(loaded.title.as_deref(), Some("Lab Workstation"));
        assert_eq!(
            loaded.tailscale_origin.as_deref(),
            Some("https://peer.example.ts.net:8444")
        );
        assert_eq!(loaded.read_dirs.len(), 2);

        let mut updated = loaded;
        assert!(updated.remove_read_dir(&share_a));
        assert!(!updated.remove_read_dir(&share_a));
        assert_eq!(updated.read_dirs.len(), 1);
        assert_eq!(updated.clear_read_dirs(), 1);
        assert_eq!(updated.read_dirs, Vec::<String>::new());
        Ok(())
    }

    #[test]
    fn rejects_invalid_profile_values() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let config_path = tmp.path().join("serve-config.json");

        let bad_origin = ServeProfileConfig {
            tailscale_origin: Some("http://peer.example.ts.net:8444".to_owned()),
            ..ServeProfileConfig::default()
        };
        let _ = bad_origin.save(&config_path).unwrap_err();

        let zero_port = ServeProfileConfig {
            port: 0,
            ..ServeProfileConfig::default()
        };
        let _ = zero_port.save(&config_path).unwrap_err();

        let zero_upload = ServeProfileConfig {
            max_upload_mib: 0,
            ..ServeProfileConfig::default()
        };
        let _ = zero_upload.save(&config_path).unwrap_err();

        fs::write(
            &config_path,
            r#"{"version":99,"port":7356,"max_upload_mib":2048}"#,
        )?;
        let _ = ServeProfileConfig::load_optional(&config_path).unwrap_err();
        Ok(())
    }

    #[test]
    fn report_redacts_token_and_connection_string_resolves_precedence() -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let config_path = tmp.path().join("serve-config.json");
        let inbox = tmp.path().join("inbox");
        let token_file = tmp.path().join("mobile-serve-token.txt");
        let ledger_file = tmp.path().join("backup-ledger.ndjson");

        let profile = ServeProfileConfig {
            inbox_dir: Some(inbox.display().to_string()),
            token_file: Some(token_file.display().to_string()),
            ledger_file: Some(ledger_file.display().to_string()),
            tailscale_origin: Some("https://saved.example.ts.net:8444".to_owned()),
            ..ServeProfileConfig::default()
        };
        profile.save(&config_path)?;
        MobileServerConfig::ensure_token_file(&token_file)?;
        let raw_token = fs::read_to_string(&token_file)?;

        let report = ServeConfigReport::from_profile(&config_path, true, &profile);
        assert!(report.token_exists);
        let serialized_report = facet_json::to_string_pretty(&report)?;
        assert!(
            !serialized_report.contains(&raw_token),
            "config report must never contain raw bearer token text"
        );

        // Explicit override beats saved origin.
        let (origin, conn) = profile.resolve_connection_string_with_probe(
            Some("https://override.example.ts.net:9444/"),
            None,
            None,
            |_| panic!("probe should not be called when explicit origin is given"),
        )?;
        assert_eq!(origin, "https://override.example.ts.net:9444");
        assert_eq!(
            conn,
            format!("teamy-mover:v1 https://override.example.ts.net:9444 {raw_token}")
        );

        // Saved origin beats live probe.
        let (origin, conn) =
            profile.resolve_connection_string_with_probe(None, None, None, |_| {
                panic!("probe should not be called when saved origin is present")
            })?;
        assert_eq!(origin, "https://saved.example.ts.net:8444");
        assert_eq!(
            conn,
            format!("teamy-mover:v1 https://saved.example.ts.net:8444 {raw_token}")
        );

        // Without saved origin, falls back to probe, and returns actionable error when absent.
        let no_origin_profile = ServeProfileConfig {
            tailscale_origin: None,
            ..profile
        };
        let (probed_origin, probed_conn) = no_origin_profile.resolve_connection_string_with_probe(
            None,
            Some(7450),
            None,
            |port| {
                assert_eq!(port, 7450);
                Some("https://probed.example.ts.net:8444".to_owned())
            },
        )?;
        assert_eq!(probed_origin, "https://probed.example.ts.net:8444");
        assert_eq!(
            probed_conn,
            format!("teamy-mover:v1 https://probed.example.ts.net:8444 {raw_token}")
        );

        let err = no_origin_profile
            .resolve_connection_string_with_probe(None, Some(7450), None, |_| None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("tailscale serve --bg --https=8444 http://127.0.0.1:7450"));
        assert!(err.contains("--tailscale-origin"));
        Ok(())
    }

    #[test]
    fn builds_runtime_config_with_saved_shares_overrides_and_auto_created_inbox_and_token()
    -> eyre::Result<()> {
        let tmp = TempDir::new()?;
        let saved_inbox = tmp.path().join("saved-inbox");
        let saved_token = tmp.path().join("saved-token.txt");
        let saved_ledger = tmp.path().join("saved-ledger.ndjson");
        let saved_share = tmp.path().join("SavedShare");
        let extra_share = tmp.path().join("ExtraShare");
        fs::create_dir_all(&saved_share)?;
        fs::create_dir_all(&extra_share)?;

        let mut profile = ServeProfileConfig {
            inbox_dir: Some(saved_inbox.display().to_string()),
            token_file: Some(saved_token.display().to_string()),
            ledger_file: Some(saved_ledger.display().to_string()),
            port: 7401,
            max_upload_mib: 1024,
            title: Some("Saved Desktop".to_owned()),
            tailscale_origin: Some("https://saved.example.ts.net:8444".to_owned()),
            ..ServeProfileConfig::default()
        };
        profile.add_read_dir(&saved_share)?;

        // Saved inbox & token are auto-created, and CLI extra share merges with saved share (deduped).
        let (cfg, origin) = profile.build_mobile_server_config(
            None,
            &[
                saved_share.display().to_string(),
                extra_share.display().to_string(),
            ],
            true,
            None,
            None,
            None,
            None,
            None,
            None,
        )?;
        assert!(saved_inbox.is_dir());
        assert!(saved_token.is_file());
        assert_eq!(cfg.port(), 7401);
        assert_eq!(cfg.max_upload_bytes(), 1024 * 1024 * 1024);
        assert_eq!(cfg.title(), "Saved Desktop");
        assert_eq!(cfg.ledger_path(), saved_ledger.as_path());
        assert_eq!(cfg.roots().len(), 3); // inbox + saved_share + extra_share (deduplicated)
        assert_eq!(origin.as_deref(), Some("https://saved.example.ts.net:8444"));

        // `--no-saved-shares` suppresses saved shares while keeping CLI `--read-dir` overrides.
        let (cfg_no_saved, _) = profile.build_mobile_server_config(
            None,
            &[extra_share.display().to_string()],
            false,
            None,
            Some(7499),
            Some(128),
            Some("CLI Override".to_owned()),
            None,
            Some("https://cli.example.ts.net:8444"),
        )?;
        assert_eq!(cfg_no_saved.port(), 7499);
        assert_eq!(cfg_no_saved.max_upload_bytes(), 128 * 1024 * 1024);
        assert_eq!(cfg_no_saved.title(), "CLI Override");
        assert_eq!(cfg_no_saved.roots().len(), 2); // inbox + extra_share only
        Ok(())
    }
}
