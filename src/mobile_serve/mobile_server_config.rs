use super::MobileShareRoot;
use eyre::Context;
use eyre::ensure;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::path::PathBuf;

const MAX_TOKEN_FILE_BYTES: u64 = 128;
const DEFAULT_LEDGER_FILENAME: &str = ".teamy-mover-backup-ledger.ndjson";

/// Validated runtime configuration for `teamy-mover serve`.
#[derive(Clone)]
pub struct MobileServerConfig {
    title: String,
    port: u16,
    max_upload_bytes: u64,
    token: [u8; 64],
    roots: Vec<MobileShareRoot>,
    ledger_path: PathBuf,
}

impl std::fmt::Debug for MobileServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileServerConfig")
            .field("title", &self.title)
            .field("port", &self.port)
            .field("max_upload_bytes", &self.max_upload_bytes)
            .field("token", &"<redacted>")
            .field("roots", &self.roots)
            .field("ledger_path", &self.ledger_path)
            .finish()
    }
}

impl MobileServerConfig {
    /// Load and validate the bearer token file, inbox root, optional read-only roots, limits, and ledger path.
    ///
    /// # Errors
    /// Returns an error if the token file is invalid, any root is invalid, or limits are zero.
    pub fn load(
        inbox_dir: &Path,
        read_dirs: &[String],
        token_file: &Path,
        port: u16,
        max_upload_mib: u64,
        title: Option<String>,
        ledger_file: Option<&Path>,
    ) -> eyre::Result<Self> {
        ensure!(port != 0, "port must be between 1 and 65535");
        ensure!(
            (1..=16_384).contains(&max_upload_mib),
            "max-upload-mib must be between 1 and 16384"
        );
        let max_upload_bytes = max_upload_mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| eyre::eyre!("max upload size overflow"))?;

        let token = load_bearer_token(token_file)?;
        let title = title
            .unwrap_or_else(|| "Teamy Mover Desktop".to_owned())
            .trim()
            .to_owned();
        ensure!(
            !title.is_empty() && title.len() <= 128 && !title.chars().any(char::is_control),
            "title must be 1..=128 printable characters"
        );

        let mut roots = Vec::with_capacity(1 + read_dirs.len());
        roots.push(MobileShareRoot::open(
            "inbox".to_owned(),
            None,
            inbox_dir,
            true,
        )?);
        for (idx, raw_dir) in read_dirs.iter().enumerate() {
            let root = MobileShareRoot::open(
                format!("share-{}", idx + 1),
                None,
                Path::new(raw_dir),
                false,
            )?;
            roots.push(root);
        }

        let ledger_path = ledger_file.map_or_else(
            || roots[0].path().join(DEFAULT_LEDGER_FILENAME),
            Path::to_path_buf,
        );

        Ok(Self {
            title,
            port,
            max_upload_bytes,
            token,
            roots,
            ledger_path,
        })
    }

    /// Construct directly in tests without touching a token file on disk.
    ///
    /// # Errors
    /// Returns an error if the token is not 64 ASCII hex bytes or the roots slice is empty.
    pub fn new_for_test(
        title: String,
        port: u16,
        max_upload_bytes: u64,
        token: [u8; 64],
        roots: Vec<MobileShareRoot>,
    ) -> eyre::Result<Self> {
        ensure!(
            !roots.is_empty() && roots[0].is_writable(),
            "first root must be a writable inbox"
        );
        let ledger_path = roots[0].path().join(DEFAULT_LEDGER_FILENAME);
        Ok(Self {
            title,
            port,
            max_upload_bytes,
            token,
            roots,
            ledger_path,
        })
    }

    /// Override the backup ledger file path (primarily for tests or custom deployment paths).
    #[must_use]
    pub fn with_ledger_path(mut self, ledger_path: PathBuf) -> Self {
        self.ledger_path = ledger_path;
        self
    }

    /// Path to the append-only backup ledger NDJSON file.
    #[must_use]
    pub fn ledger_path(&self) -> &Path {
        &self.ledger_path
    }

    /// Desktop display title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Loopback TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Maximum single-file upload size in bytes.
    #[must_use]
    pub const fn max_upload_bytes(&self) -> u64 {
        self.max_upload_bytes
    }

    /// All configured roots (`inbox` first).
    #[must_use]
    pub fn roots(&self) -> &[MobileShareRoot] {
        &self.roots
    }

    /// Writable inbox root.
    #[must_use]
    pub fn inbox(&self) -> &MobileShareRoot {
        &self.roots[0]
    }

    /// Look up a configured root by its stable ID.
    #[must_use]
    pub fn find_root(&self, id: &str) -> Option<&MobileShareRoot> {
        self.roots.iter().find(|root| root.id() == id)
    }

    /// Constant-time check against a raw `Authorization` header value (`Bearer <64-hex>`).
    #[must_use]
    pub fn authorize_bearer(&self, candidate_token: &[u8]) -> bool {
        constant_time_eq_64(&self.token, candidate_token)
    }

    /// Format a one-line Android connection string (`teamy-mover:v1 <https-origin> <64-hex>`)
    /// when the user explicitly clicks Copy Connection String in the desktop UI.
    ///
    /// Returns `None` if `https_origin` is not a clean `https://*.ts.net[:port]` origin.
    #[must_use]
    pub fn connection_string(&self, https_origin: &str) -> Option<String> {
        let normalized = normalize_tailscale_https_origin(https_origin)?;
        let token_str = std::str::from_utf8(&self.token).ok()?;
        Some(format!("teamy-mover:v1 {normalized} {token_str}"))
    }

    /// Format a one-line Android connection string (`teamy-mover:v1 <https-origin> <64-hex>`)
    /// directly from a validated bearer token file and Tailscale HTTPS origin.
    ///
    /// # Errors
    /// Returns an error if `https_origin` is invalid or the bearer token file is unreadable/invalid.
    pub fn connection_string_for_token_file(
        token_file: &Path,
        https_origin: &str,
    ) -> eyre::Result<String> {
        let Some(normalized) = normalize_tailscale_https_origin(https_origin) else {
            return Err(eyre::eyre!(
                "invalid Tailscale HTTPS origin `{https_origin}`: expected `https://<host>.<tailnet>.ts.net[:port]`"
            ));
        };
        let token = load_bearer_token(token_file)?;
        let token_str = std::str::from_utf8(&token)
            .wrap_err("validated ASCII hex bearer token must be valid UTF-8")?;
        Ok(format!("teamy-mover:v1 {normalized} {token_str}"))
    }

    /// Validate that `path` contains a well-formed 64-character hexadecimal bearer token without
    /// returning or exposing the secret token bytes.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or does not contain 64 ASCII hex characters.
    pub fn validate_token_file(path: &Path) -> eyre::Result<()> {
        let _ = load_bearer_token(path)?;
        Ok(())
    }

    /// Ensure a private 64-hex bearer token file exists at `path`, creating one with OS CSPRNG
    /// entropy if absent.
    ///
    /// # Errors
    /// Returns an error if directories cannot be created, random generation fails, or the
    /// existing file is unreadable/invalid.
    pub fn ensure_token_file(path: &Path) -> eyre::Result<()> {
        if path.exists() {
            let _ = load_bearer_token(path)?;
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "could not create parent directory for bearer token file {}",
                    parent.display()
                )
            })?;
        }
        let mut entropy = [0_u8; 32];
        getrandom::fill(&mut entropy)
            .map_err(|err| eyre::eyre!("could not generate random bearer token: {err}"))?;
        let mut hex = String::with_capacity(64);
        for byte in entropy {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, hex.as_bytes()))
            .with_context(|| format!("could not write bearer token file {}", path.display()))?;
        Ok(())
    }
}

/// Validate and normalize a Tailscale HTTPS origin (`https://<host>.ts.net[:port]`).
#[must_use]
pub fn normalize_tailscale_https_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("https://")?;
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.chars().any(char::is_whitespace)
    {
        return None;
    }
    let (host, port_part) = match rest.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().ok()?;
            if port == 0 {
                return None;
            }
            (h, Some(port))
        }
        None => (rest, None),
    };
    let lower_host = host.to_ascii_lowercase();
    if !lower_host.ends_with(".ts.net")
        || lower_host.len() <= ".ts.net".len()
        || !lower_host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    match port_part {
        Some(port) => Some(format!("https://{lower_host}:{port}")),
        None => Some(format!("https://{lower_host}")),
    }
}

fn load_bearer_token(path: &Path) -> eyre::Result<[u8; 64]> {
    let mut raw = Vec::with_capacity(67);
    fs::File::open(path)
        .wrap_err_with(|| format!("could not open bearer token file {}", path.display()))?
        .take(MAX_TOKEN_FILE_BYTES)
        .read_to_end(&mut raw)
        .wrap_err("could not read bearer token file")?;
    let trimmed = std::str::from_utf8(&raw)
        .wrap_err("bearer token file must be valid UTF-8")?
        .trim();
    ensure!(
        trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "bearer token file must contain exactly 64 hexadecimal characters"
    );
    let mut out = [0_u8; 64];
    for (slot, byte) in out.iter_mut().zip(trimmed.bytes()) {
        *slot = byte.to_ascii_lowercase();
    }
    Ok(out)
}

fn constant_time_eq_64(expected: &[u8; 64], candidate: &[u8]) -> bool {
    if candidate.len() != expected.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (lhs, rhs) in expected.iter().zip(candidate.iter()) {
        diff |= lhs ^ rhs.to_ascii_lowercase();
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn normalizes_tailscale_origins_and_formats_connection_string() -> eyre::Result<()> {
        assert_eq!(
            normalize_tailscale_https_origin("https://Desktop.Tailnet.ts.net:8444/").as_deref(),
            Some("https://desktop.tailnet.ts.net:8444")
        );
        assert_eq!(
            normalize_tailscale_https_origin("https://peer.tailnet.ts.net").as_deref(),
            Some("https://peer.tailnet.ts.net")
        );
        assert_eq!(
            normalize_tailscale_https_origin("http://peer.tailnet.ts.net:8444"),
            None
        );
        assert_eq!(
            normalize_tailscale_https_origin("https://example.com:8444"),
            None
        );
        assert_eq!(
            normalize_tailscale_https_origin("https://peer.tailnet.ts.net/extra"),
            None
        );

        let tmp = TempDir::new()?;
        let inbox = tmp.path().join("inbox");
        fs::create_dir_all(&inbox)?;
        let token_path = tmp.path().join("clipboard.token");
        MobileServerConfig::ensure_token_file(&token_path)?;
        let first_token = fs::read_to_string(&token_path)?;
        assert_eq!(first_token.len(), 64);
        assert!(first_token.bytes().all(|b| b.is_ascii_hexdigit()));

        // Calling ensure_token_file again preserves the existing valid token.
        MobileServerConfig::ensure_token_file(&token_path)?;
        assert_eq!(fs::read_to_string(&token_path)?, first_token);

        let cfg = MobileServerConfig::load(&inbox, &[], &token_path, 7356, 64, None, None)?;
        let conn = cfg
            .connection_string("https://desktop.tailnet.ts.net:8444")
            .unwrap();
        assert_eq!(
            conn,
            format!("teamy-mover:v1 https://desktop.tailnet.ts.net:8444 {first_token}")
        );
        assert_eq!(cfg.connection_string("https://example.com"), None);
        Ok(())
    }
}
