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
