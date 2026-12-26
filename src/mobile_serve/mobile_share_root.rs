use super::MobileRootInfo;
use eyre::Context;
use eyre::ensure;
use std::fs;
use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// An explicitly configured, canonicalized desktop directory exposed over loopback HTTP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MobileShareRoot {
    id: String,
    label: String,
    canonical_path: PathBuf,
    writable: bool,
}

impl MobileShareRoot {
    /// Validate and open an existing non-symlink directory as a share root.
    ///
    /// # Errors
    /// Returns an error if the path does not exist, is a symlink/reparse point, is a filesystem
    /// root, or is not a directory.
    pub fn open(
        id: String,
        label: Option<String>,
        raw_path: &Path,
        writable: bool,
    ) -> eyre::Result<Self> {
        ensure!(
            !id.is_empty() && id.len() <= 32,
            "share root id must be 1..=32 bytes"
        );
        let sym_meta = fs::symlink_metadata(raw_path)
            .wrap_err_with(|| format!("share root does not exist: {}", raw_path.display()))?;
        ensure!(
            !is_symlink_or_reparse(&sym_meta),
            "share root must not be a symlink or reparse point: {}",
            raw_path.display()
        );
        ensure!(
            sym_meta.is_dir(),
            "share root must be a directory: {}",
            raw_path.display()
        );
        let canonical_path = fs::canonicalize(raw_path).wrap_err_with(|| {
            format!("failed to canonicalize share root {}", raw_path.display())
        })?;
        ensure!(
            canonical_path.parent().is_some(),
            "refusing filesystem drive or volume root as share root: {}",
            canonical_path.display()
        );
        let resolved_label = match label {
            Some(custom) if !custom.trim().is_empty() => custom.trim().to_owned(),
            _ => canonical_path
                .file_name()
                .map_or_else(|| id.clone(), |name| name.to_string_lossy().into_owned()),
        };
        Ok(Self {
            id,
            label: resolved_label,
            canonical_path,
            writable,
        })
    }

    /// Root identifier (`inbox`, `share-1`, ...).
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Human-readable label shown in the client.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Canonical filesystem path of this root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.canonical_path
    }

    /// Whether uploads are allowed into this root.
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        self.writable
    }

    /// Wire representation for `GET /v1/info`.
    #[must_use]
    pub fn info(&self) -> MobileRootInfo {
        MobileRootInfo {
            id: self.id.clone(),
            label: self.label.clone(),
            writable: self.writable,
        }
    }

    /// Resolve a client-supplied forward-slash relative path strictly within this root.
    ///
    /// Rejects traversal (`..`), absolute paths, backslashes, control characters, NUL bytes,
    /// symlinks/reparse points along any component, and canonical containment escapes.
    ///
    /// # Errors
    /// Returns an error if the relative path is syntactically invalid, escapes the root, or
    /// traverses a symlink or reparse point.
    pub fn resolve_relative(&self, relative: &str) -> eyre::Result<(String, PathBuf)> {
        ensure!(
            !relative.contains('\\') && !relative.contains('\0'),
            "path must use forward slashes without NUL bytes"
        );
        ensure!(
            !relative.chars().any(char::is_control),
            "path must not contain control characters"
        );
        let trimmed = relative.trim_matches('/');
        if trimmed.is_empty() {
            return Ok((String::new(), self.canonical_path.clone()));
        }

        let mut normalized_parts = Vec::new();
        let mut cursor = self.canonical_path.clone();
        for segment in trimmed.split('/') {
            ensure!(
                !segment.is_empty() && segment != "." && segment != "..",
                "invalid path segment"
            );
            ensure!(segment.len() <= 255, "path segment exceeds 255 bytes");
            ensure!(
                !segment.contains(':'),
                "path segment must not contain colons or alternate streams"
            );
            let mut comps = Path::new(segment).components();
            match (comps.next(), comps.next()) {
                (Some(Component::Normal(_)), None) => {}
                _ => {
                    return Err(eyre::eyre!(
                        "path segment must be a single normal component"
                    ));
                }
            }
            cursor.push(segment);
            let meta = fs::symlink_metadata(&cursor)
                .wrap_err_with(|| format!("path does not exist: {segment}"))?;
            ensure!(
                !is_symlink_or_reparse(&meta),
                "refusing symlink or reparse point: {segment}"
            );
            normalized_parts.push(segment);
        }

        let canonical = fs::canonicalize(&cursor)
            .wrap_err("failed canonicalizing resolved path inside share root")?;
        ensure!(
            canonical.starts_with(&self.canonical_path),
            "resolved path escaped configured share root"
        );
        Ok((normalized_parts.join("/"), canonical))
    }
}

/// Validate a single client-supplied upload filename (no directory separators, traversal,
/// control characters, trailing dots/spaces, or Windows reserved device names).
///
/// # Errors
/// Returns an error if the filename is invalid or unsafe on Windows/POSIX filesystems.
pub fn validate_upload_filename(raw: &str) -> eyre::Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "upload filename must not be empty");
    ensure!(
        trimmed.len() <= 200,
        "upload filename must be at most 200 bytes"
    );
    ensure!(
        trimmed != "." && trimmed != "..",
        "upload filename must not be '.' or '..'"
    );
    ensure!(
        !trimmed.starts_with(".teamy-mover-upload-")
            && !trimmed.starts_with(".teamy-mover-backup-"),
        "upload filename uses reserved internal prefix"
    );
    ensure!(
        !trimmed.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        }),
        "upload filename contains invalid path characters"
    );
    ensure!(
        !trimmed.ends_with('.'),
        "upload filename must not end with a dot"
    );
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    ensure!(
        !WINDOWS_RESERVED_STEMS.contains(&stem.as_str()),
        "upload filename uses a reserved Windows device name"
    );
    Ok(trimmed.to_owned())
}

/// Returns `true` when `metadata` represents a symlink or a Windows reparse point.
#[must_use]
pub fn is_symlink_or_reparse(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}
