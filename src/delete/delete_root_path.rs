use super::permanent_delete_path::PermanentDeletePath;
use super::recycle_path::RecyclePath;
use crate::reconcile::RelativePath;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;

/// Validated root directory planned for deletion (recycle-bin or permanent).
///
/// Intentionally does NOT implement `From<OraclePath>` so read-only reconcile oracles
/// cannot be implicitly converted into deletable targets.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(proxy = String)]
pub struct DeleteRootPath(PathBuf);

impl TryFrom<String> for DeleteRootPath {
    type Error = std::convert::Infallible;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Ok(Self(PathBuf::from(value)))
    }
}

impl TryFrom<&DeleteRootPath> for String {
    type Error = std::convert::Infallible;

    fn try_from(value: &DeleteRootPath) -> std::result::Result<Self, Self::Error> {
        Ok(value.0.to_string_lossy().into_owned())
    }
}

impl Deref for DeleteRootPath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for DeleteRootPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl DeleteRootPath {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self(path.to_path_buf())
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Canonicalize this root and reject catastrophic high-blast-radius targets
    /// (drive roots, `%USERPROFILE%`, `C:\Windows`, etc.).
    ///
    /// # Errors
    /// Returns an error if the directory does not exist, is not a directory, cannot be
    /// canonicalized, or points to a protected system/profile root.
    pub fn canonicalize_and_validate(&self) -> Result<Self> {
        if !self.0.is_dir() {
            bail!(
                "delete root '{}' does not exist or is not a directory",
                self.0.display()
            );
        }
        let canonical = self.0.canonicalize().with_context(|| {
            format!("failed to canonicalize delete root '{}'", self.0.display())
        })?;
        validate_not_protected_root(&canonical)?;
        Ok(Self(canonical))
    }

    /// Mint a `RecyclePath` capability for `relative` beneath this delete root.
    #[must_use]
    pub fn join_recycle(&self, relative: &RelativePath) -> RecyclePath {
        RecyclePath::from_root_join(self.0.join(relative.as_str()))
    }

    /// Mint a `PermanentDeletePath` capability for `relative` beneath this delete root.
    #[must_use]
    pub fn join_permanent(&self, relative: &RelativePath) -> PermanentDeletePath {
        PermanentDeletePath::from_root_join(self.0.join(relative.as_str()))
    }
}

fn normalize_for_guard(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn validate_not_protected_root(canonical: &Path) -> Result<()> {
    // Reject filesystem roots (e.g. `C:\` or `/`).
    if canonical.parent().is_none() {
        bail!(
            "refusing to plan deletion of filesystem root '{}'",
            canonical.display()
        );
    }
    let norm = normalize_for_guard(canonical);

    // Reject Windows drive roots even if canonicalization produced `\\?\C:\`.
    if norm.len() == 2 && norm.as_bytes()[1] == b':' {
        bail!(
            "refusing to plan deletion of drive root '{}'",
            canonical.display()
        );
    }

    // Reject `%USERPROFILE%` / `$HOME` and top-level Windows OS directories.
    let mut protected = vec![
        r"c:\windows".to_string(),
        r"c:\users".to_string(),
        r"c:\program files".to_string(),
        r"c:\program files (x86)".to_string(),
        r"c:\programdata".to_string(),
    ];
    for var in ["USERPROFILE", "HOME", "SystemRoot", "WINDIR"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            protected.push(normalize_for_guard(Path::new(&val)));
            if let Ok(canon_env) = Path::new(&val).canonicalize() {
                protected.push(normalize_for_guard(&canon_env));
            }
        }
    }
    if protected.iter().any(|p| p == &norm) {
        bail!(
            "refusing to plan deletion of protected root '{}'",
            canonical.display()
        );
    }
    Ok(())
}
