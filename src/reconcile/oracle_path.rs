use super::relative_path::RelativePath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs::File;
use std::fs::{self};
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;

/// Read-only path inside the oracle tree.
///
/// Wraps `PathBuf` and exposes `Deref<Target = Path>` (intentionally no `DerefMut`)
/// so oracle paths cannot be mutated or passed into destination/quarantine APIs.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(proxy = String)]
pub struct OraclePath(PathBuf);

impl TryFrom<String> for OraclePath {
    type Error = std::convert::Infallible;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Ok(Self(PathBuf::from(value)))
    }
}

impl TryFrom<&OraclePath> for String {
    type Error = &'static str;

    fn try_from(value: &OraclePath) -> std::result::Result<Self, Self::Error> {
        value
            .0
            .to_str()
            .map(ToOwned::to_owned)
            .ok_or("oracle path is not valid UTF-8")
    }
}

impl OraclePath {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self(path.to_path_buf())
    }

    #[must_use]
    pub fn join_relative(&self, relative_path: &RelativePath) -> Self {
        Self(self.0.join(relative_path.as_str()))
    }

    /// Canonicalize this oracle path on disk.
    ///
    /// # Errors
    /// Returns an error if the path does not exist or cannot be canonicalized.
    pub fn canonicalize(&self) -> Result<Self> {
        let canonical = fs::canonicalize(&self.0)
            .with_context(|| format!("failed to canonicalize oracle path '{}'", self.0.display()))?;
        Ok(Self(canonical))
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Open the oracle file strictly read-only.
    ///
    /// # Errors
    /// Returns an error if the oracle file cannot be opened for reading.
    pub fn open_read(&self) -> std::io::Result<File> {
        File::open(&self.0)
    }

    /// Read filesystem metadata for the oracle file.
    ///
    /// # Errors
    /// Returns an error if metadata lookup fails.
    pub fn metadata(&self) -> std::io::Result<fs::Metadata> {
        fs::metadata(&self.0)
    }
}

impl Deref for OraclePath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for OraclePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}
