use super::relative_path::RelativePath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs::File;
use std::fs::{self};
use std::path::Path;
use std::path::PathBuf;

/// Read-only path inside the oracle tree.
///
/// By design this type exposes only read-only operations so the compiler
/// prevents passing an oracle path into any mutating destination or quarantine API.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(transparent)]
pub struct OraclePath(String);

impl OraclePath {
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self(path.into())
    }

    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self(path.to_string_lossy().into_owned())
    }

    #[must_use]
    pub fn join_relative(&self, relative_path: &RelativePath) -> Self {
        Self::from_path(&self.as_path().join(relative_path.as_str()))
    }

    /// Canonicalize this oracle path on disk.
    ///
    /// # Errors
    /// Returns an error if the path does not exist or cannot be canonicalized.
    pub fn canonicalize(&self) -> Result<Self> {
        let canonical = fs::canonicalize(self.as_path())
            .with_context(|| format!("failed to canonicalize oracle path '{}'", self.0))?;
        Ok(Self::from_path(&canonical))
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn to_path_buf(&self) -> PathBuf {
        PathBuf::from(&self.0)
    }

    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.as_path().is_dir()
    }

    /// Open the oracle file strictly read-only.
    ///
    /// # Errors
    /// Returns an error if the oracle file cannot be opened for reading.
    pub fn open_read(&self) -> std::io::Result<File> {
        File::open(self.as_path())
    }

    /// Read filesystem metadata for the oracle file.
    ///
    /// # Errors
    /// Returns an error if metadata lookup fails.
    pub fn metadata(&self) -> std::io::Result<fs::Metadata> {
        fs::metadata(self.as_path())
    }
}
