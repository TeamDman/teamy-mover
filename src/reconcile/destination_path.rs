use super::relative_path::RelativePath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

/// Target path inside the destination tree to be compared, quarantined, updated, or verified.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(transparent)]
pub struct DestinationPath(String);

impl DestinationPath {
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

    /// Canonicalize this destination path on disk.
    ///
    /// # Errors
    /// Returns an error if the path does not exist or cannot be canonicalized.
    pub fn canonicalize(&self) -> Result<Self> {
        let canonical = fs::canonicalize(self.as_path())
            .with_context(|| format!("failed to canonicalize destination path '{}'", self.0))?;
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

    #[must_use]
    pub fn exists(&self) -> bool {
        self.as_path().exists()
    }
}
