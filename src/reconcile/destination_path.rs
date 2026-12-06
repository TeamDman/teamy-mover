use super::relative_path::RelativePath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs;
use std::ops::Deref;
use std::ops::DerefMut;
use std::path::Path;
use std::path::PathBuf;

/// Target path inside the destination tree to be compared, quarantined, updated, or verified.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(proxy = String)]
pub struct DestinationPath(PathBuf);

impl TryFrom<String> for DestinationPath {
    type Error = std::convert::Infallible;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Ok(Self(PathBuf::from(value)))
    }
}

impl TryFrom<&DestinationPath> for String {
    type Error = &'static str;

    fn try_from(value: &DestinationPath) -> std::result::Result<Self, Self::Error> {
        value
            .0
            .to_str()
            .map(ToOwned::to_owned)
            .ok_or("destination path is not valid UTF-8")
    }
}

impl DestinationPath {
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

    /// Canonicalize this destination path on disk.
    ///
    /// # Errors
    /// Returns an error if the path does not exist or cannot be canonicalized.
    pub fn canonicalize(&self) -> Result<Self> {
        let canonical = fs::canonicalize(&self.0).with_context(|| {
            format!(
                "failed to canonicalize destination path '{}'",
                self.0.display()
            )
        })?;
        Ok(Self(canonical))
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl Deref for DestinationPath {
    type Target = PathBuf;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for DestinationPath {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<Path> for DestinationPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}
