use super::relative_path::RelativePath;
use facet::Facet;
use std::path::Path;
use std::path::PathBuf;

/// Target path inside a quarantine tree where an overwritten destination file is preserved.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(transparent)]
pub struct QuarantinePath(String);

impl QuarantinePath {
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
    pub fn exists(&self) -> bool {
        self.as_path().exists()
    }
}
