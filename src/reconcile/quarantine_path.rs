use facet::Facet;
use std::path::Path;
use std::path::PathBuf;

/// Target path inside a quarantine tree where an overwritten destination file is preserved.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
pub struct QuarantinePath(String);

impl QuarantinePath {
    #[must_use]
    pub fn from_root_and_relative(quarantine_root: &Path, relative_path: &str) -> Self {
        Self(
            quarantine_root
                .join(relative_path)
                .to_string_lossy()
                .into_owned(),
        )
    }

    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self(path.to_string_lossy().into_owned())
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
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
