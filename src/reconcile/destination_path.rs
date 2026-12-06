use facet::Facet;
use std::path::Path;
use std::path::PathBuf;

/// Target path inside the destination tree to be compared, quarantined, updated, or verified.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
pub struct DestinationPath(String);

impl DestinationPath {
    #[must_use]
    pub fn from_root_and_relative(destination_root: &Path, relative_path: &str) -> Self {
        Self(
            destination_root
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
