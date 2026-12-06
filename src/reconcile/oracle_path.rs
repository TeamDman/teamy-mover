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
pub struct OraclePath(String);

impl OraclePath {
    #[must_use]
    pub fn from_root_and_relative(oracle_root: &Path, relative_path: &str) -> Self {
        Self(
            oracle_root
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
