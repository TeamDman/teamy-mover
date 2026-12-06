use super::destination_path::DestinationPath;
use super::oracle_path::OraclePath;
use super::quarantine_path::QuarantinePath;
use facet::Facet;
use std::fs::File;
use std::fs::{self};
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;

/// Capability type for strictly read-only file operations (e.g. byte comparison, hashing, reading).
///
/// Convertible from `OraclePath`, `DestinationPath`, and `QuarantinePath`, exposing only read-only APIs.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(proxy = String)]
pub struct ReadOnlyPath(PathBuf);

impl TryFrom<String> for ReadOnlyPath {
    type Error = std::convert::Infallible;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Ok(Self(PathBuf::from(value)))
    }
}

impl TryFrom<&ReadOnlyPath> for String {
    type Error = &'static str;

    fn try_from(value: &ReadOnlyPath) -> std::result::Result<Self, Self::Error> {
        value
            .0
            .to_str()
            .map(ToOwned::to_owned)
            .ok_or("read-only path is not valid UTF-8")
    }
}

impl ReadOnlyPath {
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self(path.to_path_buf())
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Open the file strictly read-only.
    ///
    /// # Errors
    /// Returns an error if the file cannot be opened for reading.
    pub fn open_read(&self) -> std::io::Result<File> {
        File::open(&self.0)
    }

    /// Read filesystem metadata.
    ///
    /// # Errors
    /// Returns an error if metadata lookup fails.
    pub fn metadata(&self) -> std::io::Result<fs::Metadata> {
        fs::metadata(&self.0)
    }
}

impl Deref for ReadOnlyPath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for ReadOnlyPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl From<&OraclePath> for ReadOnlyPath {
    fn from(value: &OraclePath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<OraclePath> for ReadOnlyPath {
    fn from(value: OraclePath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<&DestinationPath> for ReadOnlyPath {
    fn from(value: &DestinationPath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<DestinationPath> for ReadOnlyPath {
    fn from(value: DestinationPath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<&QuarantinePath> for ReadOnlyPath {
    fn from(value: &QuarantinePath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<QuarantinePath> for ReadOnlyPath {
    fn from(value: QuarantinePath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}
