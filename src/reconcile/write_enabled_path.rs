use super::destination_path::DestinationPath;
use super::plan_file_path::PlanFilePath;
use super::quarantine_path::QuarantinePath;
use super::read_only_path::ReadOnlyPath;
use super::state_file_path::StateFilePath;
use facet::Facet;
use std::ops::Deref;
use std::ops::DerefMut;
use std::path::Path;
use std::path::PathBuf;

/// Capability type for paths permitted to be written or mutated (e.g. destination and quarantine).
///
/// Intentionally NOT implemented for `OraclePath` so the compiler prevents mutating oracle files.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(proxy = String)]
pub struct WriteEnabledPath(PathBuf);

impl TryFrom<String> for WriteEnabledPath {
    type Error = std::convert::Infallible;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Ok(Self(PathBuf::from(value)))
    }
}

impl TryFrom<&WriteEnabledPath> for String {
    type Error = &'static str;

    fn try_from(value: &WriteEnabledPath) -> std::result::Result<Self, Self::Error> {
        value
            .0
            .to_str()
            .map(ToOwned::to_owned)
            .ok_or("write-enabled path is not valid UTF-8")
    }
}

impl WriteEnabledPath {
    #[must_use]
    pub fn from_staging_path(path: PathBuf) -> Self {
        Self(path)
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    #[must_use]
    pub fn as_read_only(&self) -> ReadOnlyPath {
        ReadOnlyPath::from_path(&self.0)
    }
}

impl Deref for WriteEnabledPath {
    type Target = PathBuf;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for WriteEnabledPath {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<Path> for WriteEnabledPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl From<&DestinationPath> for WriteEnabledPath {
    fn from(value: &DestinationPath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<DestinationPath> for WriteEnabledPath {
    fn from(value: DestinationPath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<&QuarantinePath> for WriteEnabledPath {
    fn from(value: &QuarantinePath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<QuarantinePath> for WriteEnabledPath {
    fn from(value: QuarantinePath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<&PlanFilePath> for WriteEnabledPath {
    fn from(value: &PlanFilePath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}

impl From<&StateFilePath> for WriteEnabledPath {
    fn from(value: &StateFilePath) -> Self {
        Self(value.as_path().to_path_buf())
    }
}
