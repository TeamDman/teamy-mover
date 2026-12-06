use super::state_file_path::StateFilePath;
use facet::Facet;
use std::ops::Deref;
use std::ops::DerefMut;
use std::path::Path;
use std::path::PathBuf;

/// Path to a versioned reconcile plan JSON artifact.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(proxy = String)]
pub struct PlanFilePath(PathBuf);

impl TryFrom<String> for PlanFilePath {
    type Error = std::convert::Infallible;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Ok(Self(PathBuf::from(value)))
    }
}

impl TryFrom<&PlanFilePath> for String {
    type Error = &'static str;

    fn try_from(value: &PlanFilePath) -> std::result::Result<Self, Self::Error> {
        value
            .0
            .to_str()
            .map(ToOwned::to_owned)
            .ok_or("plan file path is not valid UTF-8")
    }
}

impl PlanFilePath {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self(path.to_path_buf())
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Derive the default companion checkpoint state path (`<plan-file>.state.json`).
    #[must_use]
    pub fn default_state_file(&self) -> StateFilePath {
        let mut os = self.0.as_os_str().to_os_string();
        os.push(".state.json");
        StateFilePath::new(PathBuf::from(os))
    }
}

impl Deref for PlanFilePath {
    type Target = PathBuf;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for PlanFilePath {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<Path> for PlanFilePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}
