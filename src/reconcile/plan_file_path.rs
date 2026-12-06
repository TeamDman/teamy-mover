use super::state_file_path::StateFilePath;
use facet::Facet;
use std::path::Path;

/// Path to a versioned reconcile plan JSON artifact.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(transparent)]
pub struct PlanFilePath(String);

impl PlanFilePath {
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self(path.into())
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

    /// Derive the default companion checkpoint state path (`<plan-file>.state.json`).
    #[must_use]
    pub fn default_state_file(&self) -> StateFilePath {
        StateFilePath::new(format!("{}.state.json", self.0))
    }
}
