use facet::Facet;
use std::path::Path;

/// Normalized forward-slash relative path within the oracle/destination/quarantine trees.
#[derive(Facet, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[facet(transparent)]
pub struct RelativePath(String);

impl RelativePath {
    #[must_use]
    pub fn from_relative_path(path: &Path) -> Self {
        Self(
            path.to_string_lossy()
                .replace('\\', "/")
                .trim_start_matches('/')
                .to_string(),
        )
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
