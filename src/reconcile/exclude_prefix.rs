use super::relative_path::RelativePath;
use facet::Facet;

/// Normalized, case-insensitive relative path prefix used to exclude subtrees or files.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(transparent)]
pub struct ExcludePrefix(String);

impl ExcludePrefix {
    /// Normalize a user-supplied prefix (forward slashes, trimmed). Returns `None` if empty.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw
            .trim()
            .replace('\\', "/")
            .trim_matches('/')
            .to_string();
        if normalized.is_empty() {
            None
        } else {
            Some(Self(normalized))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if `relative_path` equals this prefix or sits beneath it (case-insensitive).
    #[must_use]
    pub fn matches(&self, relative_path: &RelativePath) -> bool {
        let rel_lower = relative_path.as_str().to_ascii_lowercase();
        let pref_lower = self.0.to_ascii_lowercase();
        rel_lower == pref_lower || rel_lower.starts_with(&format!("{pref_lower}/"))
    }
}
