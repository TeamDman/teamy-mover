use facet::Facet;
use std::path::Path;
use std::path::PathBuf;

/// Validated NTFS Alternate Data Stream name (without leading `:` or trailing `:$DATA`).
#[derive(Facet, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[facet(transparent)]
pub struct AlternateStreamName(String);

impl AlternateStreamName {
    /// Parse a raw NTFS stream name (such as `:Zone.Identifier:$DATA`), ignoring unnamed `::$DATA`.
    #[must_use]
    pub fn from_ntfs_record(full_name: &str) -> Option<Self> {
        if full_name == "::$DATA" {
            return None;
        }
        let stripped = full_name
            .strip_prefix(':')
            .and_then(|rest| rest.strip_suffix(":$DATA"))?;
        if stripped.is_empty() {
            None
        } else {
            Some(Self(stripped.to_string()))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Construct the `<base_path>:<stream_name>` path for Windows NTFS stream IO.
    #[must_use]
    pub fn attach_to(&self, base_path: &Path) -> PathBuf {
        let mut os = base_path.as_os_str().to_os_string();
        os.push(":");
        os.push(&self.0);
        PathBuf::from(os)
    }
}
