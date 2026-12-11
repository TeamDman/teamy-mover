use eyre::Result;
use eyre::bail;
use facet::Facet;

/// Expected subdirectory node inside a [`super::ExpectedDirNode`] manifest.
///
/// Every `name` and every entry in `files` must be a single path segment with no path separators,
/// drive prefixes, or `.`/`..` traversal components.
#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ExpectedSubdir {
    pub name: String,
    #[facet(default)]
    pub files: Vec<String>,
    #[facet(default)]
    pub dirs: Vec<ExpectedSubdir>,
}

impl ExpectedSubdir {
    /// Validate that this node and all descendants contain only safe single-segment leaf names.
    ///
    /// # Errors
    /// Returns an error if any file or directory name is empty, `.`, `..`, or contains a separator.
    pub fn validate_names(&self) -> Result<()> {
        validate_leaf_name(&self.name)?;
        for file in &self.files {
            validate_leaf_name(file)?;
        }
        for dir in &self.dirs {
            dir.validate_names()?;
        }
        Ok(())
    }
}

pub(crate) fn validate_leaf_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
    {
        bail!("invalid expected entry leaf name '{name}' in delete plan");
    }
    Ok(())
}
