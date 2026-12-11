use super::delete_action_v2::DeleteActionV2;
use super::delete_root_id::DeleteRootId;
use super::expected_dir_node::ExpectedDirNode;
use crate::reconcile::ReconcileEntryId;
use crate::reconcile::RelativePath;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::path::Component;
use std::path::Path;

/// One planned deletion (or skip) entry inside a v2 multi-root delete plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeleteEntryV2 {
    pub id: ReconcileEntryId,
    pub root_id: DeleteRootId,
    pub relative_path: RelativePath,
    pub action: DeleteActionV2,
    pub size_bytes: u64,
    #[facet(default)]
    pub file_count: u64,
    #[facet(default)]
    pub dir_count: u64,
    #[facet(default)]
    pub created_unix_nanos: Option<i128>,
    #[facet(default)]
    pub modified_unix_nanos: Option<i128>,
    /// Required for directory delete actions (`RecycleDirectory`, `PermanentDeleteDirectory`);
    /// forbidden on file/skip actions.
    #[facet(default)]
    pub expected_tree: Option<ExpectedDirNode>,
}

impl DeleteEntryV2 {
    /// Validate path containment and action-to-`expected_tree` invariants for this entry.
    ///
    /// # Errors
    /// Returns an error if `relative_path` escapes its root or `expected_tree` does not match `action`.
    pub fn validate(&self) -> Result<()> {
        validate_safe_relative_path(&self.relative_path)?;
        match (&self.action, &self.expected_tree) {
            (
                DeleteActionV2::RecycleDirectory | DeleteActionV2::PermanentDeleteDirectory,
                Some(tree),
            ) => {
                tree.validate_names()?;
            }
            (DeleteActionV2::RecycleDirectory | DeleteActionV2::PermanentDeleteDirectory, None) => {
                bail!(
                    "delete entry {} ('{}') is a directory deletion without `expected_tree`; blind directory deletes are forbidden",
                    self.id.get(),
                    self.relative_path.as_str()
                );
            }
            (_, Some(_)) => {
                bail!(
                    "delete entry {} ('{}') specifies `expected_tree` for non-directory action {:?}",
                    self.id.get(),
                    self.relative_path.as_str(),
                    self.action
                );
            }
            (_, None) => {}
        }
        Ok(())
    }
}

/// Reject empty, absolute, drive-prefixed, or `..`/`.`-containing relative paths so crafted JSON
/// cannot escape a validated delete root.
///
/// # Errors
/// Returns an error if `relative` is empty or contains any non-normal path component.
pub fn validate_safe_relative_path(relative: &RelativePath) -> Result<()> {
    let raw = relative.as_str();
    if raw.is_empty() {
        bail!("delete plan entry has an empty relative_path");
    }
    if raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') || raw.contains(':') {
        bail!(
            "delete plan entry relative_path '{}' contains forbidden prefix or separator",
            raw
        );
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            bail!(
                "delete plan entry relative_path '{}' contains forbidden segment '{}'",
                raw,
                segment
            );
        }
    }
    for component in Path::new(raw).components() {
        if !matches!(component, Component::Normal(_)) {
            bail!(
                "delete plan entry relative_path '{}' contains non-normal path component",
                raw
            );
        }
    }
    Ok(())
}
