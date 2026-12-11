use super::delete_root_id::DeleteRootId;
use super::delete_root_path::DeleteRootPath;
use crate::reconcile::ExcludePrefix;
use facet::Facet;

/// One validated root directory inside a multi-root v2 delete plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeleteRootSpec {
    pub root_id: DeleteRootId,
    pub root: DeleteRootPath,
    #[facet(default)]
    pub label: Option<String>,
    /// When `true`, `delete apply` attempts `fs::remove_dir(root)` after all entries for this root
    /// succeed without skips or errors. Removal succeeds only if the directory is actually empty.
    #[facet(default)]
    pub remove_root_if_empty: bool,
    #[facet(default)]
    pub exclude_prefixes: Vec<ExcludePrefix>,
}
