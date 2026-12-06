use super::delete_action::DeleteAction;
use crate::reconcile::ReconcileEntryId;
use crate::reconcile::RelativePath;
use facet::Facet;

/// Single planned file entry inside a versioned delete plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeleteEntry {
    pub id: ReconcileEntryId,
    pub relative_path: RelativePath,
    pub action: DeleteAction,
    pub size_bytes: u64,
    pub created_unix_nanos: Option<i128>,
    pub modified_unix_nanos: Option<i128>,
}
