use super::permanent_delete_path::PermanentDeletePath;
use super::recycle_bin_item_id::RecycleBinItemId;
use crate::reconcile::ReconcileTimestamp;
use facet::Facet;
use std::path::PathBuf;

/// Metadata describing a single item currently sitting in the Windows Recycle Bin.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct RecycleBinEntry {
    pub id: RecycleBinItemId,
    pub drive: String,
    pub original_path: String,
    pub metadata_path: String,
    pub payload_path: String,
    pub original_size: u64,
    pub deleted_at: ReconcileTimestamp,
    pub is_dir: bool,
}

impl RecycleBinEntry {
    #[must_use]
    pub(crate) fn metadata_permanent_path(&self) -> PermanentDeletePath {
        PermanentDeletePath::from_root_join(PathBuf::from(&self.metadata_path))
    }

    #[must_use]
    pub(crate) fn payload_permanent_path(&self) -> PermanentDeletePath {
        PermanentDeletePath::from_root_join(PathBuf::from(&self.payload_path))
    }
}
