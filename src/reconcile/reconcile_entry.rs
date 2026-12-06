use super::reconcile_action::ReconcileAction;
use super::relative_path::RelativePath;
use facet::Facet;

/// One file-level reconciliation decision in a versioned plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileEntry {
    pub id: u64,
    pub relative_path: RelativePath,
    pub action: ReconcileAction,
    pub content_differs: bool,
    pub timestamps_differ: bool,
    pub attributes_differ: bool,
    pub streams_differ: bool,
    pub oracle_size: u64,
    #[facet(default)]
    pub destination_size: Option<u64>,
    #[facet(default)]
    pub first_diff_offset: Option<u64>,
    pub equal_bytes: u64,
    #[facet(default)]
    pub oracle_created_unix_nanos: Option<i64>,
    #[facet(default)]
    pub destination_created_unix_nanos: Option<i64>,
    #[facet(default)]
    pub oracle_modified_unix_nanos: Option<i64>,
    #[facet(default)]
    pub destination_modified_unix_nanos: Option<i64>,
    #[facet(default)]
    pub oracle_attributes: Option<u32>,
    #[facet(default)]
    pub destination_attributes: Option<u32>,
    #[facet(default)]
    pub oracle_streams: Vec<String>,
    #[facet(default)]
    pub destination_streams: Vec<String>,
}
