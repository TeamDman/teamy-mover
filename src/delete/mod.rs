//! Planned deletion (Recycle Bin and permanent) and Recycle Bin inspection/restore/purge.
//!
//! Deletion types are intentionally disjoint from `crate::reconcile::OraclePath`:
//! `OraclePath` can never be passed to or converted into `DeleteRootPath`, `RecyclePath`,
//! or `PermanentDeletePath`.

mod delete_action;
mod delete_apply_report;
mod delete_apply_request;
mod delete_apply_state_v1;
mod delete_entry;
mod delete_mode;
mod delete_plan_report;
mod delete_plan_request;
mod delete_plan_summary;
mod delete_plan_v1;
mod delete_root_path;
mod permanent_delete_path;
mod recycle_bin_entry;
mod recycle_bin_item_id;
mod recycle_bin_ops;
mod recycle_path;

pub use delete_action::DeleteAction;
pub use delete_apply_report::DeleteApplyReport;
pub use delete_apply_request::DeleteApplyRequest;
pub use delete_apply_state_v1::DELETE_APPLY_STATE_V1;
pub use delete_apply_state_v1::DeleteApplyStateV1;
pub use delete_entry::DeleteEntry;
pub use delete_mode::DeleteMode;
pub use delete_plan_report::DeletePlanReport;
pub use delete_plan_request::DeletePlanRequest;
pub use delete_plan_summary::DeletePlanSummary;
pub use delete_plan_v1::DELETE_PLAN_V1;
pub use delete_plan_v1::DeletePlanV1;
pub use delete_root_path::DeleteRootPath;
pub use permanent_delete_path::PermanentDeletePath;
pub use recycle_bin_entry::RecycleBinEntry;
pub use recycle_bin_item_id::RecycleBinItemId;
pub use recycle_bin_ops::RecycleBinListReport;
pub use recycle_bin_ops::RecycleBinListRequest;
pub use recycle_bin_ops::RecycleBinPurgeReport;
pub use recycle_bin_ops::RecycleBinPurgeRequest;
pub use recycle_bin_ops::RecycleBinRestoreReport;
pub use recycle_bin_ops::RecycleBinRestoreRequest;
pub use recycle_path::RecyclePath;
