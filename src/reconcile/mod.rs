//! Offline-oracle copy-reconcile domain types, serializable requests, and versioned plans.
//!
//! The oracle tree is strictly read-only: `OraclePath` exposes no mutating operations,
//! preventing accidental modification or quarantine of oracle files at compile time.

mod destination_path;
mod exclude_prefix;
mod file_byte_compare_request;
mod file_metadata_snapshot;
mod oracle_path;
mod plan_file_path;
mod preservation_policy;
mod quarantine_config;
mod quarantine_mode;
mod quarantine_path;
mod read_only_path;
mod reconcile_action;
mod reconcile_apply_report;
mod reconcile_apply_request;
mod reconcile_apply_state_v1;
mod reconcile_entry;
mod reconcile_failure;
mod reconcile_plan_report;
mod reconcile_plan_request;
mod reconcile_plan_summary;
mod reconcile_plan_v1;
mod reconcile_verify_report;
mod reconcile_verify_request;
mod relative_path;
mod state_file_path;
mod verify_mismatch;
mod write_enabled_path;
mod write_mode;

pub use destination_path::DestinationPath;
pub use exclude_prefix::ExcludePrefix;
pub use file_byte_compare_request::FileByteCompareRequest;
pub use file_byte_compare_request::FileByteCompareResult;
pub use file_metadata_snapshot::FileMetadataSnapshot;
pub use oracle_path::OraclePath;
pub use plan_file_path::PlanFilePath;
pub use preservation_policy::PreservationPolicy;
pub use quarantine_config::QuarantineConfig;
pub use quarantine_mode::QuarantineMode;
pub use quarantine_path::QuarantinePath;
pub use read_only_path::ReadOnlyPath;
pub use reconcile_action::ReconcileAction;
pub use reconcile_apply_report::ReconcileApplyReport;
pub use reconcile_apply_request::ReconcileApplyRequest;
pub use reconcile_apply_state_v1::RECONCILE_APPLY_STATE_V1;
pub use reconcile_apply_state_v1::ReconcileApplyStateV1;
pub use reconcile_entry::ReconcileEntry;
pub use reconcile_failure::ReconcileFailure;
pub use reconcile_plan_report::ReconcilePlanReport;
pub use reconcile_plan_request::ReconcilePlanRequest;
pub use reconcile_plan_summary::ReconcilePlanSummary;
pub use reconcile_plan_v1::RECONCILE_PLAN_V1;
pub use reconcile_plan_v1::ReconcilePlanV1;
pub use reconcile_verify_report::ReconcileVerifyReport;
pub use reconcile_verify_request::ReconcileVerifyRequest;
pub use relative_path::RelativePath;
pub use state_file_path::StateFilePath;
pub use verify_mismatch::VerifyMismatch;
pub use write_enabled_path::WriteEnabledPath;
pub use write_mode::WriteMetrics;
pub use write_mode::WriteMode;
