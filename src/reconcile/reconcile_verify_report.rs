use super::plan_file_path::PlanFilePath;
use super::reconcile_failure::ReconcileFailure;
use super::verify_mismatch::VerifyMismatch;
use facet::Facet;

/// Structured report emitted by `reconcile verify` (no pre-formatted prose messages).
#[derive(Facet, Debug)]
pub struct ReconcileVerifyReport {
    pub plan_file: PlanFilePath,
    pub all_verified: bool,
    pub verified_identical: u64,
    pub skipped_excluded: u64,
    pub skipped_plan_errors: u64,
    pub mismatches: Vec<VerifyMismatch>,
    pub io_errors: Vec<ReconcileFailure>,
}
