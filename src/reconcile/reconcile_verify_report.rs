use super::reconcile_failure::ReconcileFailure;
use facet::Facet;

/// Summary report emitted by `reconcile verify`.
#[derive(Facet, Debug)]
pub struct ReconcileVerifyReport {
    pub plan_file: String,
    pub all_verified: bool,
    pub verified_identical: u64,
    pub skipped_excluded: u64,
    pub missing_at_destination: Vec<String>,
    pub byte_mismatches: Vec<String>,
    pub metadata_mismatches: Vec<String>,
    pub stream_mismatches: Vec<String>,
    pub io_errors: Vec<ReconcileFailure>,
}
