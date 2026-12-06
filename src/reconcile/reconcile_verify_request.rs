use super::destination_path::DestinationPath;
use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::file_metadata_snapshot::FileMetadataSnapshot;
use super::file_metadata_snapshot::named_streams_differ;
use super::oracle_path::OraclePath;
use super::reconcile_action::ReconcileAction;
use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_v1::ReconcilePlanV1;
use super::reconcile_verify_report::ReconcileVerifyReport;
use eyre::Result;
use facet::Facet;
use std::path::Path;
use teamy_cancellation::CancellationScope;

/// Serializable domain request to independently verify every non-excluded entry in a saved plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileVerifyRequest {
    pub plan_file: String,
}

impl ReconcileVerifyRequest {
    /// Verify content bytes, timestamps, attributes, and ADS against the untouched oracle.
    ///
    /// # Errors
    /// Returns an error if the plan cannot be loaded or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<ReconcileVerifyReport> {
        let plan = ReconcilePlanV1::load(Path::new(&self.plan_file))?;
        let oracle_root = Path::new(&plan.oracle_root);
        let destination_root = Path::new(&plan.destination_root);
        let preservation = plan.preservation;

        let mut verified_identical: u64 = 0;
        let mut skipped_excluded: u64 = 0;
        let mut missing_at_destination = Vec::new();
        let mut byte_mismatches = Vec::new();
        let mut metadata_mismatches = Vec::new();
        let mut stream_mismatches = Vec::new();
        let mut io_errors = Vec::new();

        for entry in &plan.entries {
            cancellation_scope.bail_if_cancelled()?;
            if entry.action == ReconcileAction::SkipExcluded {
                skipped_excluded = skipped_excluded.saturating_add(1);
                continue;
            }

            let oracle = OraclePath::from_root_and_relative(oracle_root, &entry.relative_path);
            let destination =
                DestinationPath::from_root_and_relative(destination_root, &entry.relative_path);
            if !destination.exists() {
                missing_at_destination.push(entry.relative_path.clone());
                continue;
            }

            let mut ok = true;
            let compare = FileByteCompareRequest::new(oracle.as_path(), destination.as_path());
            match compare.execute(cancellation_scope) {
                Ok(FileByteCompareResult::Identical) => {}
                Ok(FileByteCompareResult::Differ {
                    first_diff_offset, ..
                }) => {
                    ok = false;
                    byte_mismatches.push(format!(
                        "{} (first diff at byte {})",
                        entry.relative_path, first_diff_offset
                    ));
                }
                Err(err) => {
                    io_errors.push(ReconcileFailure {
                        entry_id: entry.id,
                        relative_path: entry.relative_path.clone(),
                        error: format!("{err:#}"),
                    });
                    continue;
                }
            }

            match (
                FileMetadataSnapshot::capture(oracle.as_path(), preservation.streams),
                FileMetadataSnapshot::capture(destination.as_path(), preservation.streams),
            ) {
                (Ok(oracle_meta), Ok(dest_meta)) => {
                    if preservation.timestamps && oracle_meta.timestamps_differ_from(&dest_meta) {
                        ok = false;
                        metadata_mismatches.push(format!("{} (timestamps)", entry.relative_path));
                    }
                    if preservation.attributes && oracle_meta.attributes_differ_from(&dest_meta) {
                        ok = false;
                        metadata_mismatches.push(format!("{} (attributes)", entry.relative_path));
                    }
                    if preservation.streams {
                        match named_streams_differ(
                            &oracle,
                            &destination,
                            &oracle_meta.named_streams,
                            &dest_meta.named_streams,
                        ) {
                            Ok(true) => {
                                ok = false;
                                stream_mismatches.push(entry.relative_path.clone());
                            }
                            Ok(false) => {}
                            Err(err) => {
                                ok = false;
                                io_errors.push(ReconcileFailure {
                                    entry_id: entry.id,
                                    relative_path: entry.relative_path.clone(),
                                    error: format!("{err:#}"),
                                });
                            }
                        }
                    }
                }
                (Err(err), _) | (_, Err(err)) => {
                    ok = false;
                    io_errors.push(ReconcileFailure {
                        entry_id: entry.id,
                        relative_path: entry.relative_path.clone(),
                        error: format!("{err:#}"),
                    });
                }
            }

            if ok {
                verified_identical = verified_identical.saturating_add(1);
            }
        }

        let all_verified = missing_at_destination.is_empty()
            && byte_mismatches.is_empty()
            && metadata_mismatches.is_empty()
            && stream_mismatches.is_empty()
            && io_errors.is_empty();

        Ok(ReconcileVerifyReport {
            plan_file: self.plan_file.clone(),
            all_verified,
            verified_identical,
            skipped_excluded,
            missing_at_destination,
            byte_mismatches,
            metadata_mismatches,
            stream_mismatches,
            io_errors,
        })
    }
}
