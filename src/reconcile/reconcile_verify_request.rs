use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::file_metadata_snapshot::FileMetadataSnapshot;
use super::file_metadata_snapshot::named_streams_differ;
use super::plan_file_path::PlanFilePath;
use super::reconcile_action::ReconcileAction;
use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_v1::ReconcilePlanV1;
use super::reconcile_verify_report::ReconcileVerifyReport;
use super::verify_mismatch::VerifyMismatch;
use eyre::Result;
use facet::Facet;
use teamy_cancellation::CancellationScope;

/// Serializable domain request to independently verify every non-excluded entry in a saved plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileVerifyRequest {
    pub plan_file: PlanFilePath,
}

impl ReconcileVerifyRequest {
    /// Verify content bytes, timestamps, attributes, and ADS against the untouched oracle.
    ///
    /// # Errors
    /// Returns an error if the plan cannot be loaded or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<ReconcileVerifyReport> {
        let plan = ReconcilePlanV1::load(&self.plan_file)?;
        let preservation = plan.preservation;

        let mut verified_identical: u64 = 0;
        let mut skipped_excluded: u64 = 0;
        let mut mismatches = Vec::new();
        let mut io_errors = Vec::new();

        for entry in &plan.entries {
            cancellation_scope.bail_if_cancelled()?;
            if entry.action == ReconcileAction::SkipExcluded {
                skipped_excluded = skipped_excluded.saturating_add(1);
                continue;
            }

            let oracle = plan.oracle_root.join_relative(&entry.relative_path);
            let destination = plan.destination_root.join_relative(&entry.relative_path);
            if !destination.exists() {
                mismatches.push(VerifyMismatch::MissingAtDestination {
                    path: entry.relative_path.clone(),
                });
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
                    mismatches.push(VerifyMismatch::ByteContent {
                        path: entry.relative_path.clone(),
                        first_diff_offset,
                    });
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
                        mismatches.push(VerifyMismatch::Timestamps {
                            path: entry.relative_path.clone(),
                        });
                    }
                    if preservation.attributes && oracle_meta.attributes_differ_from(&dest_meta) {
                        ok = false;
                        mismatches.push(VerifyMismatch::Attributes {
                            path: entry.relative_path.clone(),
                        });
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
                                mismatches.push(VerifyMismatch::AlternateDataStreams {
                                    path: entry.relative_path.clone(),
                                });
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

        let all_verified = mismatches.is_empty() && io_errors.is_empty();

        Ok(ReconcileVerifyReport {
            plan_file: self.plan_file.clone(),
            all_verified,
            verified_identical,
            skipped_excluded,
            mismatches,
            io_errors,
        })
    }
}
