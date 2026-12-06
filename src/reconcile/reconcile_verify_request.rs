use super::destination_path::DestinationPath;
use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::file_metadata_snapshot::FileMetadataSnapshot;
use super::file_metadata_snapshot::named_streams_differ;
use super::oracle_path::OraclePath;
use super::plan_file_path::PlanFilePath;
use super::preservation_policy::PreservationPolicy;
use super::reconcile_action::ReconcileAction;
use super::reconcile_entry::ReconcileEntry;
use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_v2::ReconcilePlanV2;
use super::reconcile_progress_tracker::ReconcileProgressTracker;
use super::reconcile_verify_report::ReconcileVerifyReport;
use super::verify_mismatch::VerifyMismatch;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::sync::Arc;
use teamy_cancellation::CancellationScope;
use tokio::task::JoinSet;

/// Serializable domain request to independently verify every non-excluded entry in a saved plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileVerifyRequest {
    pub plan_file: PlanFilePath,
}

struct SharedVerifyConfig {
    oracle_root: OraclePath,
    destination_root: DestinationPath,
    preservation: PreservationPolicy,
}

struct VerifyEntryOutcome {
    oracle_size: u64,
    identical: bool,
    mismatches: Vec<VerifyMismatch>,
    io_errors: Vec<ReconcileFailure>,
}

fn default_verify_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(8)
        .clamp(4, 32)
}

impl ReconcileVerifyRequest {
    /// Verify content bytes, timestamps, attributes, and ADS asynchronously in parallel.
    ///
    /// # Errors
    /// Returns an error if the plan cannot be loaded or cancellation is requested.
    pub async fn execute_async(
        &self,
        cancellation_scope: &CancellationScope,
    ) -> Result<ReconcileVerifyReport> {
        let plan = ReconcilePlanV2::load(&self.plan_file)?;
        let shared = Arc::new(SharedVerifyConfig {
            oracle_root: plan.oracle_root,
            destination_root: plan.destination_root,
            preservation: plan.preservation,
        });
        let concurrency = default_verify_concurrency();

        let mut verified_identical: u64 = 0;
        let mut skipped_excluded: u64 = 0;
        let mut skipped_plan_errors: u64 = 0;
        let mut mismatches = Vec::new();
        let mut io_errors = Vec::new();
        let mut join_set: JoinSet<Result<VerifyEntryOutcome>> = JoinSet::new();

        let pending_entries: Vec<ReconcileEntry> = plan
            .entries
            .into_iter()
            .filter(|entry| match entry.action {
                ReconcileAction::SkipExcluded => {
                    skipped_excluded = skipped_excluded.saturating_add(1);
                    false
                }
                ReconcileAction::SkipPlanError => {
                    skipped_plan_errors = skipped_plan_errors.saturating_add(1);
                    false
                }
                ReconcileAction::CreateMissing
                | ReconcileAction::OverwriteDiffering
                | ReconcileAction::UpdateMetadataOnly
                | ReconcileAction::SkipIdentical => true,
            })
            .collect();
        let total_files = pending_entries.len() as u64;
        let total_bytes: u64 = pending_entries.iter().map(|entry| entry.oracle_size).sum();
        let mut progress = ReconcileProgressTracker::new("verify", total_files, total_bytes);

        for entry in pending_entries {
            if cancellation_scope.is_cancelled() {
                break;
            }

            while join_set.len() >= concurrency {
                if let Some(joined) = join_set.join_next().await {
                    collect_verify_outcome(
                        joined,
                        &mut verified_identical,
                        &mut progress,
                        &mut mismatches,
                        &mut io_errors,
                    );
                }
            }
            if cancellation_scope.is_cancelled() {
                break;
            }

            let cfg = Arc::clone(&shared);
            let scope = cancellation_scope.clone();
            join_set.spawn(async move { verify_single_entry_async(cfg, entry, scope).await });
        }

        // Always drain in-flight tasks cleanly.
        while let Some(joined) = join_set.join_next().await {
            collect_verify_outcome(
                joined,
                &mut verified_identical,
                &mut progress,
                &mut mismatches,
                &mut io_errors,
            );
        }
        progress.emit();
        cancellation_scope.bail_if_cancelled()?;

        io_errors.sort_by_key(|failure| failure.entry_id);
        let all_verified =
            mismatches.is_empty() && io_errors.is_empty() && skipped_plan_errors == 0;

        Ok(ReconcileVerifyReport {
            plan_file: self.plan_file.clone(),
            all_verified,
            verified_identical,
            skipped_excluded,
            skipped_plan_errors,
            mismatches,
            io_errors,
        })
    }

    /// Execute verification synchronously (convenience wrapper for tests/sync callers).
    ///
    /// # Errors
    /// Returns an error if the plan cannot be loaded or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<ReconcileVerifyReport> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            return tokio::task::block_in_place(|| {
                handle.block_on(self.execute_async(cancellation_scope))
            });
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .wrap_err("failed to build tokio runtime for reconcile verify")?;
        runtime.block_on(self.execute_async(cancellation_scope))
    }
}

fn collect_verify_outcome(
    joined: std::result::Result<Result<VerifyEntryOutcome>, tokio::task::JoinError>,
    verified_identical: &mut u64,
    progress: &mut ReconcileProgressTracker,
    mismatches: &mut Vec<VerifyMismatch>,
    io_errors: &mut Vec<ReconcileFailure>,
) {
    if let Ok(Ok(outcome)) = joined {
        progress.record(outcome.oracle_size);
        if outcome.identical {
            *verified_identical = verified_identical.saturating_add(1);
        }
        mismatches.extend(outcome.mismatches);
        io_errors.extend(outcome.io_errors);
    }
}

async fn verify_single_entry_async(
    cfg: Arc<SharedVerifyConfig>,
    entry: ReconcileEntry,
    cancellation_scope: CancellationScope,
) -> Result<VerifyEntryOutcome> {
    cancellation_scope.bail_if_cancelled()?;
    let oracle_size = entry.oracle_size;
    let oracle = cfg.oracle_root.join_relative(&entry.relative_path);
    let destination = cfg.destination_root.join_relative(&entry.relative_path);
    if !destination.exists() {
        return Ok(VerifyEntryOutcome {
            oracle_size,
            identical: false,
            mismatches: vec![VerifyMismatch::MissingAtDestination {
                path: entry.relative_path,
            }],
            io_errors: Vec::new(),
        });
    }

    let mut mismatches = Vec::new();
    let mut io_errors = Vec::new();
    let compare = FileByteCompareRequest::new(&oracle, &destination);
    match compare.execute_async(Some(&cancellation_scope)).await {
        Ok(FileByteCompareResult::Identical) => {}
        Ok(FileByteCompareResult::Differ {
            first_diff_offset, ..
        }) => {
            mismatches.push(VerifyMismatch::ByteContent {
                path: entry.relative_path.clone(),
                first_diff_offset,
            });
        }
        Err(err) => {
            io_errors.push(ReconcileFailure {
                entry_id: entry.id,
                relative_path: entry.relative_path,
                error: format!("{err:#}"),
            });
            return Ok(VerifyEntryOutcome {
                oracle_size,
                identical: false,
                mismatches,
                io_errors,
            });
        }
    }

    let preservation = cfg.preservation;
    let entry_id = entry.id;
    let rel_path = entry.relative_path;
    let (meta_mismatches, meta_errors) = tokio::task::spawn_blocking(move || {
        let mut local_mismatches = Vec::new();
        let mut local_errors = Vec::new();
        match (
            FileMetadataSnapshot::capture(&oracle, preservation.streams),
            FileMetadataSnapshot::capture(&destination, preservation.streams),
        ) {
            (Ok(oracle_meta), Ok(dest_meta)) => {
                if preservation.timestamps && oracle_meta.timestamps_differ_from(&dest_meta) {
                    local_mismatches.push(VerifyMismatch::Timestamps {
                        path: rel_path.clone(),
                    });
                }
                if preservation.attributes && oracle_meta.attributes_differ_from(&dest_meta) {
                    local_mismatches.push(VerifyMismatch::Attributes {
                        path: rel_path.clone(),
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
                            local_mismatches.push(VerifyMismatch::AlternateDataStreams {
                                path: rel_path.clone(),
                            });
                        }
                        Ok(false) => {}
                        Err(err) => {
                            local_errors.push(ReconcileFailure {
                                entry_id,
                                relative_path: rel_path,
                                error: format!("{err:#}"),
                            });
                        }
                    }
                }
            }
            (Err(err), _) | (_, Err(err)) => {
                local_errors.push(ReconcileFailure {
                    entry_id,
                    relative_path: rel_path,
                    error: format!("{err:#}"),
                });
            }
        }
        (local_mismatches, local_errors)
    })
    .await
    .wrap_err("verify metadata worker failed")?;

    mismatches.extend(meta_mismatches);
    io_errors.extend(meta_errors);
    let identical = mismatches.is_empty() && io_errors.is_empty();
    Ok(VerifyEntryOutcome {
        oracle_size,
        identical,
        mismatches,
        io_errors,
    })
}
