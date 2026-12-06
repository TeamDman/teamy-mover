use super::destination_path::DestinationPath;
use super::existing_file_write_mode::ExistingFileWriteMode;
use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::file_metadata_snapshot::FileMetadataSnapshot;
use super::file_metadata_snapshot::named_streams_differ;
use super::file_metadata_snapshot::sync_named_streams;
use super::missing_file_write_mode::MissingFileWriteMode;
use super::oracle_path::OraclePath;
use super::plan_file_path::PlanFilePath;
use super::preservation_policy::PreservationPolicy;
use super::quarantine_config::QuarantineConfig;
use super::quarantine_mode::QuarantineMode;
use super::reconcile_action::ReconcileAction;
use super::reconcile_apply_report::ReconcileApplyReport;
use super::reconcile_apply_state_v1::ReconcileApplyStateV1;
use super::reconcile_entry::ReconcileEntry;
use super::reconcile_entry_id::ReconcileEntryId;
use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_v2::ReconcilePlanV2;
use super::reconcile_progress_tracker::ReconcileProgressTracker;
use super::relative_path::RelativePath;
use super::state_file_path::StateFilePath;
use super::target_prefix::TargetPrefix;
use super::write_mode::WriteMetrics;
use super::write_policy::WritePolicy;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use teamy_cancellation::CancellationScope;
use tokio::task::JoinSet;

const CHECKPOINT_BATCH_SIZE: u64 = 256;
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);

/// Serializable domain request to apply a saved v2 reconcile plan with resumable checkpoints.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileApplyRequest {
    pub plan_file: PlanFilePath,
    pub state_file: StateFilePath,
    pub only_missing: bool,
    pub fail_fast: bool,
    #[facet(default)]
    pub quarantine_mode_override: Option<QuarantineMode>,
    #[facet(default)]
    pub missing_write_mode_override: Option<MissingFileWriteMode>,
    #[facet(default)]
    pub existing_write_mode_override: Option<ExistingFileWriteMode>,
    #[facet(default)]
    pub targets: Vec<TargetPrefix>,
    #[facet(default)]
    pub allow_plan_errors: bool,
}

struct ApplyContext {
    oracle_root: OraclePath,
    destination_root: DestinationPath,
    quarantine: QuarantineConfig,
    write_policy: WritePolicy,
    preservation: PreservationPolicy,
}

#[derive(Default)]
struct ApplyCounters {
    applied_this_run: u64,
    metadata_only_applied: u64,
    resumed_already_completed: u64,
    skipped_identical: u64,
    skipped_excluded: u64,
    skipped_plan_errors: u64,
    skipped_overwrites: u64,
    skipped_untargeted: u64,
    quarantined_this_run: u64,
    bytes_written_this_run: u64,
    bytes_skipped_equal_in_place: u64,
    cancelled: bool,
}

struct EntryApplyOutcome {
    entry_id: ReconcileEntryId,
    relative_path: RelativePath,
    action: ReconcileAction,
    oracle_size: u64,
    result: Result<(bool, WriteMetrics)>,
}

struct ApplyOutcomeCollector<'a> {
    state: &'a mut ReconcileApplyStateV1,
    completed_set: &'a mut HashSet<ReconcileEntryId>,
    counters: &'a mut ApplyCounters,
    progress: &'a mut ReconcileProgressTracker,
    dirty_since_checkpoint: &'a mut u64,
    fail_fast: bool,
    cancellation_scope: &'a CancellationScope,
    fail_fast_error: &'a mut Option<eyre::Report>,
}

fn default_apply_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(8)
        .clamp(4, 16)
}

impl ReconcileApplyRequest {
    /// Execute the apply request asynchronously with bounded parallelism, clean drain on
    /// cancellation/error, and batched atomic checkpoint flushing.
    ///
    /// # Errors
    /// Returns an error if plan/state persistence fails, overrides are invalid, or `--fail-fast` triggers.
    pub async fn execute_async(
        &self,
        cancellation_scope: &CancellationScope,
    ) -> Result<ReconcileApplyReport> {
        let plan = ReconcilePlanV2::load(&self.plan_file)?;
        let plan_error_entries = plan
            .entries
            .iter()
            .filter(|entry| entry.action == ReconcileAction::SkipPlanError)
            .count();
        let total_plan_errors = plan
            .plan_errors
            .len()
            .max(plan_error_entries)
            .max(plan.summary.plan_error_count as usize);
        if total_plan_errors > 0 && !self.allow_plan_errors {
            bail!(
                "plan '{}' has {} entries skipped due to planning errors (for example locked or unreadable destination files); review `plan_errors` in the plan JSON and re-run with `--allow-plan-errors` to acknowledge and apply the remaining entries",
                self.plan_file.display(),
                total_plan_errors
            );
        }

        let mut state = ReconcileApplyStateV1::load_or_init(&self.state_file, &self.plan_file)?;
        let mut completed_set: HashSet<ReconcileEntryId> =
            state.completed_ids.iter().copied().collect();
        state.failed.clear();

        let quarantine = plan
            .quarantine
            .with_mode_override(self.quarantine_mode_override)?;
        let write_policy = WritePolicy {
            missing: self
                .missing_write_mode_override
                .unwrap_or(plan.write_policy.missing),
            existing: self
                .existing_write_mode_override
                .unwrap_or(plan.write_policy.existing),
        };
        let ctx = Arc::new(ApplyContext {
            oracle_root: plan.oracle_root,
            destination_root: plan.destination_root,
            quarantine,
            write_policy,
            preservation: plan.preservation,
        });
        let mut counters = ApplyCounters::default();
        let concurrency = default_apply_concurrency();

        for target in &self.targets {
            if !plan
                .entries
                .iter()
                .any(|entry| target.matches(&entry.relative_path))
            {
                bail!(
                    "target '{}' did not match any entry in plan '{}'",
                    target.as_str(),
                    self.plan_file.display()
                );
            }
        }

        let pending_entries: Vec<ReconcileEntry> = plan
            .entries
            .into_iter()
            .filter(|entry| {
                !should_skip_entry(
                    entry,
                    self.only_missing,
                    &self.targets,
                    &completed_set,
                    &mut counters,
                )
            })
            .collect();
        let pending_files = pending_entries.len() as u64;
        let pending_bytes: u64 = pending_entries.iter().map(|entry| entry.oracle_size).sum();
        let mut progress = ReconcileProgressTracker::new("apply", pending_files, pending_bytes);

        let mut join_set: JoinSet<EntryApplyOutcome> = JoinSet::new();
        let mut dirty_since_checkpoint: u64 = 0;
        let mut last_checkpoint = Instant::now();
        let mut fail_fast_error: Option<eyre::Report> = None;

        for entry in pending_entries {
            if cancellation_scope.is_cancelled() {
                counters.cancelled = true;
                break;
            }
            if fail_fast_error.is_some() {
                break;
            }

            while join_set.len() >= concurrency {
                if let Some(joined) = join_set.join_next().await {
                    let mut collector = ApplyOutcomeCollector {
                        state: &mut state,
                        completed_set: &mut completed_set,
                        counters: &mut counters,
                        progress: &mut progress,
                        dirty_since_checkpoint: &mut dirty_since_checkpoint,
                        fail_fast: self.fail_fast,
                        cancellation_scope,
                        fail_fast_error: &mut fail_fast_error,
                    };
                    handle_apply_outcome(joined, &mut collector);
                    maybe_flush_checkpoint(
                        &mut state,
                        &self.state_file,
                        &mut dirty_since_checkpoint,
                        &mut last_checkpoint,
                    )?;
                    if fail_fast_error.is_some() || counters.cancelled {
                        break;
                    }
                }
            }

            if cancellation_scope.is_cancelled() {
                counters.cancelled = true;
                break;
            }
            if fail_fast_error.is_some() {
                break;
            }

            let worker_ctx = Arc::clone(&ctx);
            let worker_scope = cancellation_scope.clone();
            join_set.spawn(async move {
                let entry_id = entry.id;
                let relative_path = entry.relative_path.clone();
                let action = entry.action;
                let oracle_size = entry.oracle_size;
                let result = tokio::task::spawn_blocking(move || {
                    apply_single_entry(&worker_ctx, &entry, &worker_scope)
                })
                .await
                .unwrap_or_else(|join_err| {
                    Err(eyre::eyre!("apply worker panicked: {join_err}"))
                });
                EntryApplyOutcome {
                    entry_id,
                    relative_path,
                    action,
                    oracle_size,
                    result,
                }
            });
        }

        // Always drain all in-flight tasks and flush checkpoint state before returning.
        while let Some(joined) = join_set.join_next().await {
            let mut collector = ApplyOutcomeCollector {
                state: &mut state,
                completed_set: &mut completed_set,
                counters: &mut counters,
                progress: &mut progress,
                dirty_since_checkpoint: &mut dirty_since_checkpoint,
                fail_fast: self.fail_fast,
                cancellation_scope,
                fail_fast_error: &mut fail_fast_error,
            };
            handle_apply_outcome(joined, &mut collector);
        }
        progress.emit();

        state.completed_ids.sort();
        state.failed.sort_by_key(|failure| failure.entry_id);
        state.save_atomic(&self.state_file)?;

        if let Some(err) = fail_fast_error {
            return Err(err);
        }

        Ok(ReconcileApplyReport {
            plan_file: self.plan_file.clone(),
            state_file: self.state_file.clone(),
            completed_total: state.completed_ids.len() as u64,
            applied_this_run: counters.applied_this_run,
            metadata_only_applied: counters.metadata_only_applied,
            resumed_already_completed: counters.resumed_already_completed,
            skipped_identical: counters.skipped_identical,
            skipped_excluded: counters.skipped_excluded,
            skipped_plan_errors: counters.skipped_plan_errors,
            skipped_overwrites: counters.skipped_overwrites,
            skipped_untargeted: counters.skipped_untargeted,
            quarantined_this_run: counters.quarantined_this_run,
            bytes_written_this_run: counters.bytes_written_this_run,
            bytes_skipped_equal_in_place: counters.bytes_skipped_equal_in_place,
            cancelled: counters.cancelled,
            failed: state.failed,
        })
    }

    /// Execute the apply request synchronously (convenience wrapper for tests/sync callers).
    ///
    /// # Errors
    /// Returns an error if plan/state persistence fails, overrides are invalid, or `--fail-fast` triggers.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<ReconcileApplyReport> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            return tokio::task::block_in_place(|| {
                handle.block_on(self.execute_async(cancellation_scope))
            });
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .wrap_err("failed to build tokio runtime for reconcile apply")?;
        runtime.block_on(self.execute_async(cancellation_scope))
    }
}

fn handle_apply_outcome(
    joined: std::result::Result<EntryApplyOutcome, tokio::task::JoinError>,
    collector: &mut ApplyOutcomeCollector<'_>,
) {
    let outcome = match joined {
        Ok(outcome) => outcome,
        Err(join_err) => {
            if collector.fail_fast && collector.fail_fast_error.is_none() {
                *collector.fail_fast_error =
                    Some(eyre::eyre!("apply task join error: {join_err}"));
            }
            return;
        }
    };

    collector.progress.record(outcome.oracle_size);

    match outcome.result {
        Ok((did_quarantine, write_metrics)) => {
            if did_quarantine {
                collector.counters.quarantined_this_run =
                    collector.counters.quarantined_this_run.saturating_add(1);
            }
            if outcome.action == ReconcileAction::UpdateMetadataOnly {
                collector.counters.metadata_only_applied =
                    collector.counters.metadata_only_applied.saturating_add(1);
            }
            collector.counters.bytes_written_this_run = collector
                .counters
                .bytes_written_this_run
                .saturating_add(write_metrics.bytes_written);
            collector.counters.bytes_skipped_equal_in_place = collector
                .counters
                .bytes_skipped_equal_in_place
                .saturating_add(write_metrics.bytes_skipped_equal);
            collector.counters.applied_this_run =
                collector.counters.applied_this_run.saturating_add(1);
            if collector.completed_set.insert(outcome.entry_id) {
                collector.state.completed_ids.push(outcome.entry_id);
            }
            *collector.dirty_since_checkpoint = collector.dirty_since_checkpoint.saturating_add(1);
        }
        Err(err) => {
            if collector.cancellation_scope.is_cancelled() {
                collector.counters.cancelled = true;
                return;
            }
            collector.state.failed.push(ReconcileFailure {
                entry_id: outcome.entry_id,
                relative_path: outcome.relative_path,
                error: format!("{err:#}"),
            });
            *collector.dirty_since_checkpoint = collector.dirty_since_checkpoint.saturating_add(1);
            if collector.fail_fast && collector.fail_fast_error.is_none() {
                *collector.fail_fast_error = Some(err);
            }
        }
    }
}

fn maybe_flush_checkpoint(
    state: &mut ReconcileApplyStateV1,
    state_file: &StateFilePath,
    dirty_since_checkpoint: &mut u64,
    last_checkpoint: &mut Instant,
) -> Result<()> {
    if *dirty_since_checkpoint >= CHECKPOINT_BATCH_SIZE
        || (*dirty_since_checkpoint > 0 && last_checkpoint.elapsed() >= CHECKPOINT_INTERVAL)
    {
        state.save_atomic(state_file)?;
        *dirty_since_checkpoint = 0;
        *last_checkpoint = Instant::now();
    }
    Ok(())
}

fn should_skip_entry(
    entry: &ReconcileEntry,
    only_missing: bool,
    targets: &[TargetPrefix],
    completed_set: &HashSet<ReconcileEntryId>,
    counters: &mut ApplyCounters,
) -> bool {
    if !targets.is_empty()
        && !targets
            .iter()
            .any(|target| target.matches(&entry.relative_path))
    {
        counters.skipped_untargeted = counters.skipped_untargeted.saturating_add(1);
        return true;
    }
    match entry.action {
        ReconcileAction::SkipIdentical => {
            counters.skipped_identical = counters.skipped_identical.saturating_add(1);
            return true;
        }
        ReconcileAction::SkipExcluded => {
            counters.skipped_excluded = counters.skipped_excluded.saturating_add(1);
            return true;
        }
        ReconcileAction::SkipPlanError => {
            counters.skipped_plan_errors = counters.skipped_plan_errors.saturating_add(1);
            return true;
        }
        ReconcileAction::OverwriteDiffering | ReconcileAction::UpdateMetadataOnly
            if only_missing =>
        {
            counters.skipped_overwrites = counters.skipped_overwrites.saturating_add(1);
            return true;
        }
        ReconcileAction::CreateMissing
        | ReconcileAction::OverwriteDiffering
        | ReconcileAction::UpdateMetadataOnly => {}
    }
    if completed_set.contains(&entry.id) {
        counters.resumed_already_completed = counters.resumed_already_completed.saturating_add(1);
        return true;
    }
    false
}

fn apply_single_entry(
    ctx: &ApplyContext,
    entry: &ReconcileEntry,
    cancellation_scope: &CancellationScope,
) -> Result<(bool, WriteMetrics)> {
    let oracle = ctx.oracle_root.join_relative(&entry.relative_path);
    let destination = ctx.destination_root.join_relative(&entry.relative_path);
    let oracle_meta = FileMetadataSnapshot::capture(&oracle, ctx.preservation.streams)?;

    let mut did_quarantine = false;
    let write_metrics = if entry.action == ReconcileAction::UpdateMetadataOnly {
        WriteMetrics::default()
    } else {
        did_quarantine = ctx.quarantine.quarantine_if_enabled(
            &destination,
            &entry.relative_path,
            cancellation_scope,
        )?;
        ctx.write_policy.write_for_action(
            entry.action,
            &oracle,
            &destination,
            cancellation_scope,
        )?
    };

    if ctx.preservation.streams {
        sync_named_streams(&oracle, &destination)?;
    }
    if ctx.preservation.timestamps {
        oracle_meta.apply_timestamps_to(&destination)?;
    }
    if ctx.preservation.attributes {
        oracle_meta.apply_attributes_to(&destination)?;
    }

    verify_entry_post_apply(
        &oracle,
        &destination,
        &entry.relative_path,
        ctx.preservation,
        cancellation_scope,
    )?;

    Ok((did_quarantine, write_metrics))
}

fn verify_entry_post_apply(
    oracle: &OraclePath,
    destination: &DestinationPath,
    relative_path: &RelativePath,
    preservation: PreservationPolicy,
    cancellation_scope: &CancellationScope,
) -> Result<()> {
    let rel = relative_path.as_str();
    let compare = FileByteCompareRequest::new(oracle, destination);
    if let FileByteCompareResult::Differ {
        first_diff_offset, ..
    } = compare.execute(cancellation_scope)?
    {
        bail!("post-apply byte mismatch for '{rel}' at offset {first_diff_offset}");
    }
    let oracle_meta = FileMetadataSnapshot::capture(oracle, preservation.streams)?;
    let dest_meta = FileMetadataSnapshot::capture(destination, preservation.streams)?;
    if preservation.timestamps && oracle_meta.timestamps_differ_from(&dest_meta) {
        bail!("post-apply timestamp mismatch for '{rel}'");
    }
    if preservation.attributes && oracle_meta.attributes_differ_from(&dest_meta) {
        bail!("post-apply attribute mismatch for '{rel}'");
    }
    if preservation.streams
        && named_streams_differ(
            oracle,
            destination,
            &oracle_meta.named_streams,
            &dest_meta.named_streams,
        )?
    {
        bail!("post-apply alternate data stream mismatch for '{rel}'");
    }
    Ok(())
}
