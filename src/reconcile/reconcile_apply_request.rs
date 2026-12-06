use super::destination_path::DestinationPath;
use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::file_metadata_snapshot::FileMetadataSnapshot;
use super::file_metadata_snapshot::named_streams_differ;
use super::file_metadata_snapshot::sync_named_streams;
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
use super::reconcile_plan_v1::ReconcilePlanV1;
use super::relative_path::RelativePath;
use super::state_file_path::StateFilePath;
use super::write_mode::WriteMetrics;
use super::write_mode::WriteMode;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::collections::HashSet;
use teamy_cancellation::CancellationScope;

/// Serializable domain request to apply a saved v1 reconcile plan with resumable checkpoints.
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
    pub write_mode_override: Option<WriteMode>,
}

struct ApplyContext<'a> {
    oracle_root: &'a OraclePath,
    destination_root: &'a DestinationPath,
    quarantine: QuarantineConfig,
    write_mode: WriteMode,
    preservation: PreservationPolicy,
}

#[derive(Default)]
struct ApplyCounters {
    applied_this_run: u64,
    metadata_only_applied: u64,
    resumed_already_completed: u64,
    skipped_identical: u64,
    skipped_excluded: u64,
    skipped_overwrites: u64,
    quarantined_this_run: u64,
    bytes_written_this_run: u64,
    bytes_skipped_equal_in_place: u64,
    cancelled: bool,
}

impl ReconcileApplyRequest {
    /// Execute the apply request, persisting checkpoint state after each entry.
    ///
    /// # Errors
    /// Returns an error if plan/state persistence fails, overrides are invalid, or `--fail-fast` triggers.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<ReconcileApplyReport> {
        let plan = ReconcilePlanV1::load(&self.plan_file)?;
        let mut state = ReconcileApplyStateV1::load_or_init(&self.state_file, &self.plan_file)?;
        let mut completed_set: HashSet<ReconcileEntryId> =
            state.completed_ids.iter().copied().collect();
        state.failed.clear();

        let quarantine = plan
            .quarantine
            .with_mode_override(self.quarantine_mode_override)?;
        let ctx = ApplyContext {
            oracle_root: &plan.oracle_root,
            destination_root: &plan.destination_root,
            quarantine,
            write_mode: self.write_mode_override.unwrap_or(plan.write_mode),
            preservation: plan.preservation,
        };
        let mut counters = ApplyCounters::default();

        for entry in &plan.entries {
            if cancellation_scope.is_cancelled() {
                counters.cancelled = true;
                break;
            }
            if should_skip_entry(entry, self.only_missing, &completed_set, &mut counters) {
                continue;
            }

            match apply_single_entry(&ctx, entry, cancellation_scope) {
                Ok((did_quarantine, write_metrics)) => {
                    if did_quarantine {
                        counters.quarantined_this_run =
                            counters.quarantined_this_run.saturating_add(1);
                    }
                    if entry.action == ReconcileAction::UpdateMetadataOnly {
                        counters.metadata_only_applied =
                            counters.metadata_only_applied.saturating_add(1);
                    }
                    counters.bytes_written_this_run = counters
                        .bytes_written_this_run
                        .saturating_add(write_metrics.bytes_written);
                    counters.bytes_skipped_equal_in_place = counters
                        .bytes_skipped_equal_in_place
                        .saturating_add(write_metrics.bytes_skipped_equal);
                    counters.applied_this_run = counters.applied_this_run.saturating_add(1);
                    completed_set.insert(entry.id);
                    state.completed_ids.push(entry.id);
                    state.save_atomic(&self.state_file)?;
                }
                Err(err) => {
                    if cancellation_scope.is_cancelled() {
                        counters.cancelled = true;
                        break;
                    }
                    state.failed.push(ReconcileFailure {
                        entry_id: entry.id,
                        relative_path: entry.relative_path.clone(),
                        error: format!("{err:#}"),
                    });
                    state.save_atomic(&self.state_file)?;
                    if self.fail_fast {
                        return Err(err);
                    }
                }
            }
        }

        state.save_atomic(&self.state_file)?;

        Ok(ReconcileApplyReport {
            plan_file: self.plan_file.clone(),
            state_file: self.state_file.clone(),
            completed_total: state.completed_ids.len() as u64,
            applied_this_run: counters.applied_this_run,
            metadata_only_applied: counters.metadata_only_applied,
            resumed_already_completed: counters.resumed_already_completed,
            skipped_identical: counters.skipped_identical,
            skipped_excluded: counters.skipped_excluded,
            skipped_overwrites: counters.skipped_overwrites,
            quarantined_this_run: counters.quarantined_this_run,
            bytes_written_this_run: counters.bytes_written_this_run,
            bytes_skipped_equal_in_place: counters.bytes_skipped_equal_in_place,
            cancelled: counters.cancelled,
            failed: state.failed,
        })
    }
}

fn should_skip_entry(
    entry: &ReconcileEntry,
    only_missing: bool,
    completed_set: &HashSet<ReconcileEntryId>,
    counters: &mut ApplyCounters,
) -> bool {
    match entry.action {
        ReconcileAction::SkipIdentical => {
            counters.skipped_identical = counters.skipped_identical.saturating_add(1);
            return true;
        }
        ReconcileAction::SkipExcluded => {
            counters.skipped_excluded = counters.skipped_excluded.saturating_add(1);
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
    ctx: &ApplyContext<'_>,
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
        ctx.write_mode
            .write_from_oracle(&oracle, &destination, cancellation_scope)?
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
