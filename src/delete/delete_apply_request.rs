use super::delete_action::DeleteAction;
use super::delete_apply_report::DeleteApplyReport;
use super::delete_apply_state_v1::DeleteApplyStateV1;
use super::delete_entry::DeleteEntry;
use super::delete_plan_v1::DeletePlanV1;
use super::delete_root_path::DeleteRootPath;
use crate::reconcile::PlanFilePath;
use crate::reconcile::ReconcileEntryId;
use crate::reconcile::ReconcileFailure;
use crate::reconcile::ReconcileProgressTracker;
use crate::reconcile::RelativePath;
use crate::reconcile::StateFilePath;
use crate::reconcile::TargetPrefix;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use teamy_cancellation::CancellationScope;
use tokio::task::JoinSet;

const CHECKPOINT_BATCH_SIZE: u64 = 256;
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);

/// Serializable domain request to apply a saved v1 delete plan with resumable checkpoints.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeleteApplyRequest {
    pub plan_file: PlanFilePath,
    pub state_file: StateFilePath,
    pub fail_fast: bool,
    #[facet(default)]
    pub targets: Vec<TargetPrefix>,
    #[facet(default)]
    pub allow_plan_errors: bool,
    #[facet(default)]
    pub prune_empty_dirs: bool,
}

#[derive(Default)]
struct DeleteApplyCounters {
    deleted_this_run: u64,
    resumed_already_completed: u64,
    skipped_excluded: u64,
    skipped_plan_errors: u64,
    skipped_untargeted: u64,
    bytes_deleted_this_run: u64,
    cancelled: bool,
}

struct DeleteEntryOutcome {
    entry_id: ReconcileEntryId,
    relative_path: RelativePath,
    size_bytes: u64,
    result: Result<()>,
}

fn default_delete_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(8)
        .clamp(4, 16)
}

impl DeleteApplyRequest {
    /// Execute a saved delete plan asynchronously with bounded parallelism, cooperative cancellation,
    /// clean in-flight drain, and batched atomic checkpoint persistence.
    ///
    /// # Errors
    /// Returns an error if the plan has unacknowledged plan errors, a target matches nothing,
    /// plan/state IO fails, or `--fail-fast` triggers.
    pub async fn execute_async(
        &self,
        cancellation_scope: &CancellationScope,
    ) -> Result<DeleteApplyReport> {
        let plan = DeletePlanV1::load(&self.plan_file)?;
        let plan_error_entries = plan
            .entries
            .iter()
            .filter(|entry| entry.action == DeleteAction::SkipPlanError)
            .count();
        let total_plan_errors = plan
            .plan_errors
            .len()
            .max(plan_error_entries)
            .max(plan.summary.plan_error_count as usize);
        if total_plan_errors > 0 && !self.allow_plan_errors {
            bail!(
                "delete plan '{}' has {} entries skipped due to planning errors; review `plan_errors` and re-run with `--allow-plan-errors` to acknowledge and apply remaining entries",
                self.plan_file.display(),
                total_plan_errors
            );
        }

        // Re-validate root safety guard before any deletion executes.
        let validated_root = plan.root.canonicalize_and_validate()?;

        for target in &self.targets {
            if !plan
                .entries
                .iter()
                .any(|entry| target.matches(&entry.relative_path))
            {
                bail!(
                    "target '{}' did not match any entry in delete plan '{}'",
                    target.as_str(),
                    self.plan_file.display()
                );
            }
        }

        let mut state = DeleteApplyStateV1::load_or_init(&self.state_file, &self.plan_file)?;
        let mut completed_set: HashSet<ReconcileEntryId> =
            state.completed_ids.iter().copied().collect();
        state.failed.clear();

        let mut counters = DeleteApplyCounters::default();
        let pending_entries: Vec<DeleteEntry> = plan
            .entries
            .into_iter()
            .filter(|entry| !should_skip_delete(entry, &self.targets, &completed_set, &mut counters))
            .collect();

        let pending_files = pending_entries.len() as u64;
        let pending_bytes: u64 = pending_entries.iter().map(|entry| entry.size_bytes).sum();
        let mut progress = ReconcileProgressTracker::new("delete-apply", pending_files, pending_bytes);

        let root = Arc::new(validated_root);
        // Recycle-bin shell calls serialize cleanly on fewer workers; permanent delete scales up.
        let concurrency = match plan.mode {
            super::delete_mode::DeleteMode::RecycleBin => 4,
            super::delete_mode::DeleteMode::Permanent => default_delete_concurrency(),
        };

        let mut join_set: JoinSet<DeleteEntryOutcome> = JoinSet::new();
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
                    handle_delete_outcome(
                        joined,
                        &mut state,
                        &mut completed_set,
                        &mut counters,
                        &mut progress,
                        &mut dirty_since_checkpoint,
                        self.fail_fast,
                        cancellation_scope,
                        &mut fail_fast_error,
                    );
                    maybe_flush_delete_checkpoint(
                        &state,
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

            let worker_root = Arc::clone(&root);
            let worker_scope = cancellation_scope.clone();
            join_set.spawn(async move {
                let entry_id = entry.id;
                let relative_path = entry.relative_path.clone();
                let size_bytes = entry.size_bytes;
                let action = entry.action;
                let result = tokio::task::spawn_blocking(move || {
                    worker_scope.bail_if_cancelled()?;
                    match action {
                        DeleteAction::RecycleFile => {
                            let recycle_path = worker_root.join_recycle(&entry.relative_path);
                            recycle_path.send_to_recycle_bin()
                        }
                        DeleteAction::PermanentDeleteFile => {
                            let perm_path = worker_root.join_permanent(&entry.relative_path);
                            perm_path.remove_permanently()
                        }
                        DeleteAction::SkipExcluded | DeleteAction::SkipPlanError => Ok(()),
                    }
                })
                .await
                .unwrap_or_else(|join_err| {
                    Err(eyre::eyre!("delete worker panicked: {join_err}"))
                });
                DeleteEntryOutcome {
                    entry_id,
                    relative_path,
                    size_bytes,
                    result,
                }
            });
        }

        // Always drain in-flight tasks cleanly before flushing checkpoint.
        while let Some(joined) = join_set.join_next().await {
            handle_delete_outcome(
                joined,
                &mut state,
                &mut completed_set,
                &mut counters,
                &mut progress,
                &mut dirty_since_checkpoint,
                self.fail_fast,
                cancellation_scope,
                &mut fail_fast_error,
            );
        }
        progress.emit();

        state.completed_ids.sort();
        state.failed.sort_by_key(|failure| failure.entry_id);
        state.save_atomic(&self.state_file)?;

        if let Some(err) = fail_fast_error {
            return Err(err);
        }

        let empty_dirs_pruned = if self.prune_empty_dirs
            && self.targets.is_empty()
            && !counters.cancelled
            && state.failed.is_empty()
            && counters.skipped_excluded == 0
            && counters.skipped_plan_errors == 0
        {
            prune_empty_subdirectories(&root)?
        } else {
            0
        };

        Ok(DeleteApplyReport {
            plan_file: self.plan_file.clone(),
            state_file: self.state_file.clone(),
            mode: plan.mode,
            completed_total: state.completed_ids.len() as u64,
            deleted_this_run: counters.deleted_this_run,
            resumed_already_completed: counters.resumed_already_completed,
            skipped_excluded: counters.skipped_excluded,
            skipped_plan_errors: counters.skipped_plan_errors,
            skipped_untargeted: counters.skipped_untargeted,
            bytes_deleted_this_run: counters.bytes_deleted_this_run,
            empty_dirs_pruned,
            cancelled: counters.cancelled,
            failed: state.failed,
        })
    }

    /// Synchronous convenience wrapper for tests and sync callers.
    ///
    /// # Errors
    /// Returns an error if applying the delete plan fails.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<DeleteApplyReport> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            return tokio::task::block_in_place(|| {
                handle.block_on(self.execute_async(cancellation_scope))
            });
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .wrap_err("failed to build tokio runtime for delete apply")?;
        runtime.block_on(self.execute_async(cancellation_scope))
    }
}

fn should_skip_delete(
    entry: &DeleteEntry,
    targets: &[TargetPrefix],
    completed_set: &HashSet<ReconcileEntryId>,
    counters: &mut DeleteApplyCounters,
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
        DeleteAction::SkipExcluded => {
            counters.skipped_excluded = counters.skipped_excluded.saturating_add(1);
            return true;
        }
        DeleteAction::SkipPlanError => {
            counters.skipped_plan_errors = counters.skipped_plan_errors.saturating_add(1);
            return true;
        }
        DeleteAction::RecycleFile | DeleteAction::PermanentDeleteFile => {}
    }
    if completed_set.contains(&entry.id) {
        counters.resumed_already_completed = counters.resumed_already_completed.saturating_add(1);
        return true;
    }
    false
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal outcome collector helper mirroring reconcile apply"
)]
fn handle_delete_outcome(
    joined: std::result::Result<DeleteEntryOutcome, tokio::task::JoinError>,
    state: &mut DeleteApplyStateV1,
    completed_set: &mut HashSet<ReconcileEntryId>,
    counters: &mut DeleteApplyCounters,
    progress: &mut ReconcileProgressTracker,
    dirty_since_checkpoint: &mut u64,
    fail_fast: bool,
    cancellation_scope: &CancellationScope,
    fail_fast_error: &mut Option<eyre::Report>,
) {
    let outcome = match joined {
        Ok(outcome) => outcome,
        Err(join_err) => {
            if fail_fast && fail_fast_error.is_none() {
                *fail_fast_error = Some(eyre::eyre!("delete task join error: {join_err}"));
            }
            return;
        }
    };

    progress.record(outcome.size_bytes);
    match outcome.result {
        Ok(()) => {
            counters.deleted_this_run = counters.deleted_this_run.saturating_add(1);
            counters.bytes_deleted_this_run = counters
                .bytes_deleted_this_run
                .saturating_add(outcome.size_bytes);
            if completed_set.insert(outcome.entry_id) {
                state.completed_ids.push(outcome.entry_id);
            }
            *dirty_since_checkpoint = dirty_since_checkpoint.saturating_add(1);
        }
        Err(err) => {
            if cancellation_scope.is_cancelled() {
                counters.cancelled = true;
                return;
            }
            state.failed.push(ReconcileFailure {
                entry_id: outcome.entry_id,
                relative_path: outcome.relative_path,
                error: format!("{err:#}"),
            });
            *dirty_since_checkpoint = dirty_since_checkpoint.saturating_add(1);
            if fail_fast && fail_fast_error.is_none() {
                *fail_fast_error = Some(err);
            }
        }
    }
}

fn maybe_flush_delete_checkpoint(
    state: &DeleteApplyStateV1,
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

fn prune_empty_subdirectories(root: &DeleteRootPath) -> Result<u64> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root.as_path().to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        for item in read_dir.flatten() {
            let path = item.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                dirs.push(path.clone());
                stack.push(path);
            }
        }
    }
    // Deepest subdirectories first.
    dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    let mut pruned: u64 = 0;
    for dir in dirs {
        if fs::remove_dir(&dir).is_ok() {
            pruned = pruned.saturating_add(1);
        }
    }
    Ok(pruned)
}
