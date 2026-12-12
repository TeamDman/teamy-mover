use super::delete_action::DeleteAction;
use super::delete_action_v2::DeleteActionV2;
use super::delete_apply_live_progress::DeleteApplyLiveProgress;
use super::delete_apply_phase::DeleteApplyPhase;
use super::delete_apply_report::DeleteApplyReport;
use super::delete_apply_state_v1::DeleteApplyStateV1;
use super::delete_entry::DeleteEntry;
use super::delete_entry_v2::DeleteEntryV2;
use super::delete_mode::DeleteMode;
use super::delete_plan_document::DeletePlanDocument;
use super::delete_plan_v1::DeletePlanV1;
use super::delete_plan_v2::DeletePlanV2;
use super::delete_root_id::DeleteRootId;
use super::delete_root_live_progress::DeleteRootLiveProgress;
use super::delete_root_path::DeleteRootPath;
use super::expected_dir_node::ExpectedDirNode;
use super::expected_dir_node::is_reparse_point;
use super::permanent_delete_path::PermanentDeletePath;
use super::recycle_path::RecyclePath;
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
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use teamy_cancellation::CancellationScope;
use tokio::task::JoinSet;

const CHECKPOINT_BATCH_SIZE: u64 = 256;
const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(2);

/// Serializable domain request to apply a saved v1 or v2 delete plan with resumable checkpoints.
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
    root_id: Option<DeleteRootId>,
    active_label: String,
    relative_path: RelativePath,
    size_bytes: u64,
    result: Result<()>,
}

struct ValidatedRootV2 {
    root: Option<DeleteRootPath>,
    label: Option<String>,
    remove_root_if_empty: bool,
}

fn default_delete_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(8)
        .clamp(4, 16)
}

impl DeleteApplyRequest {
    /// Execute a saved v1 or v2 delete plan asynchronously with bounded parallelism, cooperative
    /// cancellation, clean in-flight drain, and batched atomic checkpoint persistence.
    ///
    /// # Errors
    /// Returns an error if the plan has unacknowledged plan errors, a target matches nothing,
    /// plan/state IO fails, a root is invalid/protected, or `--fail-fast` triggers.
    pub async fn execute_async(
        &self,
        cancellation_scope: &CancellationScope,
    ) -> Result<DeleteApplyReport> {
        self.execute_async_with_progress(cancellation_scope, None)
            .await
    }

    /// Execute a saved v1 or v2 delete plan asynchronously while streaming real-time progress into
    /// an optional [`DeleteApplyLiveProgress`] sink for interactive UI rendering.
    ///
    /// # Errors
    /// Returns an error if the plan fails validation, has unacknowledged plan errors, a target
    /// matches nothing, plan/state IO fails, a root is invalid/protected, or `--fail-fast` triggers.
    pub async fn execute_async_with_progress(
        &self,
        cancellation_scope: &CancellationScope,
        live_progress: Option<Arc<DeleteApplyLiveProgress>>,
    ) -> Result<DeleteApplyReport> {
        if let Some(live) = &live_progress {
            live.set_phase(DeleteApplyPhase::LoadingPlan);
        }
        let doc = {
            let plan_file = self.plan_file.clone();
            tokio::task::spawn_blocking(move || DeletePlanDocument::load(&plan_file))
                .await
                .map_err(|err| eyre::eyre!("delete plan load task panicked: {err}"))??
        };
        match doc {
            DeletePlanDocument::V1(plan) => {
                self.execute_v1_async(plan, cancellation_scope, live_progress)
                    .await
            }
            DeletePlanDocument::V2(plan) => {
                self.execute_v2_async(plan, cancellation_scope, live_progress)
                    .await
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "v1 delete apply keeps validation, bounded dispatch, checkpointing, and pruning together"
    )]
    async fn execute_v1_async(
        &self,
        plan: DeletePlanV1,
        cancellation_scope: &CancellationScope,
        live_progress: Option<Arc<DeleteApplyLiveProgress>>,
    ) -> Result<DeleteApplyReport> {
        if let Some(live) = &live_progress {
            live.set_phase(DeleteApplyPhase::ValidatingRoots);
        }
        let plan_error_entries = plan
            .entries
            .iter()
            .filter(|entry| entry.action == DeleteAction::SkipPlanError)
            .count();
        let total_plan_errors = plan
            .plan_errors
            .len()
            .max(plan_error_entries)
            .max(usize::try_from(plan.summary.plan_error_count).unwrap_or(usize::MAX));
        if total_plan_errors > 0 && !self.allow_plan_errors {
            bail!(
                "delete plan '{}' has {} entries skipped due to planning errors; review `plan_errors` and re-run with `--allow-plan-errors` to acknowledge and apply remaining entries",
                self.plan_file.display(),
                total_plan_errors
            );
        }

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
            .filter(|entry| {
                !should_skip_delete(entry, &self.targets, &completed_set, &mut counters)
            })
            .collect();

        let pending_files = pending_entries.len() as u64;
        let pending_bytes: u64 = pending_entries.iter().map(|entry| entry.size_bytes).sum();
        let mut progress =
            ReconcileProgressTracker::new("delete-apply", pending_files, pending_bytes);
        if let Some(live) = &live_progress {
            let root_label = validated_root
                .as_path()
                .file_name()
                .map_or_else(
                    || validated_root.display().to_string(),
                    |name| name.to_string_lossy().into_owned(),
                );
            live.configure_plan(
                plan.mode,
                pending_files,
                pending_files,
                pending_bytes,
                vec![Arc::new(DeleteRootLiveProgress::new(
                    None,
                    root_label,
                    pending_files,
                    pending_files,
                    pending_bytes,
                ))],
            );
            live.set_phase(DeleteApplyPhase::Applying);
        }

        let root = Arc::new(validated_root);
        let concurrency = match plan.mode {
            DeleteMode::RecycleBin => 4,
            DeleteMode::Permanent => default_delete_concurrency(),
        };

        let mut join_set: JoinSet<DeleteEntryOutcome> = JoinSet::new();
        let mut dirty_since_checkpoint: u64 = 0;
        let mut last_checkpoint = Instant::now();
        let mut fail_fast_error: Option<eyre::Report> = None;
        let mut failed_roots: HashSet<DeleteRootId> = HashSet::new();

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
                        &mut failed_roots,
                        &mut counters,
                        &mut progress,
                        live_progress.as_deref(),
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
            let worker_live = live_progress.clone();
            let active_label = entry.relative_path.as_str().to_string();
            if let Some(live) = &worker_live {
                live.entry_started(active_label.clone());
            }
            join_set.spawn(async move {
                let entry_id = entry.id;
                let relative_path = entry.relative_path.clone();
                let size_bytes = entry.size_bytes;
                let action = entry.action;
                let result = tokio::task::spawn_blocking(move || {
                    worker_scope.bail_if_cancelled()?;
                    let outcome = match action {
                        DeleteAction::RecycleFile => {
                            let recycle_path = worker_root.join_recycle(&entry.relative_path);
                            recycle_path.send_to_recycle_bin()
                        }
                        DeleteAction::PermanentDeleteFile => {
                            let perm_path = worker_root.join_permanent(&entry.relative_path);
                            perm_path.remove_permanently()
                        }
                        DeleteAction::SkipExcluded | DeleteAction::SkipPlanError => Ok(()),
                    };
                    if outcome.is_ok()
                        && let Some(live) = &worker_live
                    {
                        let root_handle = live.root_handle(None);
                        live.record_deleted_files(root_handle.as_deref(), 1, size_bytes);
                    }
                    outcome
                })
                .await
                .unwrap_or_else(|join_err| Err(eyre::eyre!("delete worker panicked: {join_err}")));
                DeleteEntryOutcome {
                    entry_id,
                    root_id: None,
                    active_label,
                    relative_path,
                    size_bytes,
                    result,
                }
            });
        }

        while let Some(joined) = join_set.join_next().await {
            handle_delete_outcome(
                joined,
                &mut state,
                &mut completed_set,
                &mut failed_roots,
                &mut counters,
                &mut progress,
                live_progress.as_deref(),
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

        if let Some(live) = &live_progress {
            live.set_phase(DeleteApplyPhase::PruningEmptyDirs);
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
        if let Some(live) = &live_progress {
            live.set_phase(DeleteApplyPhase::Completed);
        }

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

    #[expect(
        clippy::too_many_lines,
        reason = "multi-root v2 delete apply keeps root validation, bounded dispatch, checkpointing, and empty-root pruning together"
    )]
    async fn execute_v2_async(
        &self,
        plan: DeletePlanV2,
        cancellation_scope: &CancellationScope,
        live_progress: Option<Arc<DeleteApplyLiveProgress>>,
    ) -> Result<DeleteApplyReport> {
        if let Some(live) = &live_progress {
            live.set_phase(DeleteApplyPhase::ValidatingRoots);
        }
        let plan_error_entries = plan
            .entries
            .iter()
            .filter(|entry| entry.action == DeleteActionV2::SkipPlanError)
            .count();
        let total_plan_errors = plan
            .plan_errors
            .len()
            .max(plan_error_entries)
            .max(usize::try_from(plan.summary.plan_error_count).unwrap_or(usize::MAX));
        if total_plan_errors > 0 && !self.allow_plan_errors {
            bail!(
                "delete plan '{}' has {} entries skipped due to planning errors; review `plan_errors` and re-run with `--allow-plan-errors` to acknowledge and apply remaining entries",
                self.plan_file.display(),
                total_plan_errors
            );
        }

        // Validate every root before touching any file: reject protected roots, reparse roots,
        // and overlapping/nested roots. Missing roots are allowed only after passing raw-path
        // protection checks so resumed runs stay idempotent.
        let mut validated_roots: HashMap<DeleteRootId, ValidatedRootV2> =
            HashMap::with_capacity(plan.roots.len());
        let mut existing_roots_for_overlap: Vec<DeleteRootPath> = Vec::new();
        for spec in &plan.roots {
            spec.root.validate_path_not_protected()?;
            let validated = match fs::symlink_metadata(spec.root.as_path()) {
                Ok(_) => {
                    let canonical = spec.root.canonicalize_and_validate()?;
                    existing_roots_for_overlap.push(canonical.clone());
                    Some(canonical)
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to inspect delete root '{}' in v2 plan",
                            spec.root.display()
                        )
                    });
                }
            };
            validated_roots.insert(
                spec.root_id,
                ValidatedRootV2 {
                    root: validated,
                    label: spec.label.clone(),
                    remove_root_if_empty: spec.remove_root_if_empty,
                },
            );
        }
        let overlap_refs: Vec<&DeleteRootPath> = existing_roots_for_overlap.iter().collect();
        DeleteRootPath::validate_no_overlaps(&overlap_refs)?;

        for target in &self.targets {
            if !plan
                .entries
                .iter()
                .any(|entry| target_matches_v2(target, entry, &validated_roots))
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
        let mut roots_with_skips: HashSet<DeleteRootId> = HashSet::new();
        let mut pending_entries: Vec<DeleteEntryV2> = Vec::new();
        for entry in plan.entries {
            if should_skip_delete_v2(
                &entry,
                &self.targets,
                &validated_roots,
                &completed_set,
                &mut counters,
                &mut roots_with_skips,
            ) {
                continue;
            }
            pending_entries.push(entry);
        }

        let pending_count = pending_entries.len() as u64;
        let pending_files: u64 = pending_entries
            .iter()
            .map(|entry| entry.file_count.max(1))
            .sum();
        let pending_bytes: u64 = pending_entries.iter().map(|entry| entry.size_bytes).sum();
        let mut progress =
            ReconcileProgressTracker::new("delete-apply", pending_count, pending_bytes);

        if let Some(live) = &live_progress {
            let mut per_root_totals: HashMap<DeleteRootId, (u64, u64, u64)> = HashMap::new();
            for entry in &pending_entries {
                let totals = per_root_totals.entry(entry.root_id).or_insert((0, 0, 0));
                totals.0 = totals.0.saturating_add(1);
                totals.1 = totals.1.saturating_add(entry.file_count.max(1));
                totals.2 = totals.2.saturating_add(entry.size_bytes);
            }
            let root_handles: Vec<Arc<DeleteRootLiveProgress>> = plan
                .roots
                .iter()
                .filter_map(|spec| {
                    let (entries, files, bytes) = per_root_totals.get(&spec.root_id).copied()?;
                    let label = spec.label.clone().unwrap_or_else(|| {
                        spec.root.as_path().file_name().map_or_else(
                            || spec.root.display().to_string(),
                            |n| n.to_string_lossy().into_owned(),
                        )
                    });
                    Some(Arc::new(DeleteRootLiveProgress::new(
                        Some(spec.root_id),
                        label,
                        entries,
                        files,
                        bytes,
                    )))
                })
                .collect();
            live.configure_plan(
                plan.mode,
                pending_count,
                pending_files,
                pending_bytes,
                root_handles,
            );
            live.set_phase(DeleteApplyPhase::Applying);
        }

        let roots_arc: Arc<HashMap<DeleteRootId, Option<DeleteRootPath>>> = Arc::new(
            validated_roots
                .iter()
                .map(|(&id, info)| (id, info.root.clone()))
                .collect(),
        );
        let concurrency = match plan.mode {
            DeleteMode::RecycleBin => 4,
            DeleteMode::Permanent => default_delete_concurrency(),
        };

        let mut join_set: JoinSet<DeleteEntryOutcome> = JoinSet::new();
        let mut dirty_since_checkpoint: u64 = 0;
        let mut last_checkpoint = Instant::now();
        let mut fail_fast_error: Option<eyre::Report> = None;
        let mut failed_roots: HashSet<DeleteRootId> = HashSet::new();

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
                        &mut failed_roots,
                        &mut counters,
                        &mut progress,
                        live_progress.as_deref(),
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

            let worker_roots = Arc::clone(&roots_arc);
            let worker_scope = cancellation_scope.clone();
            let worker_live = live_progress.clone();
            let root_label = validated_roots
                .get(&entry.root_id)
                .and_then(|info| info.label.as_deref())
                .unwrap_or("root");
            let active_label = format!("{root_label}/{}", entry.relative_path.as_str());
            if let Some(live) = &worker_live {
                live.entry_started(active_label.clone());
            }
            join_set.spawn(async move {
                let entry_id = entry.id;
                let root_id = entry.root_id;
                let relative_path = entry.relative_path.clone();
                let size_bytes = entry.size_bytes;
                let file_count = entry.file_count;
                let result = tokio::task::spawn_blocking(move || {
                    worker_scope.bail_if_cancelled()?;
                    let Some(Some(root_path)) = worker_roots.get(&root_id) else {
                        return Ok(());
                    };
                    execute_delete_entry_v2(
                        root_path,
                        root_id,
                        &entry.relative_path,
                        entry.action,
                        file_count,
                        size_bytes,
                        entry.expected_tree.as_ref(),
                        worker_live.as_deref(),
                        &worker_scope,
                    )
                })
                .await
                .unwrap_or_else(|join_err| Err(eyre::eyre!("delete worker panicked: {join_err}")));
                DeleteEntryOutcome {
                    entry_id,
                    root_id: Some(root_id),
                    active_label,
                    relative_path,
                    size_bytes,
                    result,
                }
            });
        }

        while let Some(joined) = join_set.join_next().await {
            handle_delete_outcome(
                joined,
                &mut state,
                &mut completed_set,
                &mut failed_roots,
                &mut counters,
                &mut progress,
                live_progress.as_deref(),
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

        if let Some(live) = &live_progress {
            live.set_phase(DeleteApplyPhase::PruningEmptyDirs);
        }
        let mut empty_dirs_pruned: u64 = 0;
        if self.prune_empty_dirs && !counters.cancelled {
            for (root_id, info) in &validated_roots {
                if !info.remove_root_if_empty
                    || failed_roots.contains(root_id)
                    || roots_with_skips.contains(root_id)
                {
                    continue;
                }
                let Some(root_path) = &info.root else {
                    continue;
                };
                match fs::remove_dir(root_path.as_path()) {
                    Ok(()) => {
                        empty_dirs_pruned = empty_dirs_pruned.saturating_add(1);
                        if let Some(live) = &live_progress {
                            live.record_empty_dir_pruned();
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        tracing::info!(
                            root = %root_path.display(),
                            error = %err,
                            "Preserving non-empty delete root"
                        );
                    }
                }
            }
        }
        if let Some(live) = &live_progress {
            live.set_phase(DeleteApplyPhase::Completed);
        }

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

#[expect(
    clippy::too_many_arguments,
    reason = "worker dispatch passes explicit entry fields and optional live progress handle without parameter-bag wrappers"
)]
fn execute_delete_entry_v2(
    root: &DeleteRootPath,
    root_id: DeleteRootId,
    relative: &RelativePath,
    action: DeleteActionV2,
    file_count: u64,
    size_bytes: u64,
    expected_tree: Option<&ExpectedDirNode>,
    live_progress: Option<&DeleteApplyLiveProgress>,
    cancellation: &CancellationScope,
) -> Result<()> {
    let full_path = root.as_path().join(relative.as_str());
    let root_handle = live_progress.and_then(|live| live.root_handle(Some(root_id)));
    match action {
        DeleteActionV2::RecycleFile => {
            if !ensure_file_target(&full_path, true)? {
                if let Some(live) = live_progress {
                    live.record_deleted_files(root_handle.as_deref(), 1, 0);
                }
                return Ok(());
            }
            RecyclePath::from_root_join(full_path).send_to_recycle_bin()?;
            if let Some(live) = live_progress {
                live.record_deleted_files(root_handle.as_deref(), 1, size_bytes);
            }
            Ok(())
        }
        DeleteActionV2::PermanentDeleteFile => {
            if !ensure_file_target(&full_path, false)? {
                if let Some(live) = live_progress {
                    live.record_deleted_files(root_handle.as_deref(), 1, 0);
                }
                return Ok(());
            }
            PermanentDeletePath::from_root_join(full_path).remove_permanently()?;
            if let Some(live) = live_progress {
                live.record_deleted_files(root_handle.as_deref(), 1, size_bytes);
            }
            Ok(())
        }
        DeleteActionV2::RecycleDirectory => {
            let tree = expected_tree.ok_or_else(|| {
                eyre::eyre!(
                    "missing expected_tree for directory recycle '{}'",
                    full_path.display()
                )
            })?;
            let exists = tree.verify_directory_subset_with_progress(
                &full_path,
                cancellation,
                &mut |verified| {
                    if let Some(live) = live_progress {
                        live.record_verified_files(root_handle.as_deref(), verified);
                    }
                },
            )?;
            if !exists {
                return Ok(());
            }
            RecyclePath::from_root_join(full_path).send_to_recycle_bin()?;
            if let Some(live) = live_progress {
                live.record_deleted_files(root_handle.as_deref(), file_count.max(1), size_bytes);
            }
            Ok(())
        }
        DeleteActionV2::PermanentDeleteDirectory => {
            let tree = expected_tree.ok_or_else(|| {
                eyre::eyre!(
                    "missing expected_tree for permanent directory deletion '{}'",
                    full_path.display()
                )
            })?;
            tree.remove_verified_permanently_with_progress(
                &full_path,
                cancellation,
                &mut |verified| {
                    if let Some(live) = live_progress {
                        live.record_verified_files(root_handle.as_deref(), verified);
                    }
                },
                &mut |files, bytes| {
                    if let Some(live) = live_progress {
                        live.record_deleted_files(root_handle.as_deref(), files, bytes);
                    }
                },
            )
        }
        DeleteActionV2::SkipExcluded | DeleteActionV2::SkipPlanError => Ok(()),
    }
}

fn ensure_file_target(path: &Path, reject_reparse: bool) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to inspect file '{}' before deletion",
                    path.display()
                )
            });
        }
    };
    if reject_reparse && (meta.file_type().is_symlink() || is_reparse_point(&meta)) {
        bail!(
            "refusing to recycle symlink or NTFS reparse point '{}'",
            path.display()
        );
    }
    if meta.is_dir() && !meta.file_type().is_symlink() {
        bail!(
            "refusing to execute file deletion on directory '{}'",
            path.display()
        );
    }
    Ok(true)
}

fn target_matches_v2(
    target: &TargetPrefix,
    entry: &DeleteEntryV2,
    roots: &HashMap<DeleteRootId, ValidatedRootV2>,
) -> bool {
    if target.matches(&entry.relative_path) {
        return true;
    }
    if let Some(info) = roots.get(&entry.root_id)
        && let Some(label) = &info.label
    {
        let labeled = RelativePath::from_relative_path(Path::new(&format!(
            "{label}/{}",
            entry.relative_path.as_str()
        )));
        if target.matches(&labeled) {
            return true;
        }
    }
    false
}

fn should_skip_delete_v2(
    entry: &DeleteEntryV2,
    targets: &[TargetPrefix],
    roots: &HashMap<DeleteRootId, ValidatedRootV2>,
    completed_set: &HashSet<ReconcileEntryId>,
    counters: &mut DeleteApplyCounters,
    roots_with_skips: &mut HashSet<DeleteRootId>,
) -> bool {
    if !targets.is_empty()
        && !targets
            .iter()
            .any(|target| target_matches_v2(target, entry, roots))
    {
        counters.skipped_untargeted = counters.skipped_untargeted.saturating_add(1);
        roots_with_skips.insert(entry.root_id);
        return true;
    }
    match entry.action {
        DeleteActionV2::SkipExcluded => {
            counters.skipped_excluded = counters.skipped_excluded.saturating_add(1);
            roots_with_skips.insert(entry.root_id);
            return true;
        }
        DeleteActionV2::SkipPlanError => {
            counters.skipped_plan_errors = counters.skipped_plan_errors.saturating_add(1);
            roots_with_skips.insert(entry.root_id);
            return true;
        }
        DeleteActionV2::RecycleFile
        | DeleteActionV2::PermanentDeleteFile
        | DeleteActionV2::RecycleDirectory
        | DeleteActionV2::PermanentDeleteDirectory => {}
    }
    if completed_set.contains(&entry.id) {
        counters.resumed_already_completed = counters.resumed_already_completed.saturating_add(1);
        return true;
    }
    false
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
    failed_roots: &mut HashSet<DeleteRootId>,
    counters: &mut DeleteApplyCounters,
    progress: &mut ReconcileProgressTracker,
    live_progress: Option<&DeleteApplyLiveProgress>,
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

    let succeeded = outcome.result.is_ok();
    if let Some(live) = live_progress {
        live.entry_finished(&outcome.active_label, outcome.root_id, succeeded);
    }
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
            if let Some(root_id) = outcome.root_id {
                failed_roots.insert(root_id);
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
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                continue;
            }
            if meta.is_dir() {
                dirs.push(path.clone());
                stack.push(path);
            }
        }
    }
    dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    let mut pruned: u64 = 0;
    for dir in dirs {
        if fs::remove_dir(&dir).is_ok() {
            pruned = pruned.saturating_add(1);
        }
    }
    Ok(pruned)
}
