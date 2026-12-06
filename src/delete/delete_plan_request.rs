use super::delete_action::DeleteAction;
use super::delete_entry::DeleteEntry;
use super::delete_mode::DeleteMode;
use super::delete_plan_report::DeletePlanReport;
use super::delete_plan_summary::DeletePlanSummary;
use super::delete_plan_v1::DELETE_PLAN_V1;
use super::delete_plan_v1::DeletePlanV1;
use super::delete_root_path::DeleteRootPath;
use crate::reconcile::ExcludePrefix;
use crate::reconcile::PlanFilePath;
use crate::reconcile::ReconcileEntryId;
use crate::reconcile::ReconcileFailure;
use crate::reconcile::ReconcileProgressTracker;
use crate::reconcile::ReconcileTimestamp;
use crate::reconcile::RelativePath;
use eyre::Context;
use eyre::Result;
use facet::Facet;
use std::fs;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;
use teamy_cancellation::CancellationScope;

/// Serializable domain request to build a read-only deletion plan (recycle-bin or permanent).
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeletePlanRequest {
    pub root: DeleteRootPath,
    pub plan_file: PlanFilePath,
    pub mode: DeleteMode,
    pub exclude_prefixes: Vec<ExcludePrefix>,
    #[facet(default)]
    pub fail_fast: bool,
}

impl DeletePlanRequest {
    /// Scan `root` read-only (never following symlinks/junctions) and persist a v1 delete plan.
    ///
    /// # Errors
    /// Returns an error if `root` is invalid or protected, IO fails under `--fail-fast`, or cancellation occurs.
    pub async fn execute_async(
        &self,
        cancellation_scope: &CancellationScope,
    ) -> Result<DeletePlanReport> {
        let root = self.root.canonicalize_and_validate()?;
        let walk_root = root.clone();
        let mode = self.mode;
        let exclude_prefixes = self.exclude_prefixes.clone();
        let fail_fast = self.fail_fast;
        let walk_scope = cancellation_scope.clone();

        let (entries, plan_errors, skipped_symlinks, summary) = tokio::task::spawn_blocking(
            move || -> Result<_> {
                collect_delete_entries(&walk_root, mode, &exclude_prefixes, fail_fast, &walk_scope)
            },
        )
        .await
        .wrap_err("delete plan scan task failed")??;

        let plan_errors_preview = plan_errors.iter().take(50).cloned().collect();
        let plan = DeletePlanV1 {
            version: DELETE_PLAN_V1,
            created_at: ReconcileTimestamp::now(),
            root: root.clone(),
            mode,
            exclude_prefixes: self.exclude_prefixes.clone(),
            skipped_symlinks: skipped_symlinks.clone(),
            plan_errors,
            summary: summary.clone(),
            entries,
        };
        plan.save_atomic(&self.plan_file)?;

        Ok(DeletePlanReport {
            plan_file: self.plan_file.clone(),
            root,
            mode,
            summary,
            plan_errors_preview,
            skipped_symlinks,
        })
    }

    /// Synchronous convenience wrapper for tests and sync callers.
    ///
    /// # Errors
    /// Returns an error if scanning or persisting the delete plan fails.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<DeletePlanReport> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            return tokio::task::block_in_place(|| {
                handle.block_on(self.execute_async(cancellation_scope))
            });
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .wrap_err("failed to build tokio runtime for delete plan")?;
        runtime.block_on(self.execute_async(cancellation_scope))
    }
}

fn collect_delete_entries(
    root: &DeleteRootPath,
    mode: DeleteMode,
    exclude_prefixes: &[ExcludePrefix],
    fail_fast: bool,
    cancellation_scope: &CancellationScope,
) -> Result<(
    Vec<DeleteEntry>,
    Vec<ReconcileFailure>,
    Vec<RelativePath>,
    DeletePlanSummary,
)> {
    let mut stack: Vec<PathBuf> = vec![root.as_path().to_path_buf()];
    let mut files: Vec<(RelativePath, PathBuf)> = Vec::new();
    let mut skipped_symlinks: Vec<RelativePath> = Vec::new();
    let mut plan_errors: Vec<ReconcileFailure> = Vec::new();
    let mut total_bytes: u64 = 0;

    while let Some(dir) = stack.pop() {
        cancellation_scope.bail_if_cancelled()?;
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                if fail_fast {
                    return Err(err).with_context(|| {
                        format!("failed to read directory '{}'", dir.display())
                    });
                }
                let rel = dir
                    .strip_prefix(root.as_path())
                    .map(RelativePath::from_relative_path)
                    .unwrap_or_else(|_| RelativePath::from_relative_path(&dir));
                plan_errors.push(ReconcileFailure {
                    entry_id: ReconcileEntryId::new(0),
                    relative_path: rel,
                    error: format!("failed to read directory '{}': {err}", dir.display()),
                });
                continue;
            }
        };

        for entry_res in read_dir {
            cancellation_scope.bail_if_cancelled()?;
            let entry = entry_res.with_context(|| {
                format!("failed reading directory entry in '{}'", dir.display())
            })?;
            let full_path = entry.path();
            let rel_path = full_path
                .strip_prefix(root.as_path())
                .with_context(|| {
                    format!(
                        "failed to compute relative path for '{}' under '{}'",
                        full_path.display(),
                        root.display()
                    )
                })?;
            let relative = RelativePath::from_relative_path(rel_path);

            let meta = match fs::symlink_metadata(&full_path) {
                Ok(meta) => meta,
                Err(err) => {
                    if fail_fast {
                        return Err(err).with_context(|| {
                            format!("failed to stat '{}'", full_path.display())
                        });
                    }
                    plan_errors.push(ReconcileFailure {
                        entry_id: ReconcileEntryId::new(0),
                        relative_path: relative,
                        error: format!("failed to stat '{}': {err}", full_path.display()),
                    });
                    continue;
                }
            };

            // Never follow symlinks or Windows junctions during deletion planning.
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                skipped_symlinks.push(relative);
                continue;
            }
            if meta.is_dir() {
                stack.push(full_path);
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                files.push((relative, full_path));
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    skipped_symlinks.sort();

    let total_files = files.len() as u64;
    let mut progress = ReconcileProgressTracker::new("delete-plan", total_files, total_bytes);
    let mut entries = Vec::with_capacity(files.len());
    let mut summary = DeletePlanSummary {
        total_files,
        skipped_symlink_count: skipped_symlinks.len() as u64,
        plan_error_count: plan_errors.len() as u64,
        ..DeletePlanSummary::default()
    };

    for (idx, (relative, full_path)) in files.into_iter().enumerate() {
        cancellation_scope.bail_if_cancelled()?;
        let id = ReconcileEntryId::new((idx as u64).saturating_add(1));
        let is_excluded = exclude_prefixes
            .iter()
            .any(|prefix| prefix.matches(&relative));
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(meta) => meta,
            Err(err) => {
                if fail_fast {
                    return Err(err).with_context(|| {
                        format!("failed to inspect '{}'", full_path.display())
                    });
                }
                plan_errors.push(ReconcileFailure {
                    entry_id: id,
                    relative_path: relative.clone(),
                    error: format!("failed to inspect '{}': {err}", full_path.display()),
                });
                summary.plan_error_count = summary.plan_error_count.saturating_add(1);
                entries.push(DeleteEntry {
                    id,
                    relative_path: relative,
                    action: DeleteAction::SkipPlanError,
                    size_bytes: 0,
                    created_unix_nanos: None,
                    modified_unix_nanos: None,
                });
                progress.record(0);
                continue;
            }
        };

        let size_bytes = meta.len();
        progress.record(size_bytes);

        let action = if is_excluded {
            summary.excluded_count = summary.excluded_count.saturating_add(1);
            DeleteAction::SkipExcluded
        } else {
            summary.delete_count = summary.delete_count.saturating_add(1);
            summary.total_bytes_to_delete =
                summary.total_bytes_to_delete.saturating_add(size_bytes);
            match mode {
                DeleteMode::RecycleBin => DeleteAction::RecycleFile,
                DeleteMode::Permanent => DeleteAction::PermanentDeleteFile,
            }
        };

        entries.push(DeleteEntry {
            id,
            relative_path: relative,
            action,
            size_bytes,
            created_unix_nanos: system_time_to_nanos(meta.created().ok()),
            modified_unix_nanos: system_time_to_nanos(meta.modified().ok()),
        });
    }

    progress.emit();
    Ok((entries, plan_errors, skipped_symlinks, summary))
}

fn system_time_to_nanos(time: Option<std::time::SystemTime>) -> Option<i128> {
    let time = time?;
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => i128::try_from(dur.as_nanos()).ok(),
        Err(err) => i128::try_from(err.duration().as_nanos())
            .ok()
            .map(|nanos| -nanos),
    }
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}
