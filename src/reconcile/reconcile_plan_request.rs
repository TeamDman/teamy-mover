use super::destination_path::DestinationPath;
use super::exclude_prefix::ExcludePrefix;
use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::file_metadata_snapshot::FileMetadataSnapshot;
use super::file_metadata_snapshot::named_streams_differ;
use super::oracle_path::OraclePath;
use super::plan_file_path::PlanFilePath;
use super::preservation_policy::PreservationPolicy;
use super::quarantine_config::QuarantineConfig;
use super::reconcile_action::ReconcileAction;
use super::reconcile_entry::ReconcileEntry;
use super::reconcile_entry_id::ReconcileEntryId;
use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_report::ReconcilePlanReport;
use super::reconcile_plan_summary::ReconcilePlanSummary;
use super::reconcile_plan_v2::RECONCILE_PLAN_V2;
use super::reconcile_plan_v2::ReconcilePlanV2;
use super::reconcile_progress_tracker::ReconcileProgressTracker;
use super::reconcile_timestamp::ReconcileTimestamp;
use super::relative_path::RelativePath;
use super::write_policy::WritePolicy;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use teamy_cancellation::CancellationScope;
use tokio::task::JoinSet;

/// Serializable domain request to build a read-only byte- and metadata-compared reconcile plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcilePlanRequest {
    pub oracle_root: OraclePath,
    pub destination_root: DestinationPath,
    pub plan_file: PlanFilePath,
    pub quarantine: QuarantineConfig,
    pub write_policy: WritePolicy,
    pub preservation: PreservationPolicy,
    pub exclude_prefixes: Vec<ExcludePrefix>,
    #[facet(default)]
    pub fail_fast: bool,
}

struct PlanEntryTaskOutcome {
    entry_id: ReconcileEntryId,
    relative_path: RelativePath,
    oracle_size_hint: u64,
    result: Result<ReconcileEntry>,
}

struct PlanOutcomeCollector<'a> {
    entries: &'a mut Vec<ReconcileEntry>,
    plan_errors: &'a mut Vec<ReconcileFailure>,
    progress: &'a mut ReconcileProgressTracker,
    fail_fast: bool,
    cancellation_scope: &'a CancellationScope,
    first_error: &'a mut Option<eyre::Report>,
}

struct SharedPlanConfig {
    oracle_root: OraclePath,
    destination_root: DestinationPath,
    exclude_prefixes: Vec<ExcludePrefix>,
    preservation: PreservationPolicy,
}

fn default_worker_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(8)
        .clamp(4, 32)
}

impl ReconcilePlanRequest {
    /// Execute the read-only plan scan asynchronously with bounded parallelism and clean drain.
    ///
    /// # Errors
    /// Returns an error if roots are invalid, IO fails, or cancellation is requested.
    pub async fn execute_async(
        &self,
        cancellation_scope: &CancellationScope,
    ) -> Result<ReconcilePlanReport> {
        if !self.oracle_root.is_dir() {
            bail!(
                "oracle_root '{}' does not exist or is not a directory",
                self.oracle_root.display()
            );
        }
        if !self.destination_root.is_dir() {
            bail!(
                "destination_root '{}' does not exist or is not a directory",
                self.destination_root.display()
            );
        }

        let oracle_root = self.oracle_root.canonicalize()?;
        let destination_root = self.destination_root.canonicalize()?;
        if oracle_root.as_path() == destination_root.as_path() {
            bail!("oracle_root and destination_root must not be the same directory");
        }

        let walk_oracle = oracle_root.clone();
        let walk_scope = cancellation_scope.clone();
        let (oracle_files, total_bytes, skipped_symlinks) =
            tokio::task::spawn_blocking(move || collect_oracle_files(&walk_oracle, &walk_scope))
                .await
                .wrap_err("oracle directory walk task failed")??;

        let total_files = oracle_files.len() as u64;
        let concurrency = default_worker_concurrency();
        tracing::info!(
            total_files,
            total_bytes,
            skipped_symlinks = skipped_symlinks.len(),
            concurrency,
            "Starting parallel reconcile plan scan"
        );

        let shared = Arc::new(SharedPlanConfig {
            oracle_root: oracle_root.clone(),
            destination_root: destination_root.clone(),
            exclude_prefixes: self.exclude_prefixes.clone(),
            preservation: self.preservation,
        });

        let mut join_set: JoinSet<PlanEntryTaskOutcome> = JoinSet::new();
        let mut entries = Vec::with_capacity(oracle_files.len());
        let mut plan_errors: Vec<ReconcileFailure> = Vec::new();
        let mut progress = ReconcileProgressTracker::new("plan", total_files, total_bytes);
        let mut first_error: Option<eyre::Report> = None;

        for (idx, relative_path) in oracle_files.into_iter().enumerate() {
            if cancellation_scope.is_cancelled() || first_error.is_some() {
                break;
            }
            while join_set.len() >= concurrency {
                if let Some(joined) = join_set.join_next().await {
                    let mut collector = PlanOutcomeCollector {
                        entries: &mut entries,
                        plan_errors: &mut plan_errors,
                        progress: &mut progress,
                        fail_fast: self.fail_fast,
                        cancellation_scope,
                        first_error: &mut first_error,
                    };
                    collect_plan_join_result(joined, &mut collector);
                    if first_error.is_some() {
                        break;
                    }
                }
            }
            if cancellation_scope.is_cancelled() || first_error.is_some() {
                break;
            }

            let id = ReconcileEntryId::new((idx as u64).saturating_add(1));
            let cfg = Arc::clone(&shared);
            let scope = cancellation_scope.clone();
            join_set.spawn(async move {
                let oracle_size_hint = cfg
                    .oracle_root
                    .join_relative(&relative_path)
                    .metadata()
                    .map(|meta| meta.len())
                    .unwrap_or(0);
                let result =
                    plan_single_entry_async(cfg, id, relative_path.clone(), scope).await;
                PlanEntryTaskOutcome {
                    entry_id: id,
                    relative_path,
                    oracle_size_hint,
                    result,
                }
            });
        }

        // Always drain all in-flight tasks cleanly before exiting or returning an error.
        while let Some(joined) = join_set.join_next().await {
            let mut collector = PlanOutcomeCollector {
                entries: &mut entries,
                plan_errors: &mut plan_errors,
                progress: &mut progress,
                fail_fast: self.fail_fast,
                cancellation_scope,
                first_error: &mut first_error,
            };
            collect_plan_join_result(joined, &mut collector);
        }
        progress.emit();

        if let Some(err) = first_error {
            return Err(err);
        }
        cancellation_scope.bail_if_cancelled()?;

        entries.sort_by_key(|entry| entry.id);
        plan_errors.sort_by_key(|failure| failure.entry_id);

        let mut summary = ReconcilePlanSummary {
            total_oracle_files: total_files,
            skipped_symlink_count: skipped_symlinks.len() as u64,
            ..ReconcilePlanSummary::default()
        };
        let mut differing_preview = Vec::new();
        let mut metadata_only_preview = Vec::new();
        for entry in &entries {
            accumulate_entry_summary(
                entry,
                &mut summary,
                &mut differing_preview,
                &mut metadata_only_preview,
            );
        }
        let plan_errors_preview = plan_errors.iter().take(50).cloned().collect();

        let plan = ReconcilePlanV2 {
            version: RECONCILE_PLAN_V2,
            created_at: ReconcileTimestamp::now(),
            oracle_root,
            destination_root,
            quarantine: self.quarantine.clone(),
            write_policy: self.write_policy,
            preservation: self.preservation,
            exclude_prefixes: self.exclude_prefixes.clone(),
            skipped_symlinks: skipped_symlinks.clone(),
            plan_errors,
            summary: summary.clone(),
            entries,
        };
        plan.save_atomic(&self.plan_file)?;

        Ok(ReconcilePlanReport {
            plan_file: self.plan_file.clone(),
            oracle_root: plan.oracle_root,
            destination_root: plan.destination_root,
            quarantine: plan.quarantine,
            write_policy: plan.write_policy,
            preservation: plan.preservation,
            summary,
            differing_preview,
            metadata_only_preview,
            plan_errors_preview,
            skipped_symlinks,
        })
    }

    /// Execute the plan scan synchronously (convenience wrapper for tests/sync callers).
    ///
    /// # Errors
    /// Returns an error if roots are invalid, IO fails, or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<ReconcilePlanReport> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            return tokio::task::block_in_place(|| {
                handle.block_on(self.execute_async(cancellation_scope))
            });
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .wrap_err("failed to build tokio runtime for reconcile plan")?;
        runtime.block_on(self.execute_async(cancellation_scope))
    }
}

fn collect_plan_join_result(
    joined: std::result::Result<PlanEntryTaskOutcome, tokio::task::JoinError>,
    collector: &mut PlanOutcomeCollector<'_>,
) {
    let outcome = match joined {
        Ok(outcome) => outcome,
        Err(join_err) => {
            if collector.first_error.is_none() {
                *collector.first_error =
                    Some(eyre::eyre!("reconcile plan worker panicked: {join_err}"));
            }
            return;
        }
    };

    match outcome.result {
        Ok(entry) => {
            collector.progress.record(entry.oracle_size);
            collector.entries.push(entry);
        }
        Err(err) => {
            if collector.cancellation_scope.is_cancelled() {
                return;
            }
            collector.progress.record(outcome.oracle_size_hint);
            if collector.fail_fast {
                if collector.first_error.is_none() {
                    *collector.first_error = Some(err);
                }
                return;
            }
            let error_text = format!("{err:#}");
            tracing::warn!(
                entry_id = ?outcome.entry_id,
                relative_path = outcome.relative_path.as_str(),
                error = %error_text,
                "Skipping entry during planning due to error"
            );
            collector.plan_errors.push(ReconcileFailure {
                entry_id: outcome.entry_id,
                relative_path: outcome.relative_path.clone(),
                error: error_text,
            });
            collector.entries.push(ReconcileEntry {
                id: outcome.entry_id,
                relative_path: outcome.relative_path,
                action: ReconcileAction::SkipPlanError,
                content_differs: false,
                timestamps_differ: false,
                attributes_differ: false,
                streams_differ: false,
                oracle_size: outcome.oracle_size_hint,
                destination_size: None,
                first_diff_offset: None,
                equal_bytes: 0,
                oracle_created_unix_nanos: None,
                destination_created_unix_nanos: None,
                oracle_modified_unix_nanos: None,
                destination_modified_unix_nanos: None,
                oracle_attributes: None,
                destination_attributes: None,
                oracle_streams: Vec::new(),
                destination_streams: Vec::new(),
            });
        }
    }
}

fn accumulate_entry_summary(
    entry: &ReconcileEntry,
    summary: &mut ReconcilePlanSummary,
    differing_preview: &mut Vec<RelativePath>,
    metadata_only_preview: &mut Vec<RelativePath>,
) {
    match entry.action {
        ReconcileAction::SkipExcluded => {
            summary.excluded_count = summary.excluded_count.saturating_add(1);
        }
        ReconcileAction::SkipPlanError => {
            summary.plan_error_count = summary.plan_error_count.saturating_add(1);
        }
        ReconcileAction::CreateMissing => {
            summary.missing_count = summary.missing_count.saturating_add(1);
            summary.total_bytes_to_copy = summary
                .total_bytes_to_copy
                .saturating_add(entry.oracle_size);
        }
        ReconcileAction::OverwriteDiffering => {
            summary.differing_count = summary.differing_count.saturating_add(1);
            summary.total_bytes_to_copy = summary
                .total_bytes_to_copy
                .saturating_add(entry.oracle_size);
            if let Some(dest_size) = entry.destination_size {
                summary.total_bytes_quarantine =
                    summary.total_bytes_quarantine.saturating_add(dest_size);
            }
            if differing_preview.len() < 50 {
                differing_preview.push(entry.relative_path.clone());
            }
        }
        ReconcileAction::UpdateMetadataOnly => {
            summary.metadata_only_count = summary.metadata_only_count.saturating_add(1);
            summary.total_bytes_identical = summary
                .total_bytes_identical
                .saturating_add(entry.oracle_size);
            if metadata_only_preview.len() < 50 {
                metadata_only_preview.push(entry.relative_path.clone());
            }
        }
        ReconcileAction::SkipIdentical => {
            summary.identical_count = summary.identical_count.saturating_add(1);
            summary.total_bytes_identical = summary
                .total_bytes_identical
                .saturating_add(entry.oracle_size);
        }
    }
}

fn collect_oracle_files(
    oracle_root: &OraclePath,
    cancellation_scope: &CancellationScope,
) -> Result<(Vec<RelativePath>, u64, Vec<RelativePath>)> {
    let root_path = oracle_root.as_path();
    let mut files = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut symlinks = Vec::new();
    let mut stack = vec![root_path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        cancellation_scope.bail_if_cancelled()?;
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&dir)
            .with_context(|| format!("failed to read oracle directory '{}'", dir.display()))?
        {
            let entry = entry.with_context(|| {
                format!("failed to read directory entry in '{}'", dir.display())
            })?;
            children.push(entry.path());
        }
        children.sort();

        for path in children {
            cancellation_scope.bail_if_cancelled()?;
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("failed to inspect oracle path '{}'", path.display()))?;
            let rel = path.strip_prefix(root_path).with_context(|| {
                format!(
                    "oracle path '{}' escaped oracle root '{}'",
                    path.display(),
                    root_path.display()
                )
            })?;
            let rel_path = RelativePath::from_relative_path(rel);
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                symlinks.push(rel_path);
            } else if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                files.push(rel_path);
            }
        }
    }

    files.sort();
    symlinks.sort();
    Ok((files, total_bytes, symlinks))
}

async fn plan_single_entry_async(
    cfg: Arc<SharedPlanConfig>,
    id: ReconcileEntryId,
    relative_path: RelativePath,
    cancellation_scope: CancellationScope,
) -> Result<ReconcileEntry> {
    cancellation_scope.bail_if_cancelled()?;
    let oracle = cfg.oracle_root.join_relative(&relative_path);
    let destination = cfg.destination_root.join_relative(&relative_path);
    let include_streams = cfg.preservation.streams;

    let oracle_clone = oracle.clone();
    let dest_clone = destination.clone();
    let is_excluded = cfg
        .exclude_prefixes
        .iter()
        .any(|prefix| prefix.matches(&relative_path));

    let (oracle_size, oracle_meta, dest_probe) = tokio::task::spawn_blocking(move || -> Result<_> {
        let oracle_size = oracle_clone
            .metadata()
            .with_context(|| {
                format!(
                    "failed to stat oracle file '{}'",
                    oracle_clone.as_path().display()
                )
            })?
            .len();
        let oracle_meta = FileMetadataSnapshot::capture(&oracle_clone, include_streams)?;
        if is_excluded {
            return Ok((oracle_size, oracle_meta, None));
        }
        match fs::symlink_metadata(dest_clone.as_path()) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok((oracle_size, oracle_meta, None))
            }
            Err(err) => Err(err).with_context(|| {
                format!(
                    "failed to inspect destination '{}'",
                    dest_clone.as_path().display()
                )
            }),
            Ok(dest_fs_meta) => {
                let dest_meta = FileMetadataSnapshot::capture(&dest_clone, include_streams)?;
                let stream_diff = include_streams
                    && named_streams_differ(
                        &oracle_clone,
                        &dest_clone,
                        &oracle_meta.named_streams,
                        &dest_meta.named_streams,
                    )?;
                Ok((
                    oracle_size,
                    oracle_meta,
                    Some((dest_fs_meta.len(), dest_meta, stream_diff)),
                ))
            }
        }
    })
    .await
    .wrap_err("plan metadata worker failed")??;

    if is_excluded {
        return Ok(ReconcileEntry {
            id,
            relative_path,
            action: ReconcileAction::SkipExcluded,
            content_differs: false,
            timestamps_differ: false,
            attributes_differ: false,
            streams_differ: false,
            oracle_size,
            destination_size: None,
            first_diff_offset: None,
            equal_bytes: 0,
            oracle_created_unix_nanos: oracle_meta.created_unix_nanos,
            destination_created_unix_nanos: None,
            oracle_modified_unix_nanos: oracle_meta.modified_unix_nanos,
            destination_modified_unix_nanos: None,
            oracle_attributes: oracle_meta.windows_attributes,
            destination_attributes: None,
            oracle_streams: oracle_meta.named_streams,
            destination_streams: Vec::new(),
        });
    }

    let Some((destination_size, dest_meta, stream_diff)) = dest_probe else {
        return Ok(ReconcileEntry {
            id,
            relative_path,
            action: ReconcileAction::CreateMissing,
            content_differs: true,
            timestamps_differ: cfg.preservation.timestamps,
            attributes_differ: cfg.preservation.attributes,
            streams_differ: cfg.preservation.streams && !oracle_meta.named_streams.is_empty(),
            oracle_size,
            destination_size: None,
            first_diff_offset: None,
            equal_bytes: 0,
            oracle_created_unix_nanos: oracle_meta.created_unix_nanos,
            destination_created_unix_nanos: None,
            oracle_modified_unix_nanos: oracle_meta.modified_unix_nanos,
            destination_modified_unix_nanos: None,
            oracle_attributes: oracle_meta.windows_attributes,
            destination_attributes: None,
            oracle_streams: oracle_meta.named_streams,
            destination_streams: Vec::new(),
        });
    };

    let ts_diff = cfg.preservation.timestamps && oracle_meta.timestamps_differ_from(&dest_meta);
    let attr_diff = cfg.preservation.attributes && oracle_meta.attributes_differ_from(&dest_meta);
    let compare = FileByteCompareRequest::new(&oracle, &destination);
    let (content_differs, first_diff_offset, equal_bytes) =
        match compare.execute_async(Some(&cancellation_scope)).await? {
            FileByteCompareResult::Identical => (false, None, oracle_size),
            FileByteCompareResult::Differ {
                first_diff_offset,
                equal_bytes,
            } => (true, Some(first_diff_offset), equal_bytes),
        };

    let action = if content_differs {
        ReconcileAction::OverwriteDiffering
    } else if ts_diff || attr_diff || stream_diff {
        ReconcileAction::UpdateMetadataOnly
    } else {
        ReconcileAction::SkipIdentical
    };

    Ok(ReconcileEntry {
        id,
        relative_path,
        action,
        content_differs,
        timestamps_differ: ts_diff,
        attributes_differ: attr_diff,
        streams_differ: stream_diff,
        oracle_size,
        destination_size: Some(destination_size),
        first_diff_offset,
        equal_bytes,
        oracle_created_unix_nanos: oracle_meta.created_unix_nanos,
        destination_created_unix_nanos: dest_meta.created_unix_nanos,
        oracle_modified_unix_nanos: oracle_meta.modified_unix_nanos,
        destination_modified_unix_nanos: dest_meta.modified_unix_nanos,
        oracle_attributes: oracle_meta.windows_attributes,
        destination_attributes: dest_meta.windows_attributes,
        oracle_streams: oracle_meta.named_streams,
        destination_streams: dest_meta.named_streams,
    })
}
