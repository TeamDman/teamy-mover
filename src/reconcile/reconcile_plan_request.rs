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
use super::reconcile_plan_report::ReconcilePlanReport;
use super::reconcile_plan_summary::ReconcilePlanSummary;
use super::reconcile_plan_v1::RECONCILE_PLAN_V1;
use super::reconcile_plan_v1::ReconcilePlanV1;
use super::reconcile_timestamp::ReconcileTimestamp;
use super::relative_path::RelativePath;
use super::write_mode::WriteMode;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

/// Serializable domain request to build a read-only byte- and metadata-compared reconcile plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcilePlanRequest {
    pub oracle_root: OraclePath,
    pub destination_root: DestinationPath,
    pub plan_file: PlanFilePath,
    pub quarantine: QuarantineConfig,
    pub write_mode: WriteMode,
    pub preservation: PreservationPolicy,
    pub exclude_prefixes: Vec<ExcludePrefix>,
}

struct PlanWalkContext<'a> {
    oracle_root: &'a OraclePath,
    destination_root: &'a DestinationPath,
    exclude_prefixes: &'a [ExcludePrefix],
    preservation: PreservationPolicy,
    summary: ReconcilePlanSummary,
    differing_preview: Vec<RelativePath>,
    metadata_only_preview: Vec<RelativePath>,
}

impl ReconcilePlanRequest {
    /// Execute the read-only plan scan and atomically persist the versioned plan JSON.
    ///
    /// # Errors
    /// Returns an error if roots are invalid, IO fails, or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<ReconcilePlanReport> {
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

        let (oracle_files, skipped_symlinks) =
            collect_oracle_files(&oracle_root, cancellation_scope)?;

        let mut ctx = PlanWalkContext {
            oracle_root: &oracle_root,
            destination_root: &destination_root,
            exclude_prefixes: &self.exclude_prefixes,
            preservation: self.preservation,
            summary: ReconcilePlanSummary {
                total_oracle_files: oracle_files.len() as u64,
                skipped_symlink_count: skipped_symlinks.len() as u64,
                ..ReconcilePlanSummary::default()
            },
            differing_preview: Vec::new(),
            metadata_only_preview: Vec::new(),
        };
        let mut entries = Vec::with_capacity(oracle_files.len());
        for (idx, relative_path) in oracle_files.into_iter().enumerate() {
            cancellation_scope.bail_if_cancelled()?;
            let id = ReconcileEntryId::new((idx as u64).saturating_add(1));
            entries.push(plan_single_entry(
                &mut ctx,
                id,
                relative_path,
                cancellation_scope,
            )?);
        }

        let summary = ctx.summary;
        let differing_preview = ctx.differing_preview;
        let metadata_only_preview = ctx.metadata_only_preview;
        let plan = ReconcilePlanV1 {
            version: RECONCILE_PLAN_V1,
            created_at: ReconcileTimestamp::now(),
            oracle_root,
            destination_root,
            quarantine: self.quarantine.clone(),
            write_mode: self.write_mode,
            preservation: self.preservation,
            exclude_prefixes: self.exclude_prefixes.clone(),
            skipped_symlinks: skipped_symlinks.clone(),
            summary: summary.clone(),
            entries,
        };
        plan.save_atomic(&self.plan_file)?;

        Ok(ReconcilePlanReport {
            plan_file: self.plan_file.clone(),
            oracle_root: plan.oracle_root,
            destination_root: plan.destination_root,
            quarantine: plan.quarantine,
            write_mode: plan.write_mode,
            preservation: plan.preservation,
            summary,
            differing_preview,
            metadata_only_preview,
            skipped_symlinks,
        })
    }
}

fn collect_oracle_files(
    oracle_root: &OraclePath,
    cancellation_scope: &CancellationScope,
) -> Result<(Vec<RelativePath>, Vec<RelativePath>)> {
    let root_path = oracle_root.as_path();
    let mut files = Vec::new();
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
                files.push(rel_path);
            }
        }
    }

    files.sort();
    symlinks.sort();
    Ok((files, symlinks))
}

fn plan_single_entry(
    ctx: &mut PlanWalkContext<'_>,
    id: ReconcileEntryId,
    relative_path: RelativePath,
    cancellation_scope: &CancellationScope,
) -> Result<ReconcileEntry> {
    let oracle = ctx.oracle_root.join_relative(&relative_path);
    let oracle_size = oracle
        .metadata()
        .with_context(|| format!("failed to stat oracle file '{}'", oracle.as_path().display()))?
        .len();
    let oracle_meta = FileMetadataSnapshot::capture(&oracle, ctx.preservation.streams)?;

    if ctx
        .exclude_prefixes
        .iter()
        .any(|prefix| prefix.matches(&relative_path))
    {
        ctx.summary.excluded_count = ctx.summary.excluded_count.saturating_add(1);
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

    let destination = ctx.destination_root.join_relative(&relative_path);
    match fs::symlink_metadata(destination.as_path()) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ctx.summary.missing_count = ctx.summary.missing_count.saturating_add(1);
            ctx.summary.total_bytes_to_copy =
                ctx.summary.total_bytes_to_copy.saturating_add(oracle_size);
            Ok(ReconcileEntry {
                id,
                relative_path,
                action: ReconcileAction::CreateMissing,
                content_differs: true,
                timestamps_differ: ctx.preservation.timestamps,
                attributes_differ: ctx.preservation.attributes,
                streams_differ: ctx.preservation.streams && !oracle_meta.named_streams.is_empty(),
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
            })
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to inspect destination '{}'",
                destination.as_path().display()
            )
        }),
        Ok(dest_meta_fs) => {
            let destination_size = dest_meta_fs.len();
            let dest_meta =
                FileMetadataSnapshot::capture(&destination, ctx.preservation.streams)?;
            let ts_diff =
                ctx.preservation.timestamps && oracle_meta.timestamps_differ_from(&dest_meta);
            let attr_diff =
                ctx.preservation.attributes && oracle_meta.attributes_differ_from(&dest_meta);
            let stream_diff = ctx.preservation.streams
                && named_streams_differ(
                    &oracle,
                    &destination,
                    &oracle_meta.named_streams,
                    &dest_meta.named_streams,
                )?;

            let compare = FileByteCompareRequest::new(&oracle, &destination);
            let (content_differs, first_diff_offset, equal_bytes) =
                match compare.execute(cancellation_scope)? {
                    FileByteCompareResult::Identical => (false, None, oracle_size),
                    FileByteCompareResult::Differ {
                        first_diff_offset,
                        equal_bytes,
                    } => (true, Some(first_diff_offset), equal_bytes),
                };

            let action = if content_differs {
                ctx.summary.differing_count = ctx.summary.differing_count.saturating_add(1);
                ctx.summary.total_bytes_to_copy =
                    ctx.summary.total_bytes_to_copy.saturating_add(oracle_size);
                ctx.summary.total_bytes_quarantine = ctx
                    .summary
                    .total_bytes_quarantine
                    .saturating_add(destination_size);
                if ctx.differing_preview.len() < 50 {
                    ctx.differing_preview.push(relative_path.clone());
                }
                ReconcileAction::OverwriteDiffering
            } else if ts_diff || attr_diff || stream_diff {
                ctx.summary.metadata_only_count = ctx.summary.metadata_only_count.saturating_add(1);
                ctx.summary.total_bytes_identical =
                    ctx.summary.total_bytes_identical.saturating_add(oracle_size);
                if ctx.metadata_only_preview.len() < 50 {
                    ctx.metadata_only_preview.push(relative_path.clone());
                }
                ReconcileAction::UpdateMetadataOnly
            } else {
                ctx.summary.identical_count = ctx.summary.identical_count.saturating_add(1);
                ctx.summary.total_bytes_identical =
                    ctx.summary.total_bytes_identical.saturating_add(oracle_size);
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
    }
}
