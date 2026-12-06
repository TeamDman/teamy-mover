use super::destination_path::DestinationPath;
use super::file_byte_compare_request::FileByteCompareRequest;
use super::file_byte_compare_request::FileByteCompareResult;
use super::file_metadata_snapshot::FileMetadataSnapshot;
use super::file_metadata_snapshot::named_streams_differ;
use super::oracle_path::OraclePath;
use super::preservation_policy::PreservationPolicy;
use super::quarantine_config::QuarantineConfig;
use super::reconcile_action::ReconcileAction;
use super::reconcile_entry::ReconcileEntry;
use super::reconcile_plan_report::ReconcilePlanReport;
use super::reconcile_plan_summary::ReconcilePlanSummary;
use super::reconcile_plan_v1::RECONCILE_PLAN_V1;
use super::reconcile_plan_v1::ReconcilePlanV1;
use super::write_mode::WriteMode;
use chrono::Utc;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

/// Serializable domain request to build a read-only byte- and metadata-compared reconcile plan.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcilePlanRequest {
    pub oracle_root: String,
    pub destination_root: String,
    pub plan_file: String,
    pub quarantine: QuarantineConfig,
    pub write_mode: WriteMode,
    pub preservation: PreservationPolicy,
    pub exclude_prefixes: Vec<String>,
}

struct PlanWalkContext<'a> {
    oracle_root: &'a Path,
    destination_root: &'a Path,
    exclude_prefixes: &'a [String],
    preservation: PreservationPolicy,
    summary: ReconcilePlanSummary,
    differing_preview: Vec<String>,
    metadata_only_preview: Vec<String>,
}

impl ReconcilePlanRequest {
    /// Execute the read-only plan scan and atomically persist the versioned plan JSON.
    ///
    /// # Errors
    /// Returns an error if roots are invalid, IO fails, or cancellation is requested.
    pub fn execute(&self, cancellation_scope: &CancellationScope) -> Result<ReconcilePlanReport> {
        let oracle_input = Path::new(&self.oracle_root);
        let destination_input = Path::new(&self.destination_root);
        if !oracle_input.is_dir() {
            bail!(
                "oracle_root '{}' does not exist or is not a directory",
                oracle_input.display()
            );
        }
        if !destination_input.is_dir() {
            bail!(
                "destination_root '{}' does not exist or is not a directory",
                destination_input.display()
            );
        }

        let oracle_root = fs::canonicalize(oracle_input).with_context(|| {
            format!(
                "failed to canonicalize oracle_root '{}'",
                oracle_input.display()
            )
        })?;
        let destination_root = fs::canonicalize(destination_input).with_context(|| {
            format!(
                "failed to canonicalize destination_root '{}'",
                destination_input.display()
            )
        })?;
        if oracle_root == destination_root {
            bail!("oracle_root and destination_root must not be the same directory");
        }

        let exclude_prefixes: Vec<String> = self
            .exclude_prefixes
            .iter()
            .map(|prefix| normalize_exclude_prefix(prefix))
            .filter(|prefix| !prefix.is_empty())
            .collect();
        let (oracle_files, skipped_symlinks) =
            collect_oracle_files(&oracle_root, cancellation_scope)?;

        let mut ctx = PlanWalkContext {
            oracle_root: &oracle_root,
            destination_root: &destination_root,
            exclude_prefixes: &exclude_prefixes,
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
            let id = (idx as u64).saturating_add(1);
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
            created_at: Utc::now().to_rfc3339(),
            oracle_root: oracle_root.to_string_lossy().into_owned(),
            destination_root: destination_root.to_string_lossy().into_owned(),
            quarantine: self.quarantine.clone(),
            write_mode: self.write_mode,
            preservation: self.preservation,
            exclude_prefixes,
            skipped_symlinks: skipped_symlinks.clone(),
            summary: summary.clone(),
            entries,
        };
        plan.save_atomic(Path::new(&self.plan_file))?;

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

fn normalize_relative_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_string()
}

fn normalize_exclude_prefix(prefix: &str) -> String {
    prefix
        .trim()
        .replace('\\', "/")
        .trim_matches('/')
        .to_string()
}

fn is_excluded(relative_path: &str, exclude_prefixes: &[String]) -> bool {
    let rel_lower = relative_path.to_ascii_lowercase();
    exclude_prefixes.iter().any(|prefix| {
        if prefix.is_empty() {
            return false;
        }
        let pref_lower = prefix.to_ascii_lowercase();
        rel_lower == pref_lower || rel_lower.starts_with(&format!("{pref_lower}/"))
    })
}

fn collect_oracle_files(
    oracle_root: &Path,
    cancellation_scope: &CancellationScope,
) -> Result<(Vec<String>, Vec<String>)> {
    let mut files = Vec::new();
    let mut symlinks = Vec::new();
    let mut stack = vec![oracle_root.to_path_buf()];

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
            let rel = path.strip_prefix(oracle_root).with_context(|| {
                format!(
                    "oracle path '{}' escaped oracle root '{}'",
                    path.display(),
                    oracle_root.display()
                )
            })?;
            let rel_str = normalize_relative_path(rel);
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                symlinks.push(rel_str);
            } else if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                files.push(rel_str);
            }
        }
    }

    files.sort();
    symlinks.sort();
    Ok((files, symlinks))
}

fn plan_single_entry(
    ctx: &mut PlanWalkContext<'_>,
    id: u64,
    relative_path: String,
    cancellation_scope: &CancellationScope,
) -> Result<ReconcileEntry> {
    let oracle = OraclePath::from_root_and_relative(ctx.oracle_root, &relative_path);
    let oracle_size = oracle
        .metadata()
        .with_context(|| format!("failed to stat oracle file '{}'", oracle.as_path().display()))?
        .len();
    let oracle_meta = FileMetadataSnapshot::capture(oracle.as_path(), ctx.preservation.streams)?;

    if is_excluded(&relative_path, ctx.exclude_prefixes) {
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

    let destination = DestinationPath::from_root_and_relative(ctx.destination_root, &relative_path);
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
                FileMetadataSnapshot::capture(destination.as_path(), ctx.preservation.streams)?;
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

            let compare = FileByteCompareRequest::new(oracle.as_path(), destination.as_path());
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
