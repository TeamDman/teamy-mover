//! Offline-oracle copy-reconcile planner, resumable applier, and byte-level verifier.
//!
//! The oracle tree is strictly read-only: no operation in this module modifies,
//! moves, or deletes any file under `oracle_root`.

use crate::reconcile_metadata::FileMetadataSnapshot;
use crate::reconcile_metadata::apply_attributes;
use crate::reconcile_metadata::apply_timestamps;
use crate::reconcile_metadata::clear_readonly_if_set;
use crate::reconcile_metadata::named_streams_differ;
use crate::reconcile_metadata::snapshot_file_metadata;
use crate::reconcile_metadata::sync_named_streams;
use chrono::Utc;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::collections::HashSet;
use std::fs::File;
use std::fs::OpenOptions;
use std::fs::{self};
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use teamy_cancellation::CancellationScope;

const PLAN_VERSION: u32 = 1;
const STATE_VERSION: u32 = 1;
const COMPARE_CHUNK_BYTES: usize = 256 * 1024;
const PATCH_CHUNK_BYTES: usize = 1024 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(arbitrary::Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum QuarantineMode {
    /// Copy existing destination files to quarantine and byte-verify before overwriting.
    #[default]
    Copy,
    /// Move existing destination files to quarantine via OS rename (same-volume only).
    Rename,
    /// Attempt OS rename first, falling back to byte-verified copy across volumes.
    Auto,
}

#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum QuarantineConfig {
    /// Do not quarantine overwritten destination files.
    #[default]
    Disabled,
    /// Quarantine overwritten destination files into `root` using `mode`.
    Enabled { root: String, mode: QuarantineMode },
}

#[derive(arbitrary::Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum WriteMode {
    /// Write oracle bytes to a sibling temporary file, sync, and rename into place.
    #[default]
    TempRename,
    /// Stream oracle and destination in aligned chunks and write only differing runs in place.
    InPlacePatch,
}

#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ReconcileAction {
    CreateMissing,
    OverwriteDiffering,
    UpdateMetadataOnly,
    SkipIdentical,
    SkipExcluded,
}

#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcilePlan {
    pub version: u32,
    pub created_at: String,
    pub oracle_root: String,
    pub destination_root: String,
    pub quarantine: QuarantineConfig,
    pub write_mode: WriteMode,
    pub preserve_timestamps: bool,
    pub preserve_attributes: bool,
    pub preserve_streams: bool,
    pub exclude_prefixes: Vec<String>,
    pub skipped_symlinks: Vec<String>,
    pub summary: ReconcilePlanSummary,
    pub entries: Vec<ReconcileEntry>,
}

#[derive(Facet, Clone, Debug, Default, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcilePlanSummary {
    pub total_oracle_files: u64,
    pub missing_count: u64,
    pub differing_count: u64,
    pub metadata_only_count: u64,
    pub identical_count: u64,
    pub excluded_count: u64,
    pub skipped_symlink_count: u64,
    pub total_bytes_to_copy: u64,
    pub total_bytes_identical: u64,
    pub total_bytes_quarantine: u64,
}

#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileEntry {
    pub id: u64,
    pub relative_path: String,
    pub action: ReconcileAction,
    pub content_differs: bool,
    pub timestamps_differ: bool,
    pub attributes_differ: bool,
    pub streams_differ: bool,
    pub oracle_size: u64,
    #[facet(default)]
    pub destination_size: Option<u64>,
    #[facet(default)]
    pub first_diff_offset: Option<u64>,
    pub equal_bytes: u64,
    #[facet(default)]
    pub oracle_created_unix_nanos: Option<i64>,
    #[facet(default)]
    pub destination_created_unix_nanos: Option<i64>,
    #[facet(default)]
    pub oracle_modified_unix_nanos: Option<i64>,
    #[facet(default)]
    pub destination_modified_unix_nanos: Option<i64>,
    #[facet(default)]
    pub oracle_attributes: Option<u32>,
    #[facet(default)]
    pub destination_attributes: Option<u32>,
    #[facet(default)]
    pub oracle_streams: Vec<String>,
    #[facet(default)]
    pub destination_streams: Vec<String>,
}

#[derive(Facet, Debug)]
pub struct ReconcilePlanReport {
    pub plan_file: String,
    pub oracle_root: String,
    pub destination_root: String,
    pub quarantine: QuarantineConfig,
    pub write_mode: WriteMode,
    pub preserve_timestamps: bool,
    pub preserve_attributes: bool,
    pub preserve_streams: bool,
    pub summary: ReconcilePlanSummary,
    pub differing_preview: Vec<String>,
    pub metadata_only_preview: Vec<String>,
    pub skipped_symlinks: Vec<String>,
}

#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileFailure {
    pub entry_id: u64,
    pub relative_path: String,
    pub error: String,
}

#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileApplyState {
    pub version: u32,
    pub plan_file: String,
    pub updated_at: String,
    pub completed_ids: Vec<u64>,
    pub failed: Vec<ReconcileFailure>,
}

#[derive(Facet, Debug)]
pub struct ReconcileApplyReport {
    pub plan_file: String,
    pub state_file: String,
    pub completed_total: u64,
    pub applied_this_run: u64,
    pub metadata_only_applied: u64,
    pub resumed_already_completed: u64,
    pub skipped_identical: u64,
    pub skipped_excluded: u64,
    pub skipped_overwrites: u64,
    pub quarantined_this_run: u64,
    pub bytes_written_this_run: u64,
    pub bytes_skipped_equal_in_place: u64,
    pub cancelled: bool,
    pub failed: Vec<ReconcileFailure>,
}

#[derive(Facet, Debug)]
pub struct ReconcileVerifyReport {
    pub plan_file: String,
    pub all_verified: bool,
    pub verified_identical: u64,
    pub skipped_excluded: u64,
    pub missing_at_destination: Vec<String>,
    pub byte_mismatches: Vec<String>,
    pub metadata_mismatches: Vec<String>,
    pub stream_mismatches: Vec<String>,
    pub io_errors: Vec<ReconcileFailure>,
}

#[derive(Debug)]
pub struct ReconcilePlanOptions {
    pub oracle_root: PathBuf,
    pub destination_root: PathBuf,
    pub plan_file: PathBuf,
    pub quarantine: QuarantineConfig,
    pub write_mode: WriteMode,
    pub preserve_timestamps: bool,
    pub preserve_attributes: bool,
    pub preserve_streams: bool,
    pub exclude_prefixes: Vec<String>,
}

#[derive(Debug)]
pub struct ReconcileApplyOptions {
    pub plan_file: PathBuf,
    pub state_file: PathBuf,
    pub only_missing: bool,
    pub fail_fast: bool,
    pub quarantine_mode_override: Option<QuarantineMode>,
    pub write_mode_override: Option<WriteMode>,
}

#[derive(Debug, PartialEq, Eq)]
enum ByteCompareResult {
    Identical,
    Differ {
        first_diff_offset: u64,
        equal_bytes: u64,
    },
}

#[derive(Debug, Default)]
struct WriteMetrics {
    bytes_written: u64,
    bytes_skipped_equal: u64,
}

#[derive(Clone, Copy, Debug)]
struct PreservationPolicy {
    timestamps: bool,
    attributes: bool,
    streams: bool,
}

struct PlanWalkContext<'a> {
    oracle_root: &'a Path,
    destination_root: &'a Path,
    exclude_prefixes: &'a [String],
    policy: PreservationPolicy,
    summary: ReconcilePlanSummary,
    differing_preview: Vec<String>,
    metadata_only_preview: Vec<String>,
}

struct ApplyContext<'a> {
    oracle_root: &'a Path,
    destination_root: &'a Path,
    quarantine: QuarantineConfig,
    write_mode: WriteMode,
    policy: PreservationPolicy,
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

fn timestamps_differ(oracle: &FileMetadataSnapshot, dest: &FileMetadataSnapshot) -> bool {
    let mod_differs = oracle.modified_unix_nanos.is_some()
        && oracle.modified_unix_nanos != dest.modified_unix_nanos;
    #[cfg(windows)]
    let created_differs =
        oracle.created_unix_nanos.is_some() && oracle.created_unix_nanos != dest.created_unix_nanos;
    #[cfg(not(windows))]
    let created_differs = false;
    mod_differs || created_differs
}

fn attributes_differ(oracle: &FileMetadataSnapshot, dest: &FileMetadataSnapshot) -> bool {
    oracle.windows_attributes.is_some() && oracle.windows_attributes != dest.windows_attributes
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

fn read_chunk(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn compare_files_bytes(
    oracle_path: &Path,
    dest_path: &Path,
    cancellation_scope: &CancellationScope,
) -> Result<ByteCompareResult> {
    let mut oracle_file = File::open(oracle_path)
        .with_context(|| format!("failed to open oracle file '{}'", oracle_path.display()))?;
    let mut dest_file = File::open(dest_path)
        .with_context(|| format!("failed to open destination file '{}'", dest_path.display()))?;

    let mut oracle_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
    let mut dest_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
    let mut offset: u64 = 0;
    let mut first_diff: Option<u64> = None;
    let mut equal_bytes: u64 = 0;

    loop {
        cancellation_scope.bail_if_cancelled()?;
        let n_oracle = read_chunk(&mut oracle_file, &mut oracle_buf)
            .with_context(|| format!("failed reading oracle file '{}'", oracle_path.display()))?;
        let n_dest = read_chunk(&mut dest_file, &mut dest_buf).with_context(|| {
            format!("failed reading destination file '{}'", dest_path.display())
        })?;

        if n_oracle == 0 && n_dest == 0 {
            break;
        }

        let common = n_oracle.min(n_dest);
        if oracle_buf[..common] == dest_buf[..common] {
            equal_bytes = equal_bytes.saturating_add(common as u64);
        } else {
            for idx in 0..common {
                if oracle_buf[idx] == dest_buf[idx] {
                    equal_bytes = equal_bytes.saturating_add(1);
                } else if first_diff.is_none() {
                    first_diff = Some(offset.saturating_add(idx as u64));
                }
            }
        }

        if n_oracle != n_dest && first_diff.is_none() {
            first_diff = Some(offset.saturating_add(common as u64));
        }

        offset = offset.saturating_add(n_oracle.max(n_dest) as u64);
    }

    match first_diff {
        None => Ok(ByteCompareResult::Identical),
        Some(first_diff_offset) => Ok(ByteCompareResult::Differ {
            first_diff_offset,
            equal_bytes,
        }),
    }
}

fn write_json_atomic<T>(path: &Path, value: &T) -> Result<()>
where
    T: Facet<'static>,
{
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent directory '{}'", parent.display()))?;
    }
    let json = facet_json::to_string_pretty(value).wrap_err("failed to serialize JSON")?;
    let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("reconcile.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));
    let mut tmp_file = File::create(&tmp_path)
        .with_context(|| format!("failed to create temp file '{}'", tmp_path.display()))?;
    tmp_file
        .write_all(json.as_bytes())
        .with_context(|| format!("failed to write temp file '{}'", tmp_path.display()))?;
    tmp_file
        .write_all(b"\n")
        .with_context(|| format!("failed to finalize temp file '{}'", tmp_path.display()))?;
    tmp_file
        .sync_all()
        .with_context(|| format!("failed to sync temp file '{}'", tmp_path.display()))?;
    drop(tmp_file);
    if path.exists() {
        fs::remove_file(path)
            .with_context(|| format!("failed to replace existing file '{}'", path.display()))?;
    }
    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "failed to rename '{}' to '{}'",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

fn load_plan(plan_file: &Path) -> Result<ReconcilePlan> {
    let raw = fs::read_to_string(plan_file)
        .with_context(|| format!("failed to read reconcile plan '{}'", plan_file.display()))?;
    let plan: ReconcilePlan = facet_json::from_str(&raw)
        .with_context(|| format!("failed to parse reconcile plan '{}'", plan_file.display()))?;
    if plan.version != PLAN_VERSION {
        bail!(
            "unsupported reconcile plan version {} (expected {})",
            plan.version,
            PLAN_VERSION
        );
    }
    Ok(plan)
}

fn load_or_init_state(state_file: &Path, plan_file: &Path) -> Result<ReconcileApplyState> {
    if !state_file.exists() {
        return Ok(ReconcileApplyState {
            version: STATE_VERSION,
            plan_file: plan_file.to_string_lossy().into_owned(),
            updated_at: Utc::now().to_rfc3339(),
            completed_ids: Vec::new(),
            failed: Vec::new(),
        });
    }
    let raw = fs::read_to_string(state_file)
        .with_context(|| format!("failed to read reconcile state '{}'", state_file.display()))?;
    let state: ReconcileApplyState = facet_json::from_str(&raw)
        .with_context(|| format!("failed to parse reconcile state '{}'", state_file.display()))?;
    if state.version != STATE_VERSION {
        bail!(
            "unsupported reconcile state version {} (expected {})",
            state.version,
            STATE_VERSION
        );
    }
    Ok(state)
}

fn copy_file_verified(
    src: &Path,
    dst: &Path,
    cancellation_scope: &CancellationScope,
) -> Result<u64> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory '{}'", parent.display()))?;
    }
    let mut reader =
        File::open(src).with_context(|| format!("failed to open '{}'", src.display()))?;
    let mut writer =
        File::create(dst).with_context(|| format!("failed to create '{}'", dst.display()))?;
    let mut buf = vec![0_u8; PATCH_CHUNK_BYTES];
    let mut total: u64 = 0;

    loop {
        cancellation_scope.bail_if_cancelled()?;
        let n = read_chunk(&mut reader, &mut buf)
            .with_context(|| format!("failed reading '{}'", src.display()))?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .with_context(|| format!("failed writing '{}'", dst.display()))?;
        total = total.saturating_add(n as u64);
    }
    writer
        .sync_all()
        .with_context(|| format!("failed syncing '{}'", dst.display()))?;
    drop(writer);

    match compare_files_bytes(src, dst, cancellation_scope)? {
        ByteCompareResult::Identical => Ok(total),
        ByteCompareResult::Differ {
            first_diff_offset, ..
        } => {
            bail!(
                "post-copy verification failed between '{}' and '{}' at byte offset {}",
                src.display(),
                dst.display(),
                first_diff_offset
            );
        }
    }
}

fn unique_quarantine_path(
    base_quarantine_path: &Path,
    dest_path: &Path,
    cancellation_scope: &CancellationScope,
) -> Result<Option<PathBuf>> {
    if !base_quarantine_path.exists() {
        return Ok(Some(base_quarantine_path.to_path_buf()));
    }
    if compare_files_bytes(dest_path, base_quarantine_path, cancellation_scope)?
        == ByteCompareResult::Identical
    {
        return Ok(None);
    }
    let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let file_name = base_quarantine_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("quarantined");
    Ok(Some(base_quarantine_path.with_file_name(format!(
        "{file_name}.prev-{}-{seq}",
        Utc::now().timestamp()
    ))))
}

fn quarantine_destination(
    dest_path: &Path,
    quarantine_root: &Path,
    relative_path: &str,
    mode: QuarantineMode,
    cancellation_scope: &CancellationScope,
) -> Result<bool> {
    let target = quarantine_root.join(relative_path);
    let Some(quarantine_path) = unique_quarantine_path(&target, dest_path, cancellation_scope)?
    else {
        return Ok(false);
    };
    if let Some(parent) = quarantine_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create quarantine directory '{}'",
                parent.display()
            )
        })?;
    }

    match mode {
        QuarantineMode::Copy => {
            copy_file_verified(dest_path, &quarantine_path, cancellation_scope)?;
            Ok(true)
        }
        QuarantineMode::Rename => {
            fs::rename(dest_path, &quarantine_path).with_context(|| {
                format!(
                    "failed to rename '{}' to quarantine '{}'",
                    dest_path.display(),
                    quarantine_path.display()
                )
            })?;
            Ok(true)
        }
        QuarantineMode::Auto => match fs::rename(dest_path, &quarantine_path) {
            Ok(()) => Ok(true),
            Err(rename_err) => {
                tracing::debug!(
                    error = %rename_err,
                    dest = %dest_path.display(),
                    quarantine = %quarantine_path.display(),
                    "quarantine rename fell back to byte-verified copy"
                );
                copy_file_verified(dest_path, &quarantine_path, cancellation_scope)?;
                Ok(true)
            }
        },
    }
}

fn write_via_temp_rename(
    oracle_path: &Path,
    dest_path: &Path,
    cancellation_scope: &CancellationScope,
) -> Result<WriteMetrics> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create destination directory '{}'",
                parent.display()
            )
        })?;
    }
    let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let file_name = dest_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let tmp_path = dest_path.with_file_name(format!(
        ".teamy-mover-staging-{file_name}-{}-{seq}",
        std::process::id()
    ));

    let write_result = copy_file_verified(oracle_path, &tmp_path, cancellation_scope);
    let bytes_written = match write_result {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if dest_path.exists() {
        clear_readonly_if_set(dest_path)?;
        if let Err(err) = fs::remove_file(dest_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| {
                format!(
                    "failed to remove existing destination '{}' before atomic rename",
                    dest_path.display()
                )
            });
        }
    }

    if let Err(err) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to move staged file '{}' into '{}'",
                tmp_path.display(),
                dest_path.display()
            )
        });
    }

    Ok(WriteMetrics {
        bytes_written,
        bytes_skipped_equal: 0,
    })
}

fn write_in_place_patch(
    oracle_path: &Path,
    dest_path: &Path,
    cancellation_scope: &CancellationScope,
) -> Result<WriteMetrics> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create destination directory '{}'",
                parent.display()
            )
        })?;
    }
    clear_readonly_if_set(dest_path)?;

    let oracle_len = fs::metadata(oracle_path)
        .with_context(|| format!("failed to stat oracle file '{}'", oracle_path.display()))?
        .len();
    let mut oracle_file = File::open(oracle_path)
        .with_context(|| format!("failed to open oracle file '{}'", oracle_path.display()))?;
    let mut dest_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dest_path)
        .with_context(|| {
            format!(
                "failed to open destination file '{}' for in-place patching",
                dest_path.display()
            )
        })?;

    let mut oracle_buf = vec![0_u8; PATCH_CHUNK_BYTES];
    let mut dest_buf = vec![0_u8; PATCH_CHUNK_BYTES];
    let mut offset: u64 = 0;
    let mut bytes_written: u64 = 0;
    let mut bytes_skipped_equal: u64 = 0;

    loop {
        cancellation_scope.bail_if_cancelled()?;
        let n_oracle = read_chunk(&mut oracle_file, &mut oracle_buf)
            .with_context(|| format!("failed reading oracle '{}'", oracle_path.display()))?;
        if n_oracle == 0 {
            break;
        }
        dest_file.seek(SeekFrom::Start(offset)).with_context(|| {
            format!(
                "failed seeking destination '{}' to offset {offset}",
                dest_path.display()
            )
        })?;
        let n_dest = read_chunk(&mut dest_file, &mut dest_buf[..n_oracle])
            .with_context(|| format!("failed reading destination '{}'", dest_path.display()))?;

        if n_dest == n_oracle && oracle_buf[..n_oracle] == dest_buf[..n_oracle] {
            bytes_skipped_equal = bytes_skipped_equal.saturating_add(n_oracle as u64);
        } else {
            dest_file.seek(SeekFrom::Start(offset)).with_context(|| {
                format!(
                    "failed seeking destination '{}' to write offset {offset}",
                    dest_path.display()
                )
            })?;
            dest_file
                .write_all(&oracle_buf[..n_oracle])
                .with_context(|| {
                    format!(
                        "failed writing patch chunk to '{}' at offset {offset}",
                        dest_path.display()
                    )
                })?;
            bytes_written = bytes_written.saturating_add(n_oracle as u64);
        }

        offset = offset.saturating_add(n_oracle as u64);
    }

    dest_file
        .set_len(oracle_len)
        .with_context(|| format!("failed setting length of '{}'", dest_path.display()))?;
    dest_file
        .sync_all()
        .with_context(|| format!("failed syncing '{}'", dest_path.display()))?;

    Ok(WriteMetrics {
        bytes_written,
        bytes_skipped_equal,
    })
}

fn plan_single_entry(
    ctx: &mut PlanWalkContext<'_>,
    id: u64,
    relative_path: String,
    cancellation_scope: &CancellationScope,
) -> Result<ReconcileEntry> {
    let oracle_path = ctx.oracle_root.join(&relative_path);
    let oracle_size = fs::metadata(&oracle_path)
        .with_context(|| format!("failed to stat oracle file '{}'", oracle_path.display()))?
        .len();
    let oracle_meta = snapshot_file_metadata(&oracle_path, ctx.policy.streams)?;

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

    let dest_path = ctx.destination_root.join(&relative_path);
    match fs::symlink_metadata(&dest_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ctx.summary.missing_count = ctx.summary.missing_count.saturating_add(1);
            ctx.summary.total_bytes_to_copy =
                ctx.summary.total_bytes_to_copy.saturating_add(oracle_size);
            Ok(ReconcileEntry {
                id,
                relative_path,
                action: ReconcileAction::CreateMissing,
                content_differs: true,
                timestamps_differ: ctx.policy.timestamps,
                attributes_differ: ctx.policy.attributes,
                streams_differ: ctx.policy.streams && !oracle_meta.named_streams.is_empty(),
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
        Err(err) => Err(err)
            .with_context(|| format!("failed to inspect destination '{}'", dest_path.display())),
        Ok(dest_meta_fs) => {
            let destination_size = dest_meta_fs.len();
            let dest_meta = snapshot_file_metadata(&dest_path, ctx.policy.streams)?;
            let ts_diff = ctx.policy.timestamps && timestamps_differ(&oracle_meta, &dest_meta);
            let attr_diff = ctx.policy.attributes && attributes_differ(&oracle_meta, &dest_meta);
            let stream_diff = ctx.policy.streams
                && named_streams_differ(
                    &oracle_path,
                    &dest_path,
                    &oracle_meta.named_streams,
                    &dest_meta.named_streams,
                )?;

            let (content_differs, first_diff_offset, equal_bytes) =
                match compare_files_bytes(&oracle_path, &dest_path, cancellation_scope)? {
                    ByteCompareResult::Identical => (false, None, oracle_size),
                    ByteCompareResult::Differ {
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
                ctx.summary.total_bytes_identical = ctx
                    .summary
                    .total_bytes_identical
                    .saturating_add(oracle_size);
                if ctx.metadata_only_preview.len() < 50 {
                    ctx.metadata_only_preview.push(relative_path.clone());
                }
                ReconcileAction::UpdateMetadataOnly
            } else {
                ctx.summary.identical_count = ctx.summary.identical_count.saturating_add(1);
                ctx.summary.total_bytes_identical = ctx
                    .summary
                    .total_bytes_identical
                    .saturating_add(oracle_size);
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

/// Build a read-only, byte- and metadata-compared reconcile plan from `oracle_root` to `destination_root`.
///
/// # Errors
/// Returns an error if roots are invalid, IO fails, or cancellation is requested.
pub fn build_plan(
    options: &ReconcilePlanOptions,
    cancellation_scope: &CancellationScope,
) -> Result<ReconcilePlanReport> {
    if !options.oracle_root.is_dir() {
        bail!(
            "oracle_root '{}' does not exist or is not a directory",
            options.oracle_root.display()
        );
    }
    if !options.destination_root.is_dir() {
        bail!(
            "destination_root '{}' does not exist or is not a directory",
            options.destination_root.display()
        );
    }

    let oracle_root = fs::canonicalize(&options.oracle_root).with_context(|| {
        format!(
            "failed to canonicalize oracle_root '{}'",
            options.oracle_root.display()
        )
    })?;
    let destination_root = fs::canonicalize(&options.destination_root).with_context(|| {
        format!(
            "failed to canonicalize destination_root '{}'",
            options.destination_root.display()
        )
    })?;
    if oracle_root == destination_root {
        bail!("oracle_root and destination_root must not be the same directory");
    }

    let exclude_prefixes: Vec<String> = options
        .exclude_prefixes
        .iter()
        .map(|prefix| normalize_exclude_prefix(prefix))
        .filter(|prefix| !prefix.is_empty())
        .collect();
    let (oracle_files, skipped_symlinks) = collect_oracle_files(&oracle_root, cancellation_scope)?;

    let mut ctx = PlanWalkContext {
        oracle_root: &oracle_root,
        destination_root: &destination_root,
        exclude_prefixes: &exclude_prefixes,
        policy: PreservationPolicy {
            timestamps: options.preserve_timestamps,
            attributes: options.preserve_attributes,
            streams: options.preserve_streams,
        },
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
    let plan = ReconcilePlan {
        version: PLAN_VERSION,
        created_at: Utc::now().to_rfc3339(),
        oracle_root: oracle_root.to_string_lossy().into_owned(),
        destination_root: destination_root.to_string_lossy().into_owned(),
        quarantine: options.quarantine.clone(),
        write_mode: options.write_mode,
        preserve_timestamps: options.preserve_timestamps,
        preserve_attributes: options.preserve_attributes,
        preserve_streams: options.preserve_streams,
        exclude_prefixes,
        skipped_symlinks: skipped_symlinks.clone(),
        summary: summary.clone(),
        entries,
    };
    write_json_atomic(&options.plan_file, &plan)?;

    Ok(ReconcilePlanReport {
        plan_file: options.plan_file.to_string_lossy().into_owned(),
        oracle_root: plan.oracle_root,
        destination_root: plan.destination_root,
        quarantine: plan.quarantine,
        write_mode: plan.write_mode,
        preserve_timestamps: plan.preserve_timestamps,
        preserve_attributes: plan.preserve_attributes,
        preserve_streams: plan.preserve_streams,
        summary,
        differing_preview,
        metadata_only_preview,
        skipped_symlinks,
    })
}

fn verify_entry_post_apply(
    oracle_path: &Path,
    dest_path: &Path,
    relative_path: &str,
    policy: PreservationPolicy,
    cancellation_scope: &CancellationScope,
) -> Result<()> {
    if let ByteCompareResult::Differ {
        first_diff_offset, ..
    } = compare_files_bytes(oracle_path, dest_path, cancellation_scope)?
    {
        bail!("post-apply byte mismatch for '{relative_path}' at offset {first_diff_offset}");
    }
    let oracle_meta = snapshot_file_metadata(oracle_path, policy.streams)?;
    let dest_meta = snapshot_file_metadata(dest_path, policy.streams)?;
    if policy.timestamps && timestamps_differ(&oracle_meta, &dest_meta) {
        bail!("post-apply timestamp mismatch for '{relative_path}'");
    }
    if policy.attributes && attributes_differ(&oracle_meta, &dest_meta) {
        bail!("post-apply attribute mismatch for '{relative_path}'");
    }
    if policy.streams
        && named_streams_differ(
            oracle_path,
            dest_path,
            &oracle_meta.named_streams,
            &dest_meta.named_streams,
        )?
    {
        bail!("post-apply alternate data stream mismatch for '{relative_path}'");
    }
    Ok(())
}

fn apply_single_entry(
    ctx: &ApplyContext<'_>,
    entry: &ReconcileEntry,
    cancellation_scope: &CancellationScope,
) -> Result<(bool, WriteMetrics)> {
    let oracle_path = ctx.oracle_root.join(&entry.relative_path);
    let dest_path = ctx.destination_root.join(&entry.relative_path);
    let oracle_meta = snapshot_file_metadata(&oracle_path, ctx.policy.streams)?;

    let mut did_quarantine = false;
    let write_metrics = if entry.action == ReconcileAction::UpdateMetadataOnly {
        WriteMetrics::default()
    } else {
        if dest_path.exists()
            && let QuarantineConfig::Enabled { ref root, mode } = ctx.quarantine
        {
            did_quarantine = quarantine_destination(
                &dest_path,
                Path::new(root),
                &entry.relative_path,
                mode,
                cancellation_scope,
            )?;
        }
        match ctx.write_mode {
            WriteMode::TempRename => {
                write_via_temp_rename(&oracle_path, &dest_path, cancellation_scope)?
            }
            WriteMode::InPlacePatch => {
                write_in_place_patch(&oracle_path, &dest_path, cancellation_scope)?
            }
        }
    };

    if ctx.policy.streams {
        sync_named_streams(&oracle_path, &dest_path)?;
    }
    if ctx.policy.timestamps {
        apply_timestamps(&dest_path, &oracle_meta)?;
    }
    if ctx.policy.attributes {
        apply_attributes(&dest_path, &oracle_meta)?;
    }

    verify_entry_post_apply(
        &oracle_path,
        &dest_path,
        &entry.relative_path,
        ctx.policy,
        cancellation_scope,
    )?;

    Ok((did_quarantine, write_metrics))
}

fn should_skip_entry(
    entry: &ReconcileEntry,
    only_missing: bool,
    completed_set: &HashSet<u64>,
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

/// Apply a saved reconcile plan with resumable state, quarantine, metadata/ADS replication, and post-write verification.
///
/// # Errors
/// Returns an error if the plan or state file cannot be loaded/saved, or if `--fail-fast` hits an error.
pub fn apply_plan(
    options: &ReconcileApplyOptions,
    cancellation_scope: &CancellationScope,
) -> Result<ReconcileApplyReport> {
    let plan = load_plan(&options.plan_file)?;
    let mut state = load_or_init_state(&options.state_file, &options.plan_file)?;
    let mut completed_set: HashSet<u64> = state.completed_ids.iter().copied().collect();
    state.failed.clear();

    let oracle_root = PathBuf::from(&plan.oracle_root);
    let destination_root = PathBuf::from(&plan.destination_root);
    let quarantine = match (plan.quarantine, options.quarantine_mode_override) {
        (QuarantineConfig::Disabled, Some(_)) => {
            bail!("cannot override --quarantine-mode when the plan has quarantine disabled");
        }
        (QuarantineConfig::Disabled, None) => QuarantineConfig::Disabled,
        (QuarantineConfig::Enabled { root, mode }, mode_override) => QuarantineConfig::Enabled {
            root,
            mode: mode_override.unwrap_or(mode),
        },
    };
    let ctx = ApplyContext {
        oracle_root: &oracle_root,
        destination_root: &destination_root,
        quarantine,
        write_mode: options.write_mode_override.unwrap_or(plan.write_mode),
        policy: PreservationPolicy {
            timestamps: plan.preserve_timestamps,
            attributes: plan.preserve_attributes,
            streams: plan.preserve_streams,
        },
    };
    let mut counters = ApplyCounters::default();

    for entry in &plan.entries {
        if cancellation_scope.is_cancelled() {
            counters.cancelled = true;
            break;
        }
        if should_skip_entry(entry, options.only_missing, &completed_set, &mut counters) {
            continue;
        }

        match apply_single_entry(&ctx, entry, cancellation_scope) {
            Ok((did_quarantine, write_metrics)) => {
                if did_quarantine {
                    counters.quarantined_this_run = counters.quarantined_this_run.saturating_add(1);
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
                state.updated_at = Utc::now().to_rfc3339();
                write_json_atomic(&options.state_file, &state)?;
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
                state.updated_at = Utc::now().to_rfc3339();
                write_json_atomic(&options.state_file, &state)?;
                if options.fail_fast {
                    return Err(err);
                }
            }
        }
    }

    state.updated_at = Utc::now().to_rfc3339();
    write_json_atomic(&options.state_file, &state)?;

    Ok(ReconcileApplyReport {
        plan_file: options.plan_file.to_string_lossy().into_owned(),
        state_file: options.state_file.to_string_lossy().into_owned(),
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

/// Independently verify every non-excluded file in a reconcile plan against the oracle
/// (content bytes, timestamps, Windows attributes, and NTFS Alternate Data Streams).
///
/// # Errors
/// Returns an error if the plan cannot be loaded or cancellation is requested.
pub fn verify_plan(
    plan_file: &Path,
    cancellation_scope: &CancellationScope,
) -> Result<ReconcileVerifyReport> {
    let plan = load_plan(plan_file)?;
    let oracle_root = PathBuf::from(&plan.oracle_root);
    let destination_root = PathBuf::from(&plan.destination_root);
    let policy = PreservationPolicy {
        timestamps: plan.preserve_timestamps,
        attributes: plan.preserve_attributes,
        streams: plan.preserve_streams,
    };

    let mut verified_identical: u64 = 0;
    let mut skipped_excluded: u64 = 0;
    let mut missing_at_destination = Vec::new();
    let mut byte_mismatches = Vec::new();
    let mut metadata_mismatches = Vec::new();
    let mut stream_mismatches = Vec::new();
    let mut io_errors = Vec::new();

    for entry in &plan.entries {
        cancellation_scope.bail_if_cancelled()?;
        if entry.action == ReconcileAction::SkipExcluded {
            skipped_excluded = skipped_excluded.saturating_add(1);
            continue;
        }

        let oracle_path = oracle_root.join(&entry.relative_path);
        let dest_path = destination_root.join(&entry.relative_path);
        if !dest_path.exists() {
            missing_at_destination.push(entry.relative_path.clone());
            continue;
        }

        let mut ok = true;
        match compare_files_bytes(&oracle_path, &dest_path, cancellation_scope) {
            Ok(ByteCompareResult::Identical) => {}
            Ok(ByteCompareResult::Differ {
                first_diff_offset, ..
            }) => {
                ok = false;
                byte_mismatches.push(format!(
                    "{} (first diff at byte {})",
                    entry.relative_path, first_diff_offset
                ));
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
            snapshot_file_metadata(&oracle_path, policy.streams),
            snapshot_file_metadata(&dest_path, policy.streams),
        ) {
            (Ok(oracle_meta), Ok(dest_meta)) => {
                if policy.timestamps && timestamps_differ(&oracle_meta, &dest_meta) {
                    ok = false;
                    metadata_mismatches.push(format!("{} (timestamps)", entry.relative_path));
                }
                if policy.attributes && attributes_differ(&oracle_meta, &dest_meta) {
                    ok = false;
                    metadata_mismatches.push(format!("{} (attributes)", entry.relative_path));
                }
                if policy.streams {
                    match named_streams_differ(
                        &oracle_path,
                        &dest_path,
                        &oracle_meta.named_streams,
                        &dest_meta.named_streams,
                    ) {
                        Ok(true) => {
                            ok = false;
                            stream_mismatches.push(entry.relative_path.clone());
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

    let all_verified = missing_at_destination.is_empty()
        && byte_mismatches.is_empty()
        && metadata_mismatches.is_empty()
        && stream_mismatches.is_empty()
        && io_errors.is_empty();

    Ok(ReconcileVerifyReport {
        plan_file: plan_file.to_string_lossy().into_owned(),
        all_verified,
        verified_identical,
        skipped_excluded,
        missing_at_destination,
        byte_mismatches,
        metadata_mismatches,
        stream_mismatches,
        io_errors,
    })
}
