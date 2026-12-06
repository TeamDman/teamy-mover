use super::destination_path::DestinationPath;
use super::exclude_prefix::ExcludePrefix;
use super::oracle_path::OraclePath;
use super::plan_file_path::PlanFilePath;
use super::preservation_policy::PreservationPolicy;
use super::quarantine_config::QuarantineConfig;
use super::reconcile_entry::ReconcileEntry;
use super::reconcile_plan_summary::ReconcilePlanSummary;
use super::reconcile_timestamp::ReconcileTimestamp;
use super::relative_path::RelativePath;
use super::write_enabled_path::WriteEnabledPath;
use super::write_mode::WriteMode;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs::File;
use std::fs::{self};
use std::io::Write;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

pub const RECONCILE_PLAN_V1: u32 = 1;
static ATOMIC_WRITE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Version 1 persisted reconcile plan schema. Unknown fields and unsupported versions fail closed.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcilePlanV1 {
    pub version: u32,
    pub created_at: ReconcileTimestamp,
    pub oracle_root: OraclePath,
    pub destination_root: DestinationPath,
    pub quarantine: QuarantineConfig,
    pub write_mode: WriteMode,
    pub preservation: PreservationPolicy,
    pub exclude_prefixes: Vec<ExcludePrefix>,
    pub skipped_symlinks: Vec<RelativePath>,
    pub summary: ReconcilePlanSummary,
    pub entries: Vec<ReconcileEntry>,
}

impl ReconcilePlanV1 {
    /// Load and validate a v1 reconcile plan from `path`, failing closed on unknown versions or fields.
    ///
    /// # Errors
    /// Returns an error if reading, parsing, or version validation fails.
    pub fn load(plan_file: &PlanFilePath) -> Result<Self> {
        let path = plan_file.as_path();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read reconcile plan '{}'", path.display()))?;
        let plan: Self = facet_json::from_str(&raw)
            .with_context(|| format!("failed to parse reconcile plan '{}'", path.display()))?;
        if plan.version != RECONCILE_PLAN_V1 {
            bail!(
                "unsupported reconcile plan version {} (expected {})",
                plan.version,
                RECONCILE_PLAN_V1
            );
        }
        Ok(plan)
    }

    /// Persist this plan atomically via sibling temp file + sync + rename.
    ///
    /// # Errors
    /// Returns an error if serialization or atomic file replacement fails.
    pub fn save_atomic(&self, plan_file: &PlanFilePath) -> Result<()> {
        write_json_atomic(plan_file, self)
    }
}

pub(crate) fn write_json_atomic<T>(target: impl Into<WriteEnabledPath>, value: &T) -> Result<()>
where
    T: Facet<'static>,
{
    let target = target.into();
    let path = target.as_path();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create parent directory '{}'", parent.display())
        })?;
    }
    let json = facet_json::to_string_pretty(value).wrap_err("failed to serialize JSON")?;
    let seq = ATOMIC_WRITE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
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
