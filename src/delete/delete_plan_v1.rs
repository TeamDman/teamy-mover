use super::delete_entry::DeleteEntry;
use super::delete_mode::DeleteMode;
use super::delete_plan_summary::DeletePlanSummary;
use super::delete_root_path::DeleteRootPath;
use crate::reconcile::ExcludePrefix;
use crate::reconcile::PlanFilePath;
use crate::reconcile::ReconcileFailure;
use crate::reconcile::ReconcileTimestamp;
use crate::reconcile::RelativePath;
use crate::reconcile::write_json_atomic;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;

pub const DELETE_PLAN_V1: u32 = 1;

/// Version 1 persisted delete plan schema. Unknown fields and unsupported versions fail closed.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeletePlanV1 {
    pub version: u32,
    pub created_at: ReconcileTimestamp,
    pub root: DeleteRootPath,
    pub mode: DeleteMode,
    pub exclude_prefixes: Vec<ExcludePrefix>,
    pub skipped_symlinks: Vec<RelativePath>,
    #[facet(default)]
    pub plan_errors: Vec<ReconcileFailure>,
    pub summary: DeletePlanSummary,
    pub entries: Vec<DeleteEntry>,
}

impl DeletePlanV1 {
    /// Load and validate a v1 delete plan from `plan_file`, failing closed on unknown versions or fields.
    ///
    /// # Errors
    /// Returns an error if reading, parsing, or version validation fails.
    pub fn load(plan_file: &PlanFilePath) -> Result<Self> {
        let path = plan_file.as_path();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read delete plan '{}'", path.display()))?;
        let plan: Self = facet_json::from_str(&raw)
            .with_context(|| format!("failed to parse delete plan '{}'", path.display()))?;
        if plan.version != DELETE_PLAN_V1 {
            bail!(
                "unsupported delete plan version {} (expected {})",
                plan.version,
                DELETE_PLAN_V1
            );
        }
        Ok(plan)
    }

    /// Persist this delete plan atomically via sibling temp file + sync + rename.
    ///
    /// # Errors
    /// Returns an error if serialization or atomic file replacement fails.
    pub fn save_atomic(&self, plan_file: &PlanFilePath) -> Result<()> {
        write_json_atomic(plan_file, self)
    }
}
