use super::delete_entry_v2::DeleteEntryV2;
use super::delete_mode::DeleteMode;
use super::delete_plan_summary::DeletePlanSummary;
use super::delete_root_id::DeleteRootId;
use super::delete_root_spec::DeleteRootSpec;
use crate::reconcile::PlanFilePath;
use crate::reconcile::ReconcileEntryId;
use crate::reconcile::ReconcileFailure;
use crate::reconcile::ReconcileTimestamp;
use crate::reconcile::RelativePath;
use crate::reconcile::write_json_atomic;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::collections::HashSet;
use std::fs;

pub const DELETE_PLAN_V2: u32 = 2;

/// Version 2 persisted multi-root delete plan schema with expected-children directory verification.
///
/// Unknown fields, unsupported versions, blind directory deletes (missing `expected_tree`), and
/// root-escaping relative paths all fail closed on load.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeletePlanV2 {
    pub version: u32,
    pub created_at: ReconcileTimestamp,
    #[facet(default)]
    pub producer: Option<String>,
    pub mode: DeleteMode,
    pub roots: Vec<DeleteRootSpec>,
    #[facet(default)]
    pub skipped_symlinks: Vec<RelativePath>,
    #[facet(default)]
    pub plan_errors: Vec<ReconcileFailure>,
    pub summary: DeletePlanSummary,
    pub entries: Vec<DeleteEntryV2>,
}

impl DeletePlanV2 {
    /// Load and strictly validate a v2 delete plan from `plan_file`.
    ///
    /// # Errors
    /// Returns an error if reading, parsing, version checking, or invariant validation fails.
    pub fn load(plan_file: &PlanFilePath) -> Result<Self> {
        let path = plan_file.as_path();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read delete plan '{}'", path.display()))?;
        Self::parse_str(&raw)
            .with_context(|| format!("failed to parse delete plan v2 '{}'", path.display()))
    }

    /// Parse and validate a v2 delete plan from raw JSON text.
    ///
    /// # Errors
    /// Returns an error if JSON decoding or domain invariant checks fail.
    pub fn parse_str(raw: &str) -> Result<Self> {
        let plan: Self = facet_json::from_str(raw)?;
        plan.validate()?;
        Ok(plan)
    }

    /// Validate structural invariants independent of live filesystem state.
    ///
    /// # Errors
    /// Returns an error if the version is wrong, root/entry IDs are duplicated or invalid, an
    /// entry references an unknown root, or any entry fails path/`expected_tree` checks.
    pub fn validate(&self) -> Result<()> {
        if self.version != DELETE_PLAN_V2 {
            bail!(
                "unsupported delete plan version {} (expected {})",
                self.version,
                DELETE_PLAN_V2
            );
        }

        let mut root_ids: HashSet<DeleteRootId> = HashSet::with_capacity(self.roots.len());
        for spec in &self.roots {
            if spec.root_id.get() == 0 {
                bail!("delete plan v2 root_id must be nonzero");
            }
            if !root_ids.insert(spec.root_id) {
                bail!("duplicate root_id {} in delete plan v2", spec.root_id);
            }
        }

        let mut entry_ids: HashSet<ReconcileEntryId> = HashSet::with_capacity(self.entries.len());
        for entry in &self.entries {
            if entry.id.get() == 0 {
                bail!("delete plan v2 entry id must be nonzero");
            }
            if !entry_ids.insert(entry.id) {
                bail!("duplicate entry id {} in delete plan v2", entry.id.get());
            }
            if !root_ids.contains(&entry.root_id) {
                bail!(
                    "delete entry {} ('{}') references unknown root_id {}",
                    entry.id.get(),
                    entry.relative_path.as_str(),
                    entry.root_id
                );
            }
            entry.validate()?;
        }

        Ok(())
    }

    /// Persist this delete plan atomically via sibling temp file + sync + rename.
    ///
    /// # Errors
    /// Returns an error if validation, serialization, or atomic file replacement fails.
    pub fn save_atomic(&self, plan_file: &PlanFilePath) -> Result<()> {
        self.validate()?;
        write_json_atomic(plan_file, self)
    }
}
