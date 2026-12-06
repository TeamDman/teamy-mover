use crate::reconcile::PlanFilePath;
use crate::reconcile::ReconcileEntryId;
use crate::reconcile::ReconcileFailure;
use crate::reconcile::StateFilePath;
use crate::reconcile::write_json_atomic;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;

pub const DELETE_APPLY_STATE_V1: u32 = 1;

/// Version 1 resumable checkpoint state for `delete apply`.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct DeleteApplyStateV1 {
    pub version: u32,
    pub plan_file: PlanFilePath,
    pub completed_ids: Vec<ReconcileEntryId>,
    pub failed: Vec<ReconcileFailure>,
}

impl DeleteApplyStateV1 {
    /// Load existing delete apply checkpoint state, or initialize a new one if absent.
    ///
    /// # Errors
    /// Returns an error if reading, parsing, or version validation fails.
    pub fn load_or_init(state_file: &StateFilePath, plan_file: &PlanFilePath) -> Result<Self> {
        let path = state_file.as_path();
        if !path.exists() {
            return Ok(Self {
                version: DELETE_APPLY_STATE_V1,
                plan_file: plan_file.clone(),
                completed_ids: Vec::new(),
                failed: Vec::new(),
            });
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read delete state '{}'", path.display()))?;
        let state: Self = facet_json::from_str(&raw)
            .with_context(|| format!("failed to parse delete state '{}'", path.display()))?;
        if state.version != DELETE_APPLY_STATE_V1 {
            bail!(
                "unsupported delete state version {} (expected {})",
                state.version,
                DELETE_APPLY_STATE_V1
            );
        }
        Ok(state)
    }

    /// Persist this checkpoint state atomically.
    ///
    /// # Errors
    /// Returns an error if serialization or atomic replacement fails.
    pub fn save_atomic(&self, state_file: &StateFilePath) -> Result<()> {
        write_json_atomic(state_file, self)
    }
}
