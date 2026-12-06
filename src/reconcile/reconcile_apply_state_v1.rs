use super::plan_file_path::PlanFilePath;
use super::reconcile_entry_id::ReconcileEntryId;
use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_v1::write_json_atomic;
use super::reconcile_timestamp::ReconcileTimestamp;
use super::state_file_path::StateFilePath;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;

pub const RECONCILE_APPLY_STATE_V1: u32 = 1;

/// Version 1 resumable apply checkpoint state.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileApplyStateV1 {
    pub version: u32,
    pub plan_file: PlanFilePath,
    pub updated_at: ReconcileTimestamp,
    pub completed_ids: Vec<ReconcileEntryId>,
    pub failed: Vec<ReconcileFailure>,
}

impl ReconcileApplyStateV1 {
    /// Load an existing state file or initialize a fresh v1 state for `plan_file`.
    ///
    /// # Errors
    /// Returns an error if an existing state file cannot be parsed or has an unsupported version.
    pub fn load_or_init(state_file: &StateFilePath, plan_file: &PlanFilePath) -> Result<Self> {
        let state_path = state_file.as_path();
        if !state_path.exists() {
            return Ok(Self {
                version: RECONCILE_APPLY_STATE_V1,
                plan_file: plan_file.clone(),
                updated_at: ReconcileTimestamp::now(),
                completed_ids: Vec::new(),
                failed: Vec::new(),
            });
        }
        let raw = fs::read_to_string(state_path).with_context(|| {
            format!("failed to read reconcile state '{}'", state_path.display())
        })?;
        let state: Self = facet_json::from_str(&raw).with_context(|| {
            format!("failed to parse reconcile state '{}'", state_path.display())
        })?;
        if state.version != RECONCILE_APPLY_STATE_V1 {
            bail!(
                "unsupported reconcile state version {} (expected {})",
                state.version,
                RECONCILE_APPLY_STATE_V1
            );
        }
        Ok(state)
    }

    /// Update timestamp and persist this state atomically.
    ///
    /// # Errors
    /// Returns an error if serialization or atomic file replacement fails.
    pub fn save_atomic(&mut self, state_file: &StateFilePath) -> Result<()> {
        self.updated_at = ReconcileTimestamp::now();
        write_json_atomic(state_file, self)
    }
}
