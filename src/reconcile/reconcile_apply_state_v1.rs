use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_v1::write_json_atomic;
use chrono::Utc;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;
use std::path::Path;

pub const RECONCILE_APPLY_STATE_V1: u32 = 1;

/// Version 1 resumable apply checkpoint state.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcileApplyStateV1 {
    pub version: u32,
    pub plan_file: String,
    pub updated_at: String,
    pub completed_ids: Vec<u64>,
    pub failed: Vec<ReconcileFailure>,
}

impl ReconcileApplyStateV1 {
    /// Load an existing state file or initialize a fresh v1 state for `plan_file`.
    ///
    /// # Errors
    /// Returns an error if an existing state file cannot be parsed or has an unsupported version.
    pub fn load_or_init(state_file: &Path, plan_file: &Path) -> Result<Self> {
        if !state_file.exists() {
            return Ok(Self {
                version: RECONCILE_APPLY_STATE_V1,
                plan_file: plan_file.to_string_lossy().into_owned(),
                updated_at: Utc::now().to_rfc3339(),
                completed_ids: Vec::new(),
                failed: Vec::new(),
            });
        }
        let raw = fs::read_to_string(state_file).with_context(|| {
            format!("failed to read reconcile state '{}'", state_file.display())
        })?;
        let state: Self = facet_json::from_str(&raw).with_context(|| {
            format!("failed to parse reconcile state '{}'", state_file.display())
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
    pub fn save_atomic(&mut self, state_file: &Path) -> Result<()> {
        self.updated_at = Utc::now().to_rfc3339();
        write_json_atomic(state_file, self)
    }
}
