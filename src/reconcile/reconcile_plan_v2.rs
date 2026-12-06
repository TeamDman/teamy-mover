use super::destination_path::DestinationPath;
use super::exclude_prefix::ExcludePrefix;
use super::oracle_path::OraclePath;
use super::plan_file_path::PlanFilePath;
use super::preservation_policy::PreservationPolicy;
use super::quarantine_config::QuarantineConfig;
use super::reconcile_entry::ReconcileEntry;
use super::reconcile_failure::ReconcileFailure;
use super::reconcile_plan_summary::ReconcilePlanSummary;
use super::reconcile_plan_v1::RECONCILE_PLAN_V1;
use super::reconcile_plan_v1::ReconcilePlanV1;
use super::reconcile_plan_v1::write_json_atomic;
use super::reconcile_timestamp::ReconcileTimestamp;
use super::relative_path::RelativePath;
use super::write_policy::WritePolicy;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;

pub const RECONCILE_PLAN_V2: u32 = 2;

/// Version 2 persisted reconcile plan schema with split missing/existing write policy.
/// Unknown fields and unsupported versions fail closed.
#[derive(Facet, Clone, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct ReconcilePlanV2 {
    pub version: u32,
    pub created_at: ReconcileTimestamp,
    pub oracle_root: OraclePath,
    pub destination_root: DestinationPath,
    pub quarantine: QuarantineConfig,
    pub write_policy: WritePolicy,
    pub preservation: PreservationPolicy,
    pub exclude_prefixes: Vec<ExcludePrefix>,
    pub skipped_symlinks: Vec<RelativePath>,
    #[facet(default)]
    pub plan_errors: Vec<ReconcileFailure>,
    pub summary: ReconcilePlanSummary,
    pub entries: Vec<ReconcileEntry>,
}

impl ReconcilePlanV2 {
    /// Upgrade a version 1 reconcile plan to version 2, preserving its write semantics unless overridden.
    #[must_use]
    pub fn from_v1(v1: ReconcilePlanV1) -> Self {
        Self {
            version: RECONCILE_PLAN_V2,
            created_at: v1.created_at,
            oracle_root: v1.oracle_root,
            destination_root: v1.destination_root,
            quarantine: v1.quarantine,
            write_policy: WritePolicy::from_v1_write_mode(v1.write_mode),
            preservation: v1.preservation,
            exclude_prefixes: v1.exclude_prefixes,
            skipped_symlinks: v1.skipped_symlinks,
            plan_errors: Vec::new(),
            summary: v1.summary,
            entries: v1.entries,
        }
    }

    /// Load and validate a v2 reconcile plan from `plan_file`, failing closed on unknown versions or fields.
    ///
    /// # Errors
    /// Returns an error if reading, parsing, or version validation fails. If a v1 plan is detected,
    /// returns an explicit error instructing the caller to run `reconcile upgrade`.
    pub fn load(plan_file: &PlanFilePath) -> Result<Self> {
        let path = plan_file.as_path();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read reconcile plan '{}'", path.display()))?;
        match facet_json::from_str::<Self>(&raw) {
            Ok(plan) => {
                if plan.version != RECONCILE_PLAN_V2 {
                    bail!(
                        "unsupported reconcile plan version {} (expected {})",
                        plan.version,
                        RECONCILE_PLAN_V2
                    );
                }
                Ok(plan)
            }
            Err(v2_err) => {
                if let Ok(v1) = facet_json::from_str::<ReconcilePlanV1>(&raw)
                    && v1.version == RECONCILE_PLAN_V1
                {
                    bail!(
                        "reconcile plan '{}' is schema version {RECONCILE_PLAN_V1} (expected {RECONCILE_PLAN_V2}); run `teamy-mover reconcile upgrade --plan-file \"{}\"` first",
                        path.display(),
                        path.display()
                    );
                }
                Err(v2_err).with_context(|| {
                    format!("failed to parse reconcile plan v2 '{}'", path.display())
                })
            }
        }
    }

    /// Load either a v1 or v2 plan file, returning `(original_version, v2_plan)`.
    ///
    /// # Errors
    /// Returns an error if the file cannot be read or does not match a known reconcile plan schema.
    pub fn load_for_upgrade(plan_file: &PlanFilePath) -> Result<(u32, Self)> {
        let path = plan_file.as_path();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read reconcile plan '{}'", path.display()))?;
        if let Ok(v2) = facet_json::from_str::<Self>(&raw) {
            if v2.version != RECONCILE_PLAN_V2 {
                bail!(
                    "unsupported reconcile plan version {} (expected {} or {})",
                    v2.version,
                    RECONCILE_PLAN_V1,
                    RECONCILE_PLAN_V2
                );
            }
            return Ok((RECONCILE_PLAN_V2, v2));
        }
        if let Ok(v1) = facet_json::from_str::<ReconcilePlanV1>(&raw) {
            if v1.version != RECONCILE_PLAN_V1 {
                bail!(
                    "unsupported reconcile plan version {} (expected {} or {})",
                    v1.version,
                    RECONCILE_PLAN_V1,
                    RECONCILE_PLAN_V2
                );
            }
            return Ok((RECONCILE_PLAN_V1, Self::from_v1(v1)));
        }
        bail!(
            "failed to parse '{}' as either reconcile plan v{RECONCILE_PLAN_V1} or v{RECONCILE_PLAN_V2}",
            path.display()
        );
    }

    /// Persist this plan atomically via sibling temp file + sync + rename.
    ///
    /// # Errors
    /// Returns an error if serialization or atomic file replacement fails.
    pub fn save_atomic(&self, plan_file: &PlanFilePath) -> Result<()> {
        write_json_atomic(plan_file, self)
    }
}
