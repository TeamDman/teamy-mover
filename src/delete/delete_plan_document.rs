use super::delete_plan_v1::DELETE_PLAN_V1;
use super::delete_plan_v1::DeletePlanV1;
use super::delete_plan_v2::DELETE_PLAN_V2;
use super::delete_plan_v2::DeletePlanV2;
use crate::reconcile::PlanFilePath;
use eyre::Context;
use eyre::Result;
use eyre::bail;
use facet::Facet;
use std::fs;

#[derive(Facet, Debug)]
struct DeletePlanVersionPreflight {
    version: u32,
}

/// Version-dispatched delete plan supporting both single-root v1 and multi-root v2 plans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeletePlanDocument {
    V1(DeletePlanV1),
    V2(DeletePlanV2),
}

impl DeletePlanDocument {
    /// Load a persisted delete plan by inspecting its `version` field first, then strictly decoding
    /// the matching versioned schema with `deny_unknown_fields`.
    ///
    /// # Errors
    /// Returns an error if reading fails, `version` is missing/unsupported, or strict decoding fails.
    pub fn load(plan_file: &PlanFilePath) -> Result<Self> {
        let path = plan_file.as_path();
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read delete plan '{}'", path.display()))?;
        let preflight: DeletePlanVersionPreflight =
            facet_json::from_str(&raw).with_context(|| {
                format!(
                    "failed to read schema `version` from delete plan '{}'",
                    path.display()
                )
            })?;
        match preflight.version {
            DELETE_PLAN_V1 => {
                let plan: DeletePlanV1 = facet_json::from_str(&raw).with_context(|| {
                    format!("failed to parse delete plan v1 '{}'", path.display())
                })?;
                Ok(Self::V1(plan))
            }
            DELETE_PLAN_V2 => {
                let plan = DeletePlanV2::parse_str(&raw).with_context(|| {
                    format!("failed to parse delete plan v2 '{}'", path.display())
                })?;
                Ok(Self::V2(plan))
            }
            other => {
                bail!(
                    "unsupported delete plan version {other} in '{}' (expected {DELETE_PLAN_V1} or {DELETE_PLAN_V2})",
                    path.display()
                );
            }
        }
    }
}
