use super::destination_path::DestinationPath;
use super::existing_file_write_mode::ExistingFileWriteMode;
use super::missing_file_write_mode::MissingFileWriteMode;
use super::oracle_path::OraclePath;
use super::reconcile_action::ReconcileAction;
use super::write_mode::WriteMetrics;
use super::write_mode::WriteMode;
use arbitrary::Arbitrary;
use eyre::Result;
use facet::Facet;
use teamy_cancellation::CancellationScope;

/// Separate write strategies for missing destination files vs existing destination files.
#[derive(Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct WritePolicy {
    /// Strategy used when creating a missing destination file (`CreateMissing`).
    pub missing: MissingFileWriteMode,
    /// Strategy used when updating an existing differing destination file (`OverwriteDiffering`).
    pub existing: ExistingFileWriteMode,
}

impl WritePolicy {
    /// Map a legacy v1 single `WriteMode` into a v2 `WritePolicy`, preserving its semantics.
    #[must_use]
    pub const fn from_v1_write_mode(mode: WriteMode) -> Self {
        match mode {
            WriteMode::TempRename => Self {
                missing: MissingFileWriteMode::TempRename,
                existing: ExistingFileWriteMode::TempRename,
            },
            WriteMode::InPlacePatch => Self {
                missing: MissingFileWriteMode::TempRename,
                existing: ExistingFileWriteMode::InPlacePatch,
            },
        }
    }

    /// Replicate `oracle` bytes into `destination` according to `action`.
    ///
    /// # Errors
    /// Returns an error if IO, verification, or cancellation fails.
    pub fn write_for_action(
        self,
        action: ReconcileAction,
        oracle: &OraclePath,
        destination: &DestinationPath,
        cancellation_scope: &CancellationScope,
    ) -> Result<WriteMetrics> {
        match action {
            ReconcileAction::CreateMissing => {
                self.missing
                    .write_from_oracle(oracle, destination, cancellation_scope)
            }
            ReconcileAction::OverwriteDiffering => {
                self.existing
                    .write_from_oracle(oracle, destination, cancellation_scope)
            }
            ReconcileAction::UpdateMetadataOnly
            | ReconcileAction::SkipIdentical
            | ReconcileAction::SkipExcluded
            | ReconcileAction::SkipPlanError => Ok(WriteMetrics::default()),
        }
    }
}
