use super::destination_path::DestinationPath;
use super::oracle_path::OraclePath;
use super::write_mode::WriteMetrics;
use super::write_mode::write_in_place_patch;
use super::write_mode::write_via_temp_rename;
use arbitrary::Arbitrary;
use eyre::Result;
use facet::Facet;
use teamy_cancellation::CancellationScope;

/// Strategy for updating a destination file that already exists (`OverwriteDiffering`).
#[derive(Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ExistingFileWriteMode {
    /// Stream oracle and destination in aligned chunks and write only differing runs in place.
    #[default]
    InPlacePatch,
    /// Write oracle bytes to a sibling staging file, sync, verify, remove destination, and rename into place.
    TempRename,
}

impl ExistingFileWriteMode {
    /// Overwrite existing `destination` from `oracle` using this existing-file write strategy.
    ///
    /// # Errors
    /// Returns an error if writing, syncing, verifying, or replacing fails.
    pub fn write_from_oracle(
        self,
        oracle: &OraclePath,
        destination: &DestinationPath,
        cancellation_scope: &CancellationScope,
    ) -> Result<WriteMetrics> {
        match self {
            Self::InPlacePatch => write_in_place_patch(oracle, destination, cancellation_scope),
            Self::TempRename => write_via_temp_rename(oracle, destination, cancellation_scope),
        }
    }
}
