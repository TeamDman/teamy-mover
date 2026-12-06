use super::destination_path::DestinationPath;
use super::oracle_path::OraclePath;
use super::write_mode::WriteMetrics;
use super::write_mode::write_direct_create;
use super::write_mode::write_via_temp_rename;
use arbitrary::Arbitrary;
use eyre::Result;
use facet::Facet;
use teamy_cancellation::CancellationScope;

/// Strategy for creating a destination file that does not yet exist (`CreateMissing`).
#[derive(Arbitrary, Facet, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum MissingFileWriteMode {
    /// Write oracle bytes to a sibling staging file, sync, verify, and atomically rename into place.
    #[default]
    TempRename,
    /// Create and write the destination file directly, sync, and verify.
    DirectCreate,
}

impl MissingFileWriteMode {
    /// Create `destination` from `oracle` using this missing-file write strategy.
    ///
    /// # Errors
    /// Returns an error if creating parent directories, writing, syncing, verifying, or renaming fails.
    pub fn write_from_oracle(
        self,
        oracle: &OraclePath,
        destination: &DestinationPath,
        cancellation_scope: &CancellationScope,
    ) -> Result<WriteMetrics> {
        match self {
            Self::TempRename => write_via_temp_rename(oracle, destination, cancellation_scope),
            Self::DirectCreate => write_direct_create(oracle, destination, cancellation_scope),
        }
    }
}
