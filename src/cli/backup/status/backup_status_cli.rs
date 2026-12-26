use crate::backup::BackupLedgerStore;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::time::Duration;

/// Inspect aggregate counts for a backup ledger NDJSON file.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct BackupStatusArgs {
    /// Path to the append-only NDJSON backup ledger file.
    #[facet(args::named)]
    pub ledger_file: String,
}

impl BackupStatusArgs {
    /// Load `self.ledger_file` and emit its [`crate::backup::BackupLedgerSummary`].
    ///
    /// # Errors
    /// Returns an error if the ledger file cannot be opened or fails schema validation.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let ledger = BackupLedgerStore::open(&self.ledger_file)?;
        Ok(CliOutput::facet(
            ledger.summary(),
            Some(Duration::from_secs(3)),
        ))
    }
}
