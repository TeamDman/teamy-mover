use crate::backup::BackupLedgerStore;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::time::Duration;

/// Supersede an existing tombstone with an explicit `Revived` event.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct BackupReviveArgs {
    /// Path to the append-only NDJSON backup ledger file.
    #[facet(args::named)]
    pub ledger_file: String,
    /// Identifier of the tombstone to supersede.
    #[facet(args::named)]
    pub tombstone_id: String,
    /// Human-readable reason for reviving the item.
    #[facet(args::named)]
    pub reason: String,
    /// Optional initiating device or actor label (defaults to `desktop-cli`).
    #[facet(args::named)]
    pub initiated_by: Option<String>,
}

impl BackupReviveArgs {
    /// Record a `Revived` event in `self.ledger_file`.
    ///
    /// # Errors
    /// Returns an error if `tombstone_id` is unknown or appending to the ledger fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let initiated_by = self
            .initiated_by
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "desktop-cli".to_owned());
        let mut ledger = BackupLedgerStore::open(&self.ledger_file)?;
        let record = ledger.record_revive(&self.tombstone_id, &initiated_by, &self.reason)?;
        Ok(CliOutput::facet(record, Some(Duration::from_secs(3))))
    }
}
