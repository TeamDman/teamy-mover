use crate::backup::BackupIndexDirReport;
use crate::backup::BackupLedgerStore;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

/// Recursively index an existing desktop folder into the append-only backup ledger.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct BackupIndexDirArgs {
    /// Directory containing already-stored desktop copies (for example a local Camera Roll).
    #[facet(args::named)]
    pub dir: String,
    /// Path to the append-only NDJSON backup ledger file.
    #[facet(args::named)]
    pub ledger_file: String,
    /// Optional origin label recorded on newly indexed entries (defaults to `desktop-index`).
    #[facet(args::named)]
    pub origin_device: Option<String>,
}

impl BackupIndexDirArgs {
    /// Index `self.dir` into `self.ledger_file` on a blocking worker thread.
    ///
    /// # Errors
    /// Returns an error if opening the ledger, scanning the directory, or appending records fails.
    pub async fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let dir = PathBuf::from(self.dir);
        let ledger_path = PathBuf::from(self.ledger_file);
        let origin = self
            .origin_device
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "desktop-index".to_owned());
        let scope = cancellation.clone();
        let report = tokio::task::spawn_blocking(move || -> eyre::Result<BackupIndexDirReport> {
            let mut ledger = BackupLedgerStore::open(&ledger_path)?;
            BackupIndexDirReport::execute(&dir, &mut ledger, &origin, &scope)
        })
        .await??;
        Ok(CliOutput::facet(report, None))
    }
}
