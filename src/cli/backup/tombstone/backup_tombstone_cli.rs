use crate::backup::BackupLedgerStore;
use crate::backup::FileHashBundle;
use crate::backup::TombstoneScope;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use eyre::bail;
use facet::Facet;
use figue as args;
use std::path::Path;
use std::time::Duration;

/// Append an intentional deletion tombstone to the backup ledger.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct BackupTombstoneArgs {
    /// Path to the append-only NDJSON backup ledger file.
    #[facet(args::named)]
    pub ledger_file: String,
    /// Optional existing file path to hash for `file_sha256` and `media_payload_hash`.
    #[facet(args::named)]
    pub file: Option<String>,
    /// Explicit 64-hex `media_payload_hash` (required when `--file` is not supplied).
    #[facet(args::named)]
    pub media_payload_hash: Option<String>,
    /// Optional 64-hex raw `file_sha256` when specifying `--media-payload-hash` directly.
    #[facet(args::named)]
    pub file_sha256: Option<String>,
    /// Propagation scope (`forget-everywhere` by default, or `local-only`).
    #[facet(args::named, default)]
    pub scope: TombstoneScope,
    /// Human-readable reason for the intentional deletion (for example `blurry-photo`).
    #[facet(args::named)]
    pub reason: String,
    /// Optional initiating device or actor label (defaults to `desktop-cli`).
    #[facet(args::named)]
    pub initiated_by: Option<String>,
}

impl BackupTombstoneArgs {
    /// Record an intentional tombstone in `self.ledger_file`.
    ///
    /// # Errors
    /// Returns an error if neither `--file` nor `--media-payload-hash` is provided, hashing fails,
    /// or appending to the ledger fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let (file_sha256, media_payload_hash) = match (self.file, self.media_payload_hash) {
            (Some(path), None) => {
                let bundle = FileHashBundle::compute_from_path(Path::new(&path))?;
                (Some(bundle.file_sha256), bundle.media_payload_hash)
            }
            (None, Some(media)) => (self.file_sha256, media),
            (Some(_), Some(_)) => {
                bail!("pass either --file or --media-payload-hash, not both");
            }
            (None, None) => {
                bail!("either --file or --media-payload-hash is required");
            }
        };
        let initiated_by = self
            .initiated_by
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "desktop-cli".to_owned());
        let mut ledger = BackupLedgerStore::open(&self.ledger_file)?;
        let record = ledger.record_tombstone(
            file_sha256.as_deref(),
            &media_payload_hash,
            &initiated_by,
            self.scope,
            &self.reason,
        )?;
        Ok(CliOutput::facet(record, Some(Duration::from_secs(5))))
    }
}
