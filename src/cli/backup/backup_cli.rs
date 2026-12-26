use super::index_dir::BackupIndexDirArgs;
use super::revive::BackupReviveArgs;
use super::status::BackupStatusArgs;
use super::tombstone::BackupTombstoneArgs;
use crate::cli::output::CliOutput;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use teamy_cancellation::CancellationScope;

/// Manage the append-only photo/file backup receipt and tombstone ledger.
#[derive(Arbitrary, Debug, Facet, PartialEq)]
pub struct BackupArgs {
    #[facet(args::subcommand)]
    pub command: BackupCommand,
}

#[derive(Arbitrary, Debug, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum BackupCommand {
    /// Recursively index an existing desktop directory into the backup ledger to seed zero-reupload migration.
    IndexDir(BackupIndexDirArgs),
    /// Show aggregate counts for a backup ledger file.
    Status(BackupStatusArgs),
    /// Record an intentional deletion tombstone (local-only or forget-everywhere).
    Tombstone(BackupTombstoneArgs),
    /// Supersede an existing tombstone so peers may keep and re-upload the item.
    Revive(BackupReviveArgs),
}

impl BackupArgs {
    /// Dispatch the selected `backup` subcommand.
    ///
    /// # Errors
    /// Returns an error if the selected subcommand fails.
    pub async fn invoke(self, cancellation_scope: &CancellationScope) -> eyre::Result<CliOutput> {
        match self.command {
            BackupCommand::IndexDir(args) => args.invoke(cancellation_scope).await,
            BackupCommand::Status(args) => args.invoke(),
            BackupCommand::Tombstone(args) => args.invoke(),
            BackupCommand::Revive(args) => args.invoke(),
        }
    }
}
