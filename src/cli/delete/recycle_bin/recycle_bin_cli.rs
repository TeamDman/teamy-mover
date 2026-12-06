use crate::cli::output::CliOutput;
use crate::delete::RecycleBinItemId;
use crate::delete::RecycleBinListRequest;
use crate::delete::RecycleBinPurgeRequest;
use crate::delete::RecycleBinRestoreRequest;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;

#[derive(Facet, Arbitrary, Debug, PartialEq)]
pub struct RecycleBinArgs {
    #[facet(args::subcommand)]
    pub command: RecycleBinCommand,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum RecycleBinCommand {
    /// List items currently in the Recycle Bin (optionally filtered by drive or path substring).
    List(RecycleBinListArgs),
    /// Restore a specific Recycle Bin item back to its original path.
    Restore(RecycleBinRestoreArgs),
    /// Permanently purge a specific item from the Recycle Bin.
    Purge(RecycleBinPurgeArgs),
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct RecycleBinListArgs {
    /// Optional drive letter to inspect (e.g. `C`). Omit to scan all mounted drives.
    #[facet(args::named, default)]
    pub drive: Option<String>,

    /// Optional case-insensitive substring filter matched against the original file path.
    #[facet(args::named, default)]
    pub path_contains: Option<String>,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct RecycleBinRestoreArgs {
    /// Recycle Bin item ID reported by `delete recycle-bin list` (e.g. `C:$I1A2B3C.txt`).
    #[facet(args::named)]
    pub id: String,

    /// Replace an existing file or directory at the original path if present.
    #[facet(args::named, default)]
    pub overwrite: bool,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct RecycleBinPurgeArgs {
    /// Recycle Bin item ID reported by `delete recycle-bin list` (e.g. `C:$I1A2B3C.txt`).
    #[facet(args::named)]
    pub id: String,
}

impl RecycleBinArgs {
    /// # Errors
    /// Returns an error if the requested Recycle Bin operation fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        match self.command {
            RecycleBinCommand::List(args) => {
                let report = RecycleBinListRequest {
                    drive: args.drive,
                    path_contains: args.path_contains,
                }
                .execute()?;
                Ok(CliOutput::facet(report, None))
            }
            RecycleBinCommand::Restore(args) => {
                let report = RecycleBinRestoreRequest {
                    id: RecycleBinItemId::new(args.id),
                    overwrite: args.overwrite,
                }
                .execute()?;
                Ok(CliOutput::facet(report, None))
            }
            RecycleBinCommand::Purge(args) => {
                let report = RecycleBinPurgeRequest {
                    id: RecycleBinItemId::new(args.id),
                }
                .execute()?;
                Ok(CliOutput::facet(report, None))
            }
        }
    }
}
