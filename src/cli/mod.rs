pub mod backup;
pub mod clipboard;
pub mod config;
pub mod cross_device;
pub mod delete;
pub mod facet_shape;
pub mod global_args;
pub mod output;
pub mod plan;
pub mod reconcile;
pub mod serve;
pub mod transfer;

use crate::cli::backup::BackupArgs;
use crate::cli::clipboard::ClipboardArgs;
use crate::cli::config::ConfigArgs;
use crate::cli::cross_device::CrossDeviceArgs;
use crate::cli::delete::DeleteArgs;
use crate::cli::global_args::GlobalArgs;
use crate::cli::output::CliOutput;
use crate::cli::plan::PlanArgs;
use crate::cli::reconcile::ReconcileArgs;
use crate::cli::serve::ServeArgs;
use crate::cli::transfer::TransferArgs;
use crate::logging_init::TerminalLoggingHandle;
use crate::ui::should_use_inline_ui;
use arbitrary::Arbitrary;
use eyre::Context;
use facet::Facet;
use figue::FigueBuiltins;
use figue::{self as args};
use teamy_cancellation::CancellationScope;

/// Prepare reviewable move plans or transfer an explicitly approved file set.
/// Planning dry-runs only read filesystem metadata; the one-shot receiver can
/// create its approved destination and never deletes the sender's sources.
#[derive(Facet, Arbitrary, Debug)]
pub struct Cli {
    /// Global logging, cancellation, and output options.
    #[facet(flatten)]
    pub global_args: GlobalArgs,

    /// Standard CLI options (help, version, completions).
    #[facet(flatten)]
    #[arbitrary(default)]
    pub builtins: FigueBuiltins,

    /// The command to run; omitted opens the desktop server window (`serve --ui`) using saved config.
    #[facet(args::subcommand)]
    pub command: Option<Command>,
}

impl PartialEq for Cli {
    fn eq(&self, other: &Self) -> bool {
        // Ignore builtins in comparison since FigueBuiltins doesn't implement PartialEq
        self.global_args == other.global_args && self.command == other.command
    }
}

impl Cli {
    /// Return the subcommand name for tracing and completion-budget reporting.
    #[must_use]
    pub const fn command_name(&self) -> &'static str {
        match &self.command {
            Some(command) => command.name(),
            None => "serve-ui",
        }
    }

    pub(crate) fn invoke_early(&self) -> eyre::Result<Option<CliOutput>> {
        match &self.command {
            Some(Command::Transfer(transfer)) => match &transfer.command {
                transfer::TransferCommand::Send(args) => args.invoke_early(),
                transfer::TransferCommand::Receive(args) => args.invoke_early(),
                transfer::TransferCommand::ValidateManifest(_) => Ok(None),
            },
            None
            | Some(
                Command::Backup(_)
                | Command::Clipboard(_)
                | Command::Config(_)
                | Command::CrossDevice(_)
                | Command::Plan(_)
                | Command::Reconcile(_)
                | Command::Delete(_)
                | Command::Serve(_),
            ) => Ok(None),
        }
    }

    /// Return `true` when this invocation will open an interactive inline Ratatui viewport on
    /// `stderr`, so raw signal-handler `^C` prints should be suppressed.
    #[must_use]
    pub fn uses_inline_ui(&self) -> bool {
        match &self.command {
            Some(Command::Delete(delete)) => match &delete.command {
                delete::DeleteCommand::Apply(args) => should_use_inline_ui(args.no_ui),
                delete::DeleteCommand::Plan(_) | delete::DeleteCommand::RecycleBin(_) => false,
            },
            None
            | Some(
                Command::Backup(_)
                | Command::Clipboard(_)
                | Command::Config(_)
                | Command::CrossDevice(_)
                | Command::Plan(_)
                | Command::Reconcile(_)
                | Command::Transfer(_)
                | Command::Serve(_),
            ) => false,
        }
    }

    /// # Errors
    ///
    /// This function will return an error if the tokio runtime cannot be built or if the command fails.
    pub fn invoke(
        self,
        terminal_logging: TerminalLoggingHandle,
        cancellation_scope: CancellationScope,
    ) -> eyre::Result<CliOutput> {
        let Some(command) = self.command else {
            return ServeArgs {
                ui: true,
                ..ServeArgs::default()
            }
            .invoke_with_ui(&cancellation_scope);
        };
        match command {
            Command::Clipboard(args) => args.invoke_window(&cancellation_scope),
            Command::Serve(args) if args.ui => args.invoke_with_ui(&cancellation_scope),
            other => {
                let direct_sender = matches!(&other, Command::Transfer(transfer)
                    if matches!(&transfer.command, transfer::TransferCommand::Send(args)
                        if args.connect_config.is_some() && !args.verify_only));
                let direct_receiver = matches!(&other, Command::Transfer(transfer)
                    if matches!(&transfer.command, transfer::TransferCommand::Receive(args)
                        if args.config_file.is_some() && !args.validate_only));
                let mut builder = if direct_sender || direct_receiver {
                    tokio::runtime::Builder::new_current_thread()
                } else {
                    tokio::runtime::Builder::new_multi_thread()
                };
                let runtime = builder
                    .enable_all()
                    .build()
                    .wrap_err("Failed to build tokio runtime")?;
                runtime.block_on(async move {
                    other.invoke(&terminal_logging, cancellation_scope).await
                })
            }
        }
    }
}

/// Subcommands for move planning, reconciliation, transfer, configuration, and serving.
/// Omit the subcommand to open the desktop server window (`serve --ui`) using saved config.
#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[repr(u8)]
pub enum Command {
    /// Create, inspect, and validate move plans.
    Plan(PlanArgs),
    /// Plan, apply, and byte-verify offline-oracle copy reconciliations.
    Reconcile(ReconcileArgs),
    /// Plan and apply Recycle Bin or permanent deletions, and inspect/restore/purge Recycle Bin items.
    Delete(DeleteArgs),
    /// Validate or send approved transfer inputs.
    Transfer(TransferArgs),
    /// Serve an authenticated loopback inbox and browseable folders for the Android client.
    Serve(ServeArgs),
    /// Inspect and manage persistent serve defaults, shared folders, and Android connection strings.
    Config(ConfigArgs),
    /// Open the desktop clipboard-sharing window for intentionally sharing Windows clipboard items with your phone.
    Clipboard(ClipboardArgs),
    /// Manage the append-only photo/file backup receipt and tombstone ledger.
    Backup(BackupArgs),
    /// Create and dry-run cross-device copy plans with explicit NTFS ADS policies.
    CrossDevice(CrossDeviceArgs),
}

impl Command {
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Plan(_) => "plan",
            Self::Reconcile(_) => "reconcile",
            Self::Delete(_) => "delete",
            Self::Transfer(_) => "transfer",
            Self::Serve(_) => "serve",
            Self::Config(_) => "config",
            Self::Clipboard(_) => "clipboard",
            Self::Backup(_) => "backup",
            Self::CrossDevice(_) => "cross-device",
        }
    }
    /// # Errors
    ///
    /// This function will return an error if the subcommand fails.
    pub async fn invoke(
        self,
        terminal_logging: &TerminalLoggingHandle,
        cancellation_scope: CancellationScope,
    ) -> eyre::Result<CliOutput> {
        cancellation_scope.bail_if_cancelled()?;
        match self {
            Command::Plan(args) => args.invoke().await,
            Command::Reconcile(args) => args.invoke(&cancellation_scope).await,
            Command::Delete(args) => args.invoke(terminal_logging, &cancellation_scope).await,
            Command::Transfer(args) => args.invoke().await,
            Command::Serve(args) => args.invoke(&cancellation_scope).await,
            Command::Config(args) => args.invoke(),
            Command::Clipboard(args) => args.invoke_window(&cancellation_scope),
            Command::Backup(args) => args.invoke(&cancellation_scope).await,
            Command::CrossDevice(args) => args.invoke(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_invocation_parses_to_default_desktop_ui_launch() {
        let cli: Cli = figue::from_slice::<Cli>(&[])
            .into_result()
            .expect("bare invocation should parse without a required subcommand")
            .value;
        assert!(cli.command.is_none());
        assert_eq!(cli.command_name(), "serve-ui");
    }
}
