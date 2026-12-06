use crate::cli::output::CliOutput;
use crate::reconcile::QuarantineConfig;
use crate::reconcile::QuarantineMode;
use crate::reconcile::ReconcilePlanOptions;
use crate::reconcile::WriteMode;
use crate::reconcile::{self};
use arbitrary::Arbitrary;
use eyre::bail;
use facet::Facet;
use figue as args;
use std::path::PathBuf;
use teamy_cancellation::CancellationScope;

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ReconcilePlanArgs {
    /// Read-only oracle directory containing the desired files.
    #[facet(args::named)]
    pub oracle_root: String,

    /// Destination directory to compare against the oracle.
    #[facet(args::named)]
    pub destination_root: String,

    /// Output path for the versioned reconcile plan JSON.
    #[facet(args::named)]
    pub plan_file: String,

    /// Optional quarantine directory where overwritten destination files will be saved first.
    #[facet(args::named, default)]
    pub quarantine_root: Option<String>,

    /// How overwritten destination files are quarantined (copy, rename, or auto). Requires `--quarantine-root`.
    #[facet(args::named, default)]
    pub quarantine_mode: Option<QuarantineMode>,

    /// How oracle bytes are written during apply (temp-rename or in-place-patch).
    #[facet(args::named, default)]
    pub write_mode: WriteMode,

    /// Do not compare or replicate file created/modified timestamps (preserved by default).
    #[facet(args::named, default)]
    pub skip_timestamps: bool,

    /// Do not compare or replicate Windows file attributes (preserved by default).
    #[facet(args::named, default)]
    pub skip_attributes: bool,

    /// Do not compare or replicate NTFS Alternate Data Streams (preserved by default).
    #[facet(args::named, default)]
    pub skip_streams: bool,

    /// Relative path prefixes to exclude from reconciliation (repeatable).
    #[facet(args::named, default)]
    pub exclude: Vec<String>,
}

impl ReconcilePlanArgs {
    /// # Errors
    /// Returns an error if the oracle or destination cannot be scanned or the plan cannot be written.
    pub fn invoke(self, cancellation_scope: &CancellationScope) -> eyre::Result<CliOutput> {
        let quarantine = match (self.quarantine_root, self.quarantine_mode) {
            (Some(root), mode) => QuarantineConfig::Enabled {
                root,
                mode: mode.unwrap_or_default(),
            },
            (None, Some(_)) => {
                bail!("--quarantine-mode requires --quarantine-root");
            }
            (None, None) => QuarantineConfig::Disabled,
        };
        let options = ReconcilePlanOptions {
            oracle_root: PathBuf::from(self.oracle_root),
            destination_root: PathBuf::from(self.destination_root),
            plan_file: PathBuf::from(self.plan_file),
            quarantine,
            write_mode: self.write_mode,
            preserve_timestamps: !self.skip_timestamps,
            preserve_attributes: !self.skip_attributes,
            preserve_streams: !self.skip_streams,
            exclude_prefixes: self.exclude,
        };
        let report = reconcile::build_plan(&options, cancellation_scope)?;
        Ok(CliOutput::facet(report, None))
    }
}
