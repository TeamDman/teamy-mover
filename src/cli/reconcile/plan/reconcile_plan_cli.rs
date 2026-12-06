use crate::cli::output::CliOutput;
use crate::reconcile::DestinationPath;
use crate::reconcile::ExcludePrefix;
use crate::reconcile::ExistingFileWriteMode;
use crate::reconcile::MissingFileWriteMode;
use crate::reconcile::OraclePath;
use crate::reconcile::PlanFilePath;
use crate::reconcile::PreservationPolicy;
use crate::reconcile::QuarantineConfig;
use crate::reconcile::QuarantineMode;
use crate::reconcile::QuarantinePath;
use crate::reconcile::ReconcilePlanRequest;
use crate::reconcile::WritePolicy;
use arbitrary::Arbitrary;
use eyre::bail;
use facet::Facet;
use figue as args;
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

    /// How missing destination files are created during apply (temp-rename or direct-create).
    #[facet(args::named, default)]
    pub missing_write_mode: MissingFileWriteMode,

    /// How existing differing destination files are updated during apply (in-place-patch or temp-rename).
    #[facet(args::named, default)]
    pub existing_write_mode: ExistingFileWriteMode,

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

    /// Abort planning immediately on the first per-file error instead of recording it as skipped.
    #[facet(args::named, default)]
    pub fail_fast: bool,
}

impl ReconcilePlanArgs {
    /// Convert CLI arguments into a validated serializable domain request.
    ///
    /// # Errors
    /// Returns an error if `--quarantine-mode` is provided without `--quarantine-root`.
    pub fn into_request(self) -> eyre::Result<ReconcilePlanRequest> {
        let quarantine = match (self.quarantine_root, self.quarantine_mode) {
            (Some(root), mode) => QuarantineConfig::Enabled {
                root: QuarantinePath::new(root),
                mode: mode.unwrap_or_default(),
            },
            (None, Some(_)) => {
                bail!("--quarantine-mode requires --quarantine-root");
            }
            (None, None) => QuarantineConfig::Disabled,
        };
        let exclude_prefixes = self
            .exclude
            .iter()
            .filter_map(|raw| ExcludePrefix::parse(raw))
            .collect();
        Ok(ReconcilePlanRequest {
            oracle_root: OraclePath::new(self.oracle_root),
            destination_root: DestinationPath::new(self.destination_root),
            plan_file: PlanFilePath::new(self.plan_file),
            quarantine,
            write_policy: WritePolicy {
                missing: self.missing_write_mode,
                existing: self.existing_write_mode,
            },
            preservation: PreservationPolicy {
                timestamps: !self.skip_timestamps,
                attributes: !self.skip_attributes,
                streams: !self.skip_streams,
            },
            exclude_prefixes,
            fail_fast: self.fail_fast,
        })
    }

    /// # Errors
    /// Returns an error if the oracle or destination cannot be scanned or the plan cannot be written.
    pub async fn invoke(self, cancellation_scope: &CancellationScope) -> eyre::Result<CliOutput> {
        let request = self.into_request()?;
        let report = request.execute_async(cancellation_scope).await?;
        Ok(CliOutput::facet(report, None))
    }
}
