use super::AdsPolicy;
use facet::Facet;

/// Dry-run inspection report for a single [`super::CrossDeviceCopyAction`].
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct CrossDeviceActionReport {
    /// Action identifier from the source plan.
    pub id: u64,
    /// `true` when all read-only metadata and ADS policy checks passed.
    pub valid: bool,
    /// Configured ADS policy for this action.
    pub ads_policy: AdsPolicy,
    /// Observed source byte size when inspected locally on Windows.
    #[facet(default)]
    pub source_size_bytes: Option<u64>,
    /// Named NTFS Alternate Data Streams detected on the local source file.
    #[facet(default)]
    pub detected_streams: Vec<String>,
    /// Named streams that would be preserved on the target endpoint.
    #[facet(default)]
    pub streams_to_preserve: Vec<String>,
    /// Ephemeral named streams explicitly permitted to drop under `drop-ephemeral`.
    #[facet(default)]
    pub streams_to_drop: Vec<String>,
    /// Named streams that violate `ads_policy` or cannot be represented on the target.
    #[facet(default)]
    pub blocking_streams: Vec<String>,
    /// Human-readable blocking issues preventing execution.
    #[facet(default)]
    pub issues: Vec<String>,
}
