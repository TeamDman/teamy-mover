use super::AdsPolicy;
use super::DeviceEndpoint;
use facet::Facet;

/// One planned copy operation between two explicitly modeled device endpoints.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct CrossDeviceCopyAction {
    /// Stable monotonic action identifier within its plan.
    pub id: u64,
    /// Source file endpoint.
    pub source: DeviceEndpoint,
    /// Destination file endpoint.
    pub destination: DeviceEndpoint,
    /// Explicit Alternate Data Stream handling policy for this copy.
    pub ads_policy: AdsPolicy,
    /// Human-readable reason explaining why this copy is planned.
    pub reason: String,
}
