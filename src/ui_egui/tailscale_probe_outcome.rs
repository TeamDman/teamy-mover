/// Result of an explicit off-render-thread `tailscale serve status --json` auto-detect probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TailscaleProbeOutcome {
    /// A matching `https://<host>.<tailnet>.ts.net[:port]` route was found for the bound port.
    Found(String),
    /// No active `tailscale serve` route matched the bound loopback port.
    NotFound,
}
