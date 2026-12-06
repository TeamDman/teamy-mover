use facet::Facet;

/// Controls which non-content file layers are compared, replicated, and verified.
#[derive(Facet, Clone, Copy, Debug, PartialEq, Eq)]
#[facet(deny_unknown_fields)]
pub struct PreservationPolicy {
    pub timestamps: bool,
    pub attributes: bool,
    pub streams: bool,
}

impl Default for PreservationPolicy {
    fn default() -> Self {
        Self {
            timestamps: true,
            attributes: true,
            streams: true,
        }
    }
}
