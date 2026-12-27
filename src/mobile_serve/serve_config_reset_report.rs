use facet::Facet;

/// Structured report emitted by `teamy-mover config reset`.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct ServeConfigResetReport {
    /// Path to the JSON configuration file targeted for removal.
    pub config_file: String,
    /// Whether an existing configuration file was removed (`false` if already absent).
    pub removed: bool,
}
