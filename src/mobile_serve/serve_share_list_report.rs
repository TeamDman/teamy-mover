use facet::Facet;

/// Structured report emitted after listing or mutating configured read-only share directories.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
pub struct ServeShareListReport {
    /// Path to the JSON configuration file inspected or updated.
    pub config_file: String,
    /// Share operation performed (`add`, `remove`, `list`, or `clear`).
    pub action: String,
    /// Whether the saved share list was modified by this operation.
    pub changed: bool,
    /// Ordered, deduplicated read-only desktop share directories after the operation.
    pub read_dirs: Vec<String>,
}
