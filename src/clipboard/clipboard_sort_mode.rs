/// Ordering strategy for the desktop clipboard history picker.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClipboardSortMode {
    /// Order by usage count descending, then most recently used, then most recently captured.
    #[default]
    Usage,
    /// Order strictly by most recently captured / copied first.
    Recent,
}

impl ClipboardSortMode {
    /// Short human-readable label for UI toggle controls.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Usage => "Most Used",
            Self::Recent => "Most Recent",
        }
    }
}
