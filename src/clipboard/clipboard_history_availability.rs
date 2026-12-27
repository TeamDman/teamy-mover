/// Observed availability of Windows Clipboard History (`Win+V`) on the last refresh.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClipboardHistoryAvailability {
    /// Windows Clipboard History is enabled and accessible.
    Enabled,
    /// Windows Clipboard History is enabled, but `GetHistoryItemsAsync()` returned
    /// `AccessDenied` (typically because the desktop window is not currently foreground).
    EnabledAccessDenied,
    /// Windows Clipboard History is disabled (`Win+V` to enable).
    #[default]
    Disabled,
    /// Querying `Clipboard::IsHistoryEnabled()` or initializing `WinRT` STA failed with an error.
    QueryFailed,
}

impl ClipboardHistoryAvailability {
    /// Returns `true` when Windows reports Clipboard History as enabled (even if the last
    /// unfocused read returned `AccessDenied`).
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled | Self::EnabledAccessDenied)
    }

    /// Returns `true` when Windows Clipboard History is enabled but the last read lacked
    /// foreground window focus (`AccessDenied`).
    #[must_use]
    pub const fn is_access_denied(self) -> bool {
        matches!(self, Self::EnabledAccessDenied)
    }

    /// Returns `true` when querying Windows Clipboard History availability itself errored.
    #[must_use]
    pub const fn is_query_failed(self) -> bool {
        matches!(self, Self::QueryFailed)
    }
}
