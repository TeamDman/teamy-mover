use super::ClipboardHistoryAvailability;
use super::ClipboardHistoryEntry;

/// Point-in-time snapshot of local clipboard history items read from Windows.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClipboardHistorySnapshot {
    /// Observed availability of Windows Clipboard History (`Win+V`) on this refresh.
    pub availability: ClipboardHistoryAvailability,
    /// Optional status hint (for example when Windows History is disabled, unfocused, or errored).
    pub status_note: Option<String>,
    /// Deduplicated text entries (bounded before usage-based top-20 ranking).
    pub entries: Vec<ClipboardHistoryEntry>,
}

impl ClipboardHistorySnapshot {
    /// Returns `true` when Windows reports Clipboard History (`Win+V`) as enabled.
    #[must_use]
    pub const fn windows_history_enabled(&self) -> bool {
        self.availability.is_enabled()
    }
}
