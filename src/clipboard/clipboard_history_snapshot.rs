use super::ClipboardHistoryEntry;

/// Point-in-time snapshot of local clipboard history items read from Windows.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClipboardHistorySnapshot {
    /// Whether Windows reports Clipboard History (`Win+V`) as enabled.
    pub windows_history_enabled: bool,
    /// Optional status hint (for example when Windows History is disabled or unfocused).
    pub status_note: Option<String>,
    /// Deduplicated text entries (bounded before usage-based top-20 ranking).
    pub entries: Vec<ClipboardHistoryEntry>,
}
