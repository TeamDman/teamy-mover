use crate::clipboard::ClipboardHistoryEntry;

/// Thread-safe snapshot of local Windows clipboard history shared between the background worker
/// and the `egui` render thread.
#[derive(Clone, Debug, Default)]
pub(crate) struct ClipboardWorkerState {
    /// Whether Windows Clipboard History (`Win+V`) is currently enabled.
    pub(crate) windows_history_enabled: bool,
    /// Optional status hint (for example when Windows History is disabled or unfocused).
    pub(crate) status_note: Option<String>,
    /// Merged, deduplicated local clipboard history items (up to 50) with usage stats populated.
    pub(crate) entries: Vec<ClipboardHistoryEntry>,
    /// `true` while a `WinRT` refresh is currently running off the UI thread.
    pub(crate) loading: bool,
    /// Auto-discovered `https://<host>.<tailnet>.ts.net[:port]` origin from `tailscale serve status --json`.
    pub(crate) detected_tailscale_origin: Option<String>,
    /// Unix epoch milliseconds of the last completed refresh.
    pub(crate) last_refreshed_unix_ms: Option<u64>,
}
