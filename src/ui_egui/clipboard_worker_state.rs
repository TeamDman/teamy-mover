use crate::clipboard::ClipboardHistoryAvailability;
use crate::clipboard::ClipboardHistoryEntry;

/// Thread-safe snapshot of local Windows clipboard history shared between the background worker
/// and the `egui` render thread.
#[derive(Clone, Debug, Default)]
pub(crate) struct ClipboardWorkerState {
    /// Observed availability of Windows Clipboard History (`Win+V`).
    pub(crate) availability: ClipboardHistoryAvailability,
    /// Optional status hint (for example when Windows History is disabled, unfocused, or errored).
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
