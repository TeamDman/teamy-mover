/// Asynchronous work commands dispatched from the UI thread or Win32 watcher to [`super::clipboard_worker::ClipboardWorker`].
#[derive(Clone, Debug)]
pub(crate) enum ClipboardWorkerCommand {
    /// Query Windows Clipboard History (`WinRT`) + current Win32 clipboard text + Tailscale Serve origin.
    Refresh,
    /// Handle an event-driven `WM_CLIPBOARDUPDATE` notification without polling.
    ClipboardChanged,
    /// Record an explicit copy or share interaction in the hash-only usage store.
    RecordUse {
        sha256: String,
        suppress_next_clipboard_event: bool,
    },
    /// Stop the worker thread cleanly on window exit.
    Shutdown,
}
