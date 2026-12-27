use super::inbox_preview_snapshot::InboxPreviewSnapshot;
use super::share_folder_status::ShareFolderStatus;
use super::tailscale_probe_outcome::TailscaleProbeOutcome;
use super::token_file_status::TokenFileStatus;

/// Thread-safe snapshot of inbox contents, share-folder status, token validation, and Tailscale
/// probe state shared between [`super::folder_preview_worker::FolderPreviewWorker`] and the UI.
#[derive(Clone, Debug, Default)]
pub(crate) struct FolderPreviewState {
    /// Latest bounded preview snapshot of the active Inbox directory.
    pub(crate) inbox: InboxPreviewSnapshot,
    /// Existence and top-level item counts for each configured read-only share folder.
    pub(crate) shares: Vec<ShareFolderStatus>,
    /// Redacted validation state of the currently entered bearer token file.
    pub(crate) token_status: TokenFileStatus,
    /// `true` while a filesystem scan is running on the worker thread.
    pub(crate) loading: bool,
    /// `true` while an explicit Settings **Auto-Detect** Tailscale probe is running.
    pub(crate) probing_tailscale: bool,
    /// One-shot result of the last manual Tailscale probe (`Found(origin)` or `NotFound`).
    pub(crate) completed_tailscale_probe: Option<TailscaleProbeOutcome>,
}
