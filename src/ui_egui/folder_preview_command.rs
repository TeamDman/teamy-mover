use std::path::PathBuf;

/// Background work commands dispatched from the UI thread to [`super::folder_preview_worker::FolderPreviewWorker`].
#[derive(Clone, Debug)]
pub(crate) enum FolderPreviewCommand {
    /// Scan the active inbox directory, configured read-only share folders, and token file status.
    Scan {
        inbox_path: PathBuf,
        share_dirs: Vec<PathBuf>,
        token_file: PathBuf,
    },
    /// Probe `tailscale serve status --json` off the UI thread for the given loopback port.
    ProbeTailscaleOrigin { port: u16 },
    /// Stop the worker thread cleanly on window exit.
    Shutdown,
}
