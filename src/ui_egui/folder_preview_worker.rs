use super::folder_preview_command::FolderPreviewCommand;
use super::folder_preview_state::FolderPreviewState;
use super::inbox_preview_snapshot::InboxPreviewSnapshot;
use super::inbox_preview_snapshot::MAX_INBOX_PREVIEW_ENTRIES;
use super::share_folder_status::ShareFolderStatus;
use super::tailscale_probe_outcome::TailscaleProbeOutcome;
use super::token_file_status::TokenFileStatus;
use crate::mobile_serve::probe_tailscale_serve_origin;
use eframe::egui::Context;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::thread;
use std::thread::JoinHandle;

/// Background worker running inbox directory scans, share-folder existence/count checks,
/// token-file validation, and on-demand Tailscale Serve origin probes off the `egui` render thread.
pub(crate) struct FolderPreviewWorker {
    sender: Sender<FolderPreviewCommand>,
    state: Arc<Mutex<FolderPreviewState>>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for FolderPreviewWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FolderPreviewWorker")
            .finish_non_exhaustive()
    }
}

impl FolderPreviewWorker {
    /// Spawn the background worker thread and trigger an initial scan immediately.
    #[must_use]
    pub(crate) fn start(
        ctx: Context,
        initial_inbox: PathBuf,
        initial_shares: Vec<PathBuf>,
        initial_token_file: PathBuf,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();
        let state = Arc::new(Mutex::new(FolderPreviewState {
            loading: true,
            ..FolderPreviewState::default()
        }));
        let state_for_thread = Arc::clone(&state);

        let thread = thread::Builder::new()
            .name("teamy-mover-folder-preview".to_owned())
            .spawn(move || {
                run_worker_loop(&receiver, &state_for_thread, &ctx);
            })
            .ok();

        let _ = sender.send(FolderPreviewCommand::Scan {
            inbox_path: initial_inbox,
            share_dirs: initial_shares,
            token_file: initial_token_file,
        });

        Self {
            sender,
            state,
            thread,
        }
    }

    /// Snapshot the latest scan and probe state without blocking on filesystem or process I/O.
    #[must_use]
    pub(crate) fn snapshot(&self) -> FolderPreviewState {
        self.state.lock().map_or_default(|guard| guard.clone())
    }

    /// Consume the one-shot result of the last manual Tailscale Serve Auto-Detect probe, if ready.
    #[must_use]
    pub(crate) fn take_tailscale_probe_result(&self) -> Option<TailscaleProbeOutcome> {
        self.state
            .lock()
            .ok()
            .and_then(|mut guard| guard.completed_tailscale_probe.take())
    }

    /// Schedule a fresh off-render-thread scan of the active inbox, shares, and token file.
    pub(crate) fn request_scan(
        &self,
        inbox_path: PathBuf,
        share_dirs: Vec<PathBuf>,
        token_file: PathBuf,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            guard.loading = true;
        }
        let _ = self.sender.send(FolderPreviewCommand::Scan {
            inbox_path,
            share_dirs,
            token_file,
        });
    }

    /// Schedule an on-demand `tailscale serve status --json` probe off the UI thread.
    pub(crate) fn request_tailscale_probe(&self, port: u16) {
        if let Ok(mut guard) = self.state.lock() {
            guard.probing_tailscale = true;
            guard.completed_tailscale_probe = None;
        }
        let _ = self
            .sender
            .send(FolderPreviewCommand::ProbeTailscaleOrigin { port });
    }

    /// Stop the worker thread cleanly.
    pub(crate) fn shutdown(&mut self) {
        let _ = self.sender.send(FolderPreviewCommand::Shutdown);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FolderPreviewWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_worker_loop(
    receiver: &Receiver<FolderPreviewCommand>,
    state: &Arc<Mutex<FolderPreviewState>>,
    ctx: &Context,
) {
    let mut deferred_command: Option<FolderPreviewCommand> = None;

    loop {
        let command = match deferred_command.take() {
            Some(cmd) => cmd,
            None => match receiver.recv() {
                Ok(cmd) => cmd,
                Err(_) => break,
            },
        };

        match command {
            FolderPreviewCommand::Shutdown => break,
            FolderPreviewCommand::Scan {
                mut inbox_path,
                mut share_dirs,
                mut token_file,
            } => {
                // Coalesce bursty back-to-back scan requests so rapid typing never builds a backlog.
                let mut should_shutdown = false;
                while let Ok(next) = receiver.try_recv() {
                    match next {
                        FolderPreviewCommand::Scan {
                            inbox_path: next_inbox,
                            share_dirs: next_shares,
                            token_file: next_token,
                        } => {
                            inbox_path = next_inbox;
                            share_dirs = next_shares;
                            token_file = next_token;
                        }
                        FolderPreviewCommand::Shutdown => {
                            should_shutdown = true;
                            break;
                        }
                        other @ FolderPreviewCommand::ProbeTailscaleOrigin { .. } => {
                            deferred_command = Some(other);
                            break;
                        }
                    }
                }
                if should_shutdown {
                    break;
                }

                let inbox = InboxPreviewSnapshot::scan(&inbox_path, MAX_INBOX_PREVIEW_ENTRIES);
                let shares: Vec<ShareFolderStatus> = share_dirs
                    .into_iter()
                    .enumerate()
                    .map(|(idx, path)| ShareFolderStatus::scan(format!("share-{}", idx + 1), path))
                    .collect();
                let token_status = TokenFileStatus::inspect(&token_file);

                if let Ok(mut guard) = state.lock() {
                    guard.inbox = inbox;
                    guard.shares = shares;
                    guard.token_status = token_status;
                    guard.loading = false;
                }
                ctx.request_repaint();
            }
            FolderPreviewCommand::ProbeTailscaleOrigin { port } => {
                let outcome = probe_tailscale_serve_origin(port).map_or(
                    TailscaleProbeOutcome::NotFound,
                    TailscaleProbeOutcome::Found,
                );
                if let Ok(mut guard) = state.lock() {
                    guard.probing_tailscale = false;
                    guard.completed_tailscale_probe = Some(outcome);
                }
                ctx.request_repaint();
            }
        }
    }
}
