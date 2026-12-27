use super::clipboard_worker_command::ClipboardWorkerCommand;
use super::clipboard_worker_state::ClipboardWorkerState;
use crate::clipboard::ClipboardHistoryEntry;
use crate::clipboard::ClipboardUsageStore;
use crate::clipboard::MAX_HISTORY_ITEMS_READ;
use crate::clipboard::MAX_SHARED_CLIPBOARD_TEXT_BYTES;
use crate::clipboard::compute_clipboard_sha256;
use crate::clipboard::current_unix_ms;
use crate::clipboard::read_current_clipboard_text;
use crate::clipboard::read_windows_clipboard_history;
use crate::mobile_serve::normalize_tailscale_https_origin;
use eframe::egui::Context;
use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::thread;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::Instant;
use tracing::warn;

const SELF_COPY_SUPPRESS_WINDOW: Duration = Duration::from_millis(1500);

/// Background worker running all `WinRT` clipboard history reads, Win32 clipboard reads,
/// hash-only usage persistence, and optional Tailscale Serve origin discovery off the UI thread.
pub(crate) struct ClipboardWorker {
    sender: Sender<ClipboardWorkerCommand>,
    state: Arc<Mutex<ClipboardWorkerState>>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for ClipboardWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardWorker").finish_non_exhaustive()
    }
}

impl ClipboardWorker {
    /// Start the background clipboard worker thread and trigger an initial refresh.
    #[must_use]
    pub(crate) fn start(
        ctx: Context,
        usage_path: PathBuf,
        listen_port: u16,
        probe_tailscale: bool,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();
        let state = Arc::new(Mutex::new(ClipboardWorkerState {
            loading: true,
            ..ClipboardWorkerState::default()
        }));
        let state_for_thread = Arc::clone(&state);

        let thread = thread::Builder::new()
            .name("teamy-mover-clipboard-worker".to_owned())
            .spawn(move || {
                run_worker_loop(
                    &receiver,
                    &state_for_thread,
                    &ctx,
                    &usage_path,
                    listen_port,
                    probe_tailscale,
                );
            })
            .ok();

        let _ = sender.send(ClipboardWorkerCommand::Refresh);
        Self {
            sender,
            state,
            thread,
        }
    }

    /// Clone a command sender for the Win32 `WM_CLIPBOARDUPDATE` watcher thread.
    #[must_use]
    pub(crate) fn command_sender(&self) -> Sender<ClipboardWorkerCommand> {
        self.sender.clone()
    }

    /// Snapshot the latest worker state without blocking on `WinRT` or disk I/O.
    #[must_use]
    pub(crate) fn snapshot(&self) -> ClipboardWorkerState {
        self.state.lock().map_or_default(|guard| guard.clone())
    }

    /// Request a fresh Windows Clipboard History snapshot off the UI thread.
    pub(crate) fn request_refresh(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.loading = true;
        }
        let _ = self.sender.send(ClipboardWorkerCommand::Refresh);
    }

    /// Record a copy or share interaction for `sha256` to update usage-based ranking.
    pub(crate) fn record_use(&self, sha256: String, suppress_next_clipboard_event: bool) {
        let _ = self.sender.send(ClipboardWorkerCommand::RecordUse {
            sha256,
            suppress_next_clipboard_event,
        });
    }

    /// Stop the worker thread cleanly.
    pub(crate) fn shutdown(&mut self) {
        let _ = self.sender.send(ClipboardWorkerCommand::Shutdown);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ClipboardWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "Worker command dispatch keeps session history, usage store, and self-copy suppression cohesive"
)]
fn run_worker_loop(
    receiver: &Receiver<ClipboardWorkerCommand>,
    state: &Arc<Mutex<ClipboardWorkerState>>,
    ctx: &Context,
    usage_path: &Path,
    listen_port: u16,
    probe_tailscale: bool,
) {
    let mut usage_store = match ClipboardUsageStore::open(usage_path) {
        Ok(store) => store,
        Err(error) => {
            warn!(%error, path = %usage_path.display(), "Failed loading clipboard usage store; starting fresh");
            ClipboardUsageStore::empty(usage_path)
        }
    };
    let mut session_entries: HashMap<String, ClipboardHistoryEntry> = HashMap::new();
    let mut suppressed_self_copy: Option<(String, Instant)> = None;

    while let Ok(command) = receiver.recv() {
        match command {
            ClipboardWorkerCommand::Shutdown => break,
            ClipboardWorkerCommand::Refresh => {
                let snapshot = read_windows_clipboard_history();
                for mut item in snapshot.entries {
                    let (count, last_used) = usage_store.stats(&item.sha256);
                    item.usage_count = count;
                    item.last_used_unix_ms = last_used;
                    session_entries
                        .entry(item.sha256.clone())
                        .and_modify(|existing| {
                            existing.captured_at_unix_ms =
                                existing.captured_at_unix_ms.max(item.captured_at_unix_ms);
                            existing.from_windows_history |= item.from_windows_history;
                            existing.usage_count = count;
                            existing.last_used_unix_ms = last_used;
                        })
                        .or_insert(item);
                }
                prune_session_entries(&mut session_entries);

                let detected_origin = if probe_tailscale {
                    probe_tailscale_serve_origin(listen_port)
                } else {
                    None
                };

                let merged = collect_entries_with_stats(&mut session_entries, &usage_store);
                if let Ok(mut guard) = state.lock() {
                    guard.windows_history_enabled = snapshot.windows_history_enabled;
                    guard.status_note = snapshot.status_note;
                    guard.entries = merged;
                    guard.loading = false;
                    if detected_origin.is_some() {
                        guard.detected_tailscale_origin = detected_origin;
                    }
                    guard.last_refreshed_unix_ms = Some(current_unix_ms());
                }
                ctx.request_repaint();
            }
            ClipboardWorkerCommand::ClipboardChanged => {
                let Some(text) = read_current_clipboard_text() else {
                    continue;
                };
                if text.trim().is_empty() || text.len() > MAX_SHARED_CLIPBOARD_TEXT_BYTES {
                    continue;
                }
                let sha256 = compute_clipboard_sha256(&text);
                let is_self_copy =
                    suppressed_self_copy
                        .as_ref()
                        .is_some_and(|(suppressed_sha, until)| {
                            *suppressed_sha == sha256 && Instant::now() < *until
                        });
                if is_self_copy {
                    suppressed_self_copy = None;
                    continue;
                }

                let now_ms = current_unix_ms();
                let (count, last_used) = usage_store.record_use(&sha256, now_ms);
                if let Err(error) = usage_store.save() {
                    warn!(%error, "Failed saving clipboard usage counts");
                }
                session_entries
                    .entry(sha256.clone())
                    .and_modify(|existing| {
                        existing.captured_at_unix_ms = now_ms;
                        existing.usage_count = count;
                        existing.last_used_unix_ms = last_used;
                    })
                    .or_insert_with(|| {
                        let id = format!("live-{}", &sha256[..16]);
                        ClipboardHistoryEntry::new(id, text, now_ms, count, last_used, false)
                    });
                prune_session_entries(&mut session_entries);

                let merged = collect_entries_with_stats(&mut session_entries, &usage_store);
                if let Ok(mut guard) = state.lock() {
                    guard.entries = merged;
                    guard.last_refreshed_unix_ms = Some(now_ms);
                }
                ctx.request_repaint();
            }
            ClipboardWorkerCommand::RecordUse {
                sha256,
                suppress_next_clipboard_event,
            } => {
                if suppress_next_clipboard_event {
                    suppressed_self_copy =
                        Some((sha256.clone(), Instant::now() + SELF_COPY_SUPPRESS_WINDOW));
                }
                let now_ms = current_unix_ms();
                let (count, last_used) = usage_store.record_use(&sha256, now_ms);
                if let Err(error) = usage_store.save() {
                    warn!(%error, "Failed saving clipboard usage counts");
                }
                if let Some(entry) = session_entries.get_mut(&sha256) {
                    entry.usage_count = count;
                    entry.last_used_unix_ms = last_used;
                }
                let merged = collect_entries_with_stats(&mut session_entries, &usage_store);
                if let Ok(mut guard) = state.lock() {
                    guard.entries = merged;
                }
                ctx.request_repaint();
            }
        }
    }
}

fn collect_entries_with_stats(
    session_entries: &mut HashMap<String, ClipboardHistoryEntry>,
    usage_store: &ClipboardUsageStore,
) -> Vec<ClipboardHistoryEntry> {
    for entry in session_entries.values_mut() {
        let (count, last_used) = usage_store.stats(&entry.sha256);
        entry.usage_count = count;
        entry.last_used_unix_ms = last_used;
    }
    session_entries.values().cloned().collect()
}

fn prune_session_entries(session_entries: &mut HashMap<String, ClipboardHistoryEntry>) {
    if session_entries.len() <= MAX_HISTORY_ITEMS_READ {
        return;
    }
    let mut keys: Vec<(String, u64, u64)> = session_entries
        .values()
        .map(|entry| {
            (
                entry.sha256.clone(),
                entry.last_used_unix_ms.max(entry.captured_at_unix_ms),
                entry.usage_count,
            )
        })
        .collect();
    keys.sort_by(|lhs, rhs| rhs.1.cmp(&lhs.1).then_with(|| rhs.2.cmp(&lhs.2)));
    for (evict_sha, _, _) in keys.into_iter().skip(MAX_HISTORY_ITEMS_READ) {
        session_entries.remove(&evict_sha);
    }
}

/// Best-effort off-thread lookup of a live `tailscale serve` HTTPS route targeting `127.0.0.1:<port>`.
fn probe_tailscale_serve_origin(port: u16) -> Option<String> {
    let mut cmd = Command::new("tailscale");
    cmd.args(["serve", "status", "--json"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    extract_tailscale_origin_for_port(&stdout, port)
}

/// Parse `tailscale serve status --json` output and find the `https://*.ts.net[:port]` endpoint
/// whose proxy target matches `127.0.0.1:<port>` or `localhost:<port>`.
#[must_use]
pub(crate) fn extract_tailscale_origin_for_port(json_text: &str, port: u16) -> Option<String> {
    let web_idx = json_text.find("\"Web\"")?;
    let after_web = &json_text[web_idx..];
    let targets = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
    ];

    let mut search_from = 0_usize;
    while let Some(rel_ts) = after_web[search_from..].find(".ts.net") {
        let ts_pos = search_from + rel_ts;
        let quote_start = after_web[..ts_pos].rfind('"')?;
        let quote_end = ts_pos + after_web[ts_pos..].find('"')?;
        let host_port = &after_web[quote_start + 1..quote_end];
        let after_key = &after_web[quote_end + 1..];

        // Inspect only up to the next `.ts.net` host entry inside `"Web"`.
        let block_end = after_key.find(".ts.net").unwrap_or(after_key.len());
        let host_block = &after_key[..block_end];
        if targets.iter().any(|target| {
            host_block.contains(&format!("\"{target}\""))
                || host_block.contains(&format!("\"{target}/\""))
        }) && let Some(origin) =
            normalize_tailscale_https_origin(&format!("https://{host_port}"))
        {
            return Some(origin);
        }

        search_from = quote_end + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_tailscale_origin_matching_loopback_port() {
        let sample = r#"{
            "TCP": { "8444": { "HTTPS": true } },
            "Web": {
                "other.example.ts.net:8443": {
                    "Handlers": { "/": { "Proxy": "http://127.0.0.1:9999" } }
                },
                "desktop.example.ts.net:8444": {
                    "Handlers": { "/": { "Proxy": "http://127.0.0.1:7356" } }
                }
            }
        }"#;
        assert_eq!(
            extract_tailscale_origin_for_port(sample, 7356).as_deref(),
            Some("https://desktop.example.ts.net:8444")
        );
        assert_eq!(extract_tailscale_origin_for_port(sample, 7777), None);
    }
}
