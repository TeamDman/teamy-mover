//! Off-render-thread OS Explorer launch helpers and native file/folder dialog launchers.

use super::file_dialog_target::FileDialogTarget;
use super::ui_background_event::UiBackgroundEvent;
use crate::paths::display_canonical_path;
use eframe::egui::Context;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::thread;
use tracing::warn;

/// Open `path` in the system file manager on a tiny background thread.
///
/// When `create_if_missing` is `true` (for example opening the active Inbox or config directory),
/// missing directories are created before launching Explorer.
pub(crate) fn open_folder_in_explorer(
    path: PathBuf,
    create_if_missing: bool,
    events_tx: Sender<UiBackgroundEvent>,
    ctx: Context,
) {
    let _ = thread::Builder::new()
        .name("teamy-mover-open-folder".to_owned())
        .spawn(move || {
            if let Err(message) = open_folder_sync(&path, create_if_missing) {
                warn!(path = %path.display(), %message, "Failed opening folder in Explorer");
                let _ = events_tx.send(UiBackgroundEvent::ActionFailed { message });
                ctx.request_repaint();
            }
        });
}

/// Open a file or folder with the OS default application on a tiny background thread.
pub(crate) fn open_file_default(path: PathBuf, events_tx: Sender<UiBackgroundEvent>, ctx: Context) {
    let _ = thread::Builder::new()
        .name("teamy-mover-open-file".to_owned())
        .spawn(move || {
            if let Err(message) = open_file_sync(&path) {
                warn!(path = %path.display(), %message, "Failed opening file");
                let _ = events_tx.send(UiBackgroundEvent::ActionFailed { message });
                ctx.request_repaint();
            }
        });
}

/// Reveal and select `path` in Windows Explorer (`explorer.exe /select,"<path>"`) or open its
/// containing folder on non-Windows platforms, running cleanly off the render thread.
pub(crate) fn reveal_file_in_explorer(
    path: PathBuf,
    events_tx: Sender<UiBackgroundEvent>,
    ctx: Context,
) {
    let _ = thread::Builder::new()
        .name("teamy-mover-reveal-file".to_owned())
        .spawn(move || {
            if let Err(message) = reveal_file_sync(&path) {
                warn!(path = %path.display(), %message, "Failed revealing file in Explorer");
                let _ = events_tx.send(UiBackgroundEvent::ActionFailed { message });
                ctx.request_repaint();
            }
        });
}

/// Launch a native OS folder or file picker dialog (`rfd::FileDialog`) on a dedicated background
/// thread and deliver the selected path via `events_tx` + `ctx.request_repaint()`.
pub(crate) fn spawn_file_dialog(
    target: FileDialogTarget,
    initial_dir: Option<PathBuf>,
    events_tx: Sender<UiBackgroundEvent>,
    ctx: Context,
) {
    let _ = thread::Builder::new()
        .name("teamy-mover-file-dialog".to_owned())
        .spawn(move || {
            let mut dialog = rfd::FileDialog::new();
            if let Some(dir) = initial_dir.filter(|path| path.is_dir()) {
                dialog = dialog.set_directory(display_canonical_path(&dir));
            }
            let picked_path = match target {
                FileDialogTarget::InboxFolder => dialog
                    .set_title("Select Preferred Inbox Folder")
                    .pick_folder(),
                FileDialogTarget::AddShareFolder => dialog
                    .set_title("Select Folder to Share Read-Only")
                    .pick_folder(),
                FileDialogTarget::TokenFile => dialog
                    .set_title("Select Bearer Token File")
                    .add_filter("Text / Token Files", &["txt", "token"])
                    .add_filter("All Files", &["*"])
                    .pick_file(),
                FileDialogTarget::LedgerFile => dialog
                    .set_title("Select Backup Ledger File")
                    .add_filter("NDJSON Ledger Files", &["ndjson", "jsonl"])
                    .add_filter("All Files", &["*"])
                    .pick_file(),
            };
            let _ = events_tx.send(UiBackgroundEvent::DialogCompleted {
                target,
                picked_path,
            });
            ctx.request_repaint();
        });
}

fn open_folder_sync(path: &Path, create_if_missing: bool) -> Result<(), String> {
    if create_if_missing && !path.exists() {
        fs::create_dir_all(path)
            .map_err(|error| format!("Could not create folder '{}': {error}", path.display()))?;
    }
    if !path.is_dir() {
        return Err(format!("Folder does not exist: {}", path.display()));
    }
    let clean = display_canonical_path(path);
    open::that(&clean).map_err(|error| format!("Could not open folder '{clean}': {error}"))
}

fn open_file_sync(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("Path no longer exists: {}", path.display()));
    }
    let clean = display_canonical_path(path);
    open::that(&clean).map_err(|error| format!("Could not open '{clean}': {error}"))
}

#[cfg(windows)]
fn reveal_file_sync(path: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    if !path.exists() {
        return Err(format!("Path no longer exists: {}", path.display()));
    }
    let raw_arg = build_windows_explorer_select_arg(path);
    let _child = Command::new("explorer.exe")
        .raw_arg(&raw_arg)
        .spawn()
        .map_err(|error| format!("Could not launch Windows Explorer: {error}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn reveal_file_sync(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("Path no longer exists: {}", path.display()));
    }
    let target = path.parent().unwrap_or(path);
    let clean = display_canonical_path(target);
    open::that(&clean).map_err(|error| format!("Could not open folder '{clean}': {error}"))
}

/// Format the raw Windows command-line argument `/select,"<clean-path>"` for `explorer.exe`,
/// stripping any `\\?\` verbatim prefix that Explorer rejects.
#[cfg_attr(not(windows), allow(dead_code, reason = "Tested across platforms"))]
fn build_windows_explorer_select_arg(path: &Path) -> String {
    let clean = display_canonical_path(path).replace('"', "");
    format!("/select,\"{clean}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_explorer_select_arg_without_verbatim_prefix() {
        let arg =
            build_windows_explorer_select_arg(Path::new(r"\\?\D:\Inbox Folder\photo (1).jpg"));
        assert_eq!(arg, r#"/select,"D:\Inbox Folder\photo (1).jpg""#);
    }
}
