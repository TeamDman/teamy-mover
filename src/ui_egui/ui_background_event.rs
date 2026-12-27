use super::file_dialog_target::FileDialogTarget;
use std::path::PathBuf;

/// One-shot background results delivered to the `egui` window from native OS file dialogs or
/// shell Explorer launch helpers.
#[derive(Clone, Debug)]
pub(crate) enum UiBackgroundEvent {
    /// A native `rfd::FileDialog` completed (with `Some(path)` or `None` when cancelled).
    DialogCompleted {
        target: FileDialogTarget,
        picked_path: Option<PathBuf>,
    },
    /// An off-render-thread shell open or reveal operation failed.
    ActionFailed { message: String },
}
