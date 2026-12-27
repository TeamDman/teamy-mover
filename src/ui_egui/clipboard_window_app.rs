//! Native `eframe`/`egui` desktop window for Teamy Mover: intentional clipboard sharing,
//! preferred Inbox management with live contents preview, read-only share folder management,
//! and persistent `serve-config.json` settings.

use super::clipboard_server_info::ClipboardServerInfo;
use super::clipboard_theme::ClipboardTheme;
use super::clipboard_watcher::ClipboardWatcher;
use super::clipboard_worker::ClipboardWorker;
use super::explorer_actions;
use super::file_dialog_target::FileDialogTarget;
use super::folder_preview_state::FolderPreviewState;
use super::folder_preview_worker::FolderPreviewWorker;
use super::inbox_preview_entry::InboxPreviewEntry;
use super::inbox_preview_snapshot::format_byte_size;
use super::mover_window_tab::MoverWindowTab;
use super::screen_rect::ScreenRect;
use super::settings_form_state::SettingsFormState;
use super::share_folder_status::ShareFolderStatus;
use super::tailscale_probe_outcome::TailscaleProbeOutcome;
use super::token_file_status::TokenFileStatus;
use super::ui_background_event::UiBackgroundEvent;
use super::win32_window;
use super::win32_window::WindowDpiGuard;
use super::window_placement::WindowPlacement;
use crate::clipboard::ClipboardHistoryAvailability;
use crate::clipboard::ClipboardHistoryEntry;
use crate::clipboard::ClipboardSortMode;
use crate::clipboard::ClipboardUsageStore;
use crate::clipboard::MAX_HISTORY_ITEMS_DISPLAYED;
use crate::clipboard::SharedClipboardEntry;
use crate::clipboard::SharedClipboardStore;
use crate::clipboard::current_unix_ms;
use crate::mobile_serve::MobileServerConfig;
use crate::mobile_serve::MobileShareRoot;
use crate::mobile_serve::ServeProfileConfig;
use crate::mobile_serve::normalize_tailscale_https_origin;
use crate::paths::default_app_data_dir;
use crate::paths::display_canonical_path;
use crate::paths::normalized_path_key;
use eframe::egui::Align;
use eframe::egui::Button;
use eframe::egui::CentralPanel;
use eframe::egui::Color32;
use eframe::egui::Context;
use eframe::egui::Frame;
use eframe::egui::IconData;
use eframe::egui::Key;
use eframe::egui::Label;
use eframe::egui::Layout;
use eframe::egui::Margin;
use eframe::egui::Panel;
use eframe::egui::RichText;
use eframe::egui::ScrollArea;
use eframe::egui::Sides;
use eframe::egui::Stroke;
use eframe::egui::TextEdit;
use eframe::egui::Ui;
use eframe::egui::ViewportBuilder;
use eframe::egui::ViewportCommand;
use eyre::Context as _;
use eyre::ensure;
use jiff::Timestamp;
use jiff::ZonedDateTime;
use jiff::tz::TimeZone;
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc;
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::time::Duration;
use std::time::Instant;
use teamy_cancellation::CancellationScope;
use tracing::warn;

const DEFAULT_WINDOW_INNER_SIZE: [f32; 2] = [1080.0, 720.0];
const MIN_WINDOW_INNER_SIZE: [f32; 2] = [660.0, 480.0];
const WIDE_SPLIT_THRESHOLD_PT: f32 = 880.0;
const WINDOW_PLACEMENT_SAVE_DEBOUNCE: Duration = Duration::from_millis(750);
const FOCUS_REFRESH_DELAY: Duration = Duration::from_millis(150);
const FOCUS_REFRESH_COOLDOWN: Duration = Duration::from_secs(1);
const INBOX_LIVE_REFRESH_INTERVAL: Duration = Duration::from_secs(3);
const MAX_HOVER_TOOLTIP_CHARS: usize = 800;

/// Strip legacy window geometry from `eframe`'s `app.ron` so physical-pixel
/// [`WindowPlacement`] owns multi-monitor DPI restore cleanly.
fn clear_eframe_persisted_window_geometry(mut builder: ViewportBuilder) -> ViewportBuilder {
    builder.position = None;
    builder.inner_size = Some(DEFAULT_WINDOW_INNER_SIZE.into());
    builder.maximized = None;
    builder.fullscreen = None;
    builder
}

/// Launch the interactive Teamy Mover desktop window on the main OS thread.
///
/// # Errors
/// Returns an error if the native window or graphics backend fails to initialize.
pub fn run_clipboard_window(
    server_info: ClipboardServerInfo,
    shared_store: Arc<SharedClipboardStore>,
    cancellation: &CancellationScope,
) -> eyre::Result<()> {
    #[cfg(windows)]
    crate::windows_startup::detach_standalone_console();

    let initial_title = server_info.live_config.snapshot_config().title().to_owned();
    let window_title = format!("Teamy Mover — {initial_title}");
    let viewport = ViewportBuilder::default()
        .with_inner_size(DEFAULT_WINDOW_INNER_SIZE)
        .with_min_inner_size(MIN_WINDOW_INNER_SIZE)
        .with_title(window_title.clone());

    // Suppress eframe's built-in icon setter so our embedded `main_icon` PE resource applies from frame 1.
    #[cfg(windows)]
    let viewport = viewport.with_icon(IconData::default());

    let options = eframe::NativeOptions {
        viewport,
        persist_window: false,
        window_builder: Some(Box::new(clear_eframe_persisted_window_geometry)),
        ..eframe::NativeOptions::default()
    };

    let app_dir = default_app_data_dir();
    let cancellation = cancellation.clone();
    eframe::run_native(
        &window_title,
        options,
        Box::new(move |cc| {
            let app = ClipboardWindowApp::new(cc, app_dir, server_info, shared_store, cancellation);
            Ok(Box::new(app))
        }),
    )
    .map_err(|error| eyre::eyre!("desktop window failed: {error}"))
}

struct ClipboardWindowApp {
    app_dir: PathBuf,
    server_info: ClipboardServerInfo,
    saved_profile: ServeProfileConfig,
    config_file_exists: bool,
    shared_store: Arc<SharedClipboardStore>,
    worker: ClipboardWorker,
    watcher: ClipboardWatcher,
    folder_worker: FolderPreviewWorker,
    background_tx: Sender<UiBackgroundEvent>,
    background_rx: Receiver<UiBackgroundEvent>,
    dialog_in_flight: Option<FileDialogTarget>,
    cancellation: CancellationScope,
    dpi_guard: WindowDpiGuard,
    saved_window_placement: Option<WindowPlacement>,
    pending_window_placement: Option<WindowPlacement>,
    placement_dirty_since: Option<Instant>,
    last_normal_rect: Option<ScreenRect>,
    pending_initial_maximize: bool,
    last_zoom_factor: f32,
    last_shared_version: u64,
    was_focused: bool,
    pending_focus_refresh_at: Option<Instant>,
    last_focus_refresh_at: Option<Instant>,
    last_inbox_refresh_at: Instant,

    // Navigation & global feedback
    active_tab: MoverWindowTab,
    status_notice: Option<(String, Color32, Instant)>,
    copied_conn_until: Option<Instant>,

    // Tab 1: Clipboard UI state
    custom_share_text: String,
    custom_share_label: String,
    search_query: String,
    sort_mode: ClipboardSortMode,
    expanded_history_sha: Option<String>,
    expanded_shared_id: Option<String>,

    // Tab 2: Inbox & Shares UI state
    inbox_path_input: String,
    add_share_input: String,

    // Tab 3: Settings UI state
    settings_form: SettingsFormState,
}

impl ClipboardWindowApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        app_dir: PathBuf,
        server_info: ClipboardServerInfo,
        shared_store: Arc<SharedClipboardStore>,
        cancellation: CancellationScope,
    ) -> Self {
        ClipboardTheme::apply(&cc.egui_ctx);

        #[cfg(windows)]
        if let Err(error) = win32_window::apply_embedded_window_icon(cc) {
            warn!(%error, "Could not apply embedded executable window icon");
        }

        let zoom_factor = cc.egui_ctx.zoom_factor();
        let dpi_guard = win32_window::install_dpi_guard(cc, MIN_WINDOW_INNER_SIZE, zoom_factor);

        let saved_window_placement = match WindowPlacement::load(&app_dir) {
            Ok(saved) => saved,
            Err(error) => {
                warn!(%error, "Failed loading saved window placement");
                None
            }
        };
        let mut pending_initial_maximize = false;
        #[cfg(windows)]
        if let Some(hwnd) = dpi_guard.hwnd_bits() {
            match win32_window::restore_initial_window_placement(
                hwnd,
                saved_window_placement.as_ref(),
            ) {
                Ok(should_maximize) => pending_initial_maximize = should_maximize,
                Err(error) => {
                    warn!(%error, "Could not restore initial physical window placement");
                }
            }
        }
        let last_normal_rect = saved_window_placement.map(WindowPlacement::normal_rect);

        let saved_profile = server_info.saved_profile.clone();
        let config_file_exists = server_info.config_path.exists();
        let settings_form = SettingsFormState::from_profile(
            &saved_profile,
            server_info.configured_tailscale_origin.as_deref(),
        );
        let initial_config = server_info.live_config.snapshot_config();
        let initial_inbox = initial_config.inbox().path().to_path_buf();
        let inbox_path_input = display_canonical_path(&initial_inbox);
        let initial_shares: Vec<PathBuf> =
            saved_profile.read_dirs.iter().map(PathBuf::from).collect();
        let initial_token_file = settings_form.effective_token_file();

        let probe_tailscale = server_info.configured_tailscale_origin.is_none();
        let worker = ClipboardWorker::start(
            cc.egui_ctx.clone(),
            ClipboardUsageStore::default_path(),
            server_info.listen_addr.port(),
            probe_tailscale,
        );
        let watcher = ClipboardWatcher::start(worker.command_sender());
        let folder_worker = FolderPreviewWorker::start(
            cc.egui_ctx.clone(),
            initial_inbox,
            initial_shares,
            initial_token_file,
        );
        let (background_tx, background_rx) = mpsc::channel();
        let last_shared_version = shared_store.version();

        Self {
            app_dir,
            server_info,
            saved_profile,
            config_file_exists,
            shared_store,
            worker,
            watcher,
            folder_worker,
            background_tx,
            background_rx,
            dialog_in_flight: None,
            cancellation,
            dpi_guard,
            saved_window_placement,
            pending_window_placement: None,
            placement_dirty_since: None,
            last_normal_rect,
            pending_initial_maximize,
            last_zoom_factor: zoom_factor,
            last_shared_version,
            was_focused: false,
            pending_focus_refresh_at: None,
            last_focus_refresh_at: None,
            last_inbox_refresh_at: Instant::now(),
            active_tab: MoverWindowTab::Clipboard,
            status_notice: None,
            copied_conn_until: None,
            custom_share_text: String::new(),
            custom_share_label: String::new(),
            search_query: String::new(),
            sort_mode: ClipboardSortMode::Usage,
            expanded_history_sha: None,
            expanded_shared_id: None,
            inbox_path_input,
            add_share_input: String::new(),
            settings_form,
        }
    }

    fn set_notice(&mut self, message: impl Into<String>, color: Color32) {
        self.status_notice = Some((
            message.into(),
            color,
            Instant::now() + Duration::from_secs(6),
        ));
    }

    fn active_inbox_path(&self) -> PathBuf {
        self.server_info
            .live_config
            .snapshot_config()
            .inbox()
            .path()
            .to_path_buf()
    }

    fn trigger_folder_scan(&mut self) {
        let inbox_path = self.active_inbox_path();
        let share_dirs: Vec<PathBuf> = self
            .saved_profile
            .read_dirs
            .iter()
            .map(PathBuf::from)
            .collect();
        let token_file = self.settings_form.effective_token_file();
        self.last_inbox_refresh_at = Instant::now();
        self.folder_worker
            .request_scan(inbox_path, share_dirs, token_file);
    }

    fn effective_tailscale_origin(&self, detected_origin: Option<&str>) -> Option<String> {
        let trimmed = self.settings_form.tailscale_origin_input.trim();
        if !trimmed.is_empty() {
            return normalize_tailscale_https_origin(trimmed);
        }
        if self.settings_form.origin_user_edited {
            return None;
        }
        self.server_info
            .configured_tailscale_origin
            .as_deref()
            .and_then(normalize_tailscale_https_origin)
            .or_else(|| detected_origin.and_then(normalize_tailscale_https_origin))
    }

    fn copy_connection_string(&mut self, ctx: &Context, detected_origin: Option<&str>) {
        let Some(origin) = self.effective_tailscale_origin(detected_origin) else {
            self.set_notice(
                "Configure a valid https://*.ts.net[:port] origin in Settings or start `tailscale serve` first.",
                ClipboardTheme::WARN,
            );
            return;
        };
        let active_cfg = self.server_info.live_config.snapshot_config();
        let Some(conn_str) = active_cfg.connection_string(&origin) else {
            self.set_notice(
                "Could not format connection string for the active origin.",
                ClipboardTheme::ERR,
            );
            return;
        };
        ctx.copy_text(conn_str);
        self.copied_conn_until = Some(Instant::now() + Duration::from_secs(3));
        self.set_notice(
            "Connection string copied (paste into Android Teamy Mover).",
            ClipboardTheme::OK,
        );
    }

    fn build_hot_reload_config(
        &self,
        profile: &ServeProfileConfig,
    ) -> eyre::Result<MobileServerConfig> {
        let inbox_path = profile.resolve_inbox_dir();
        if !inbox_path.exists() {
            fs::create_dir_all(&inbox_path).with_context(|| {
                format!(
                    "could not create inbox directory '{}'",
                    inbox_path.display()
                )
            })?;
        }
        let merged_read_dirs = profile.merge_read_dirs(
            &self.server_info.extra_cli_read_dirs,
            self.server_info.include_saved_shares,
        );
        let ledger_path = profile.resolve_ledger_file();
        MobileServerConfig::load(
            &inbox_path,
            &merged_read_dirs,
            &self.server_info.active_token_file,
            self.server_info.listen_addr.port(),
            profile.max_upload_mib,
            profile.title.clone(),
            Some(&ledger_path),
        )
    }

    fn apply_inbox_path(&mut self, raw_path: &str) {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            self.set_notice("Inbox path cannot be empty.", ClipboardTheme::ERR);
            return;
        }
        let candidate = PathBuf::from(trimmed);
        let result: eyre::Result<String> = (|| {
            match fs::symlink_metadata(&candidate) {
                Ok(meta) => {
                    ensure!(
                        meta.is_dir(),
                        "Inbox path exists and is not a directory: {}",
                        candidate.display()
                    );
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    fs::create_dir_all(&candidate).with_context(|| {
                        format!("Could not create inbox directory '{}'", candidate.display())
                    })?;
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("Could not inspect inbox path '{}'", candidate.display())
                    });
                }
            }
            let validated_root = MobileShareRoot::open("inbox".to_owned(), None, &candidate, true)?;
            let canonical_display = display_canonical_path(validated_root.path());

            let mut updated_profile = self.saved_profile.clone();
            updated_profile.inbox_dir = Some(canonical_display.clone());
            let new_config = self.build_hot_reload_config(&updated_profile)?;
            self.server_info.live_config.reload_config(new_config)?;
            updated_profile.save(&self.server_info.config_path)?;
            self.saved_profile = updated_profile;
            self.config_file_exists = true;
            Ok(canonical_display)
        })();

        match result {
            Ok(canonical_display) => {
                self.inbox_path_input = canonical_display;
                self.trigger_folder_scan();
                self.set_notice(
                    "Inbox folder updated, saved, and hot-reloaded live.",
                    ClipboardTheme::OK,
                );
            }
            Err(error) => {
                self.set_notice(
                    format!("Failed switching inbox: {error}"),
                    ClipboardTheme::ERR,
                );
            }
        }
    }

    fn reset_inbox_to_default(&mut self) {
        let result: eyre::Result<String> = (|| {
            let mut updated_profile = self.saved_profile.clone();
            updated_profile.inbox_dir = None;
            let new_config = self.build_hot_reload_config(&updated_profile)?;
            let canonical_display = display_canonical_path(new_config.inbox().path());
            self.server_info.live_config.reload_config(new_config)?;
            updated_profile.save(&self.server_info.config_path)?;
            self.saved_profile = updated_profile;
            self.config_file_exists = true;
            Ok(canonical_display)
        })();

        match result {
            Ok(canonical_display) => {
                self.inbox_path_input = canonical_display;
                self.trigger_folder_scan();
                self.set_notice(
                    "Inbox reset to default app data location and hot-reloaded live.",
                    ClipboardTheme::OK,
                );
            }
            Err(error) => {
                self.set_notice(
                    format!("Failed resetting inbox: {error}"),
                    ClipboardTheme::ERR,
                );
            }
        }
    }

    fn add_share_folder(&mut self, raw_path: &str) {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            self.set_notice("Enter a folder path to share.", ClipboardTheme::WARN);
            return;
        }
        let mut updated_profile = self.saved_profile.clone();
        let added = match updated_profile.add_read_dir(Path::new(trimmed)) {
            Ok(added) => added,
            Err(error) => {
                self.set_notice(format!("Cannot share folder: {error}"), ClipboardTheme::ERR);
                return;
            }
        };
        if !added {
            self.add_share_input.clear();
            self.set_notice(
                "Folder is already in the shared read-only list.",
                ClipboardTheme::MUTED,
            );
            return;
        }

        let reload_and_save: eyre::Result<()> = (|| {
            let new_config = self.build_hot_reload_config(&updated_profile)?;
            self.server_info.live_config.reload_config(new_config)?;
            updated_profile.save(&self.server_info.config_path)?;
            Ok(())
        })();

        match reload_and_save {
            Ok(()) => {
                self.saved_profile = updated_profile;
                self.config_file_exists = true;
                self.add_share_input.clear();
                self.trigger_folder_scan();
                self.set_notice(
                    "Added shared read-only folder and hot-reloaded live.",
                    ClipboardTheme::OK,
                );
            }
            Err(error) => {
                self.set_notice(
                    format!("Failed adding shared folder: {error}"),
                    ClipboardTheme::ERR,
                );
            }
        }
    }

    fn remove_share_folder(&mut self, dir: &str) {
        let mut updated_profile = self.saved_profile.clone();
        if !updated_profile.remove_read_dir(Path::new(dir)) {
            return;
        }
        if let Err(error) = updated_profile.save(&self.server_info.config_path) {
            self.set_notice(
                format!("Failed saving updated share list: {error}"),
                ClipboardTheme::ERR,
            );
            return;
        }
        self.saved_profile = updated_profile;
        self.config_file_exists = true;

        match self
            .build_hot_reload_config(&self.saved_profile)
            .and_then(|cfg| self.server_info.live_config.reload_config(cfg))
        {
            Ok(()) => {
                self.trigger_folder_scan();
                self.set_notice(
                    "Removed shared folder and hot-reloaded live.",
                    ClipboardTheme::OK,
                );
            }
            Err(error) => {
                self.trigger_folder_scan();
                self.set_notice(
                    format!(
                        "Removed from config; live reload blocked by another invalid root: {error}"
                    ),
                    ClipboardTheme::WARN,
                );
            }
        }
    }

    fn clear_all_share_folders(&mut self) {
        let mut updated_profile = self.saved_profile.clone();
        let removed = updated_profile.clear_read_dirs();
        if removed == 0 {
            return;
        }
        let result: eyre::Result<()> = (|| {
            let new_config = self.build_hot_reload_config(&updated_profile)?;
            self.server_info.live_config.reload_config(new_config)?;
            updated_profile.save(&self.server_info.config_path)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.saved_profile = updated_profile;
                self.config_file_exists = true;
                self.trigger_folder_scan();
                self.set_notice(
                    format!("Cleared {removed} shared folder(s) and hot-reloaded live."),
                    ClipboardTheme::OK,
                );
            }
            Err(error) => {
                self.set_notice(
                    format!("Failed clearing shared folders: {error}"),
                    ClipboardTheme::ERR,
                );
            }
        }
    }

    fn save_settings(&mut self, ctx: &Context) {
        let updated_profile = match self.settings_form.apply_to_profile(&self.saved_profile) {
            Ok(profile) => profile,
            Err(error) => {
                self.set_notice(error.to_string(), ClipboardTheme::ERR);
                return;
            }
        };

        let result: eyre::Result<()> = (|| {
            let new_config = self.build_hot_reload_config(&updated_profile)?;
            self.server_info.live_config.reload_config(new_config)?;
            updated_profile.save(&self.server_info.config_path)?;
            Ok(())
        })();

        if let Err(error) = result {
            self.set_notice(
                format!("Failed saving settings: {error}"),
                ClipboardTheme::ERR,
            );
            return;
        }

        self.saved_profile = updated_profile.clone();
        self.config_file_exists = true;
        self.server_info
            .configured_tailscale_origin
            .clone_from(&updated_profile.tailscale_origin);
        self.settings_form = SettingsFormState::from_profile(
            &self.saved_profile,
            self.server_info.configured_tailscale_origin.as_deref(),
        );

        let live_title = self
            .server_info
            .live_config
            .snapshot_config()
            .title()
            .to_owned();
        ctx.send_viewport_cmd(ViewportCommand::Title(format!(
            "Teamy Mover — {live_title}"
        )));
        self.trigger_folder_scan();

        let port_restart = SettingsFormState::requires_port_restart(
            &self.saved_profile,
            self.server_info.listen_addr.port(),
        );
        let token_restart = SettingsFormState::requires_token_restart(
            &self.saved_profile,
            &self.server_info.active_token_file,
        );
        let (notice_msg, notice_color) = match (port_restart, token_restart) {
            (true, true) => (
                "Saved — restart Teamy Mover to bind new port and use new token file.",
                ClipboardTheme::WARN,
            ),
            (true, false) => (
                "Saved — restart Teamy Mover to bind new port.",
                ClipboardTheme::WARN,
            ),
            (false, true) => (
                "Saved — restart Teamy Mover to use new token file.",
                ClipboardTheme::WARN,
            ),
            (false, false) => ("Settings saved and applied live.", ClipboardTheme::OK),
        };
        self.set_notice(notice_msg, notice_color);
    }

    fn reset_saved_config(&mut self, ctx: &Context) {
        self.settings_form.confirm_reset_pending = false;
        let remove_result = match fs::remove_file(&self.server_info.config_path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        };
        if let Err(error) = remove_result {
            self.set_notice(
                format!("Failed resetting serve-config.json: {error}"),
                ClipboardTheme::ERR,
            );
            return;
        }

        let default_profile = ServeProfileConfig::default();
        self.saved_profile = default_profile.clone();
        self.config_file_exists = false;
        self.server_info.configured_tailscale_origin = None;
        self.settings_form = SettingsFormState::from_profile(&default_profile, None);

        let reload_res = self
            .build_hot_reload_config(&default_profile)
            .and_then(|cfg| self.server_info.live_config.reload_config(cfg));

        let active_inbox = self.active_inbox_path();
        self.inbox_path_input = display_canonical_path(&active_inbox);
        let live_title = self
            .server_info
            .live_config
            .snapshot_config()
            .title()
            .to_owned();
        ctx.send_viewport_cmd(ViewportCommand::Title(format!(
            "Teamy Mover — {live_title}"
        )));
        self.trigger_folder_scan();

        match reload_res {
            Ok(()) => {
                let needs_restart = SettingsFormState::requires_port_restart(
                    &self.saved_profile,
                    self.server_info.listen_addr.port(),
                ) || SettingsFormState::requires_token_restart(
                    &self.saved_profile,
                    &self.server_info.active_token_file,
                );
                if needs_restart {
                    self.set_notice(
                        "Reset serve-config.json to defaults (files, token, and ledger preserved) — restart to restore default port/token.",
                        ClipboardTheme::WARN,
                    );
                } else {
                    self.set_notice(
                        "Reset serve-config.json to defaults (files, token, and ledger preserved).",
                        ClipboardTheme::OK,
                    );
                }
            }
            Err(error) => {
                self.set_notice(
                    format!("Removed serve-config.json, but live reload failed: {error}"),
                    ClipboardTheme::WARN,
                );
            }
        }
    }

    fn drain_background_events(&mut self) {
        while let Ok(event) = self.background_rx.try_recv() {
            match event {
                UiBackgroundEvent::DialogCompleted {
                    target,
                    picked_path,
                } => {
                    if self.dialog_in_flight == Some(target) {
                        self.dialog_in_flight = None;
                    }
                    let Some(path) = picked_path else {
                        continue;
                    };
                    let display = display_canonical_path(&path);
                    match target {
                        FileDialogTarget::InboxFolder => {
                            self.inbox_path_input = display.clone();
                            self.apply_inbox_path(&display);
                        }
                        FileDialogTarget::AddShareFolder => {
                            self.add_share_folder(&display);
                        }
                        FileDialogTarget::TokenFile => {
                            self.settings_form.token_file_input = display;
                            self.trigger_folder_scan();
                        }
                        FileDialogTarget::LedgerFile => {
                            self.settings_form.ledger_file_input = display;
                        }
                    }
                }
                UiBackgroundEvent::ActionFailed { message } => {
                    self.set_notice(message, ClipboardTheme::ERR);
                }
            }
        }

        if let Some(probe_result) = self.folder_worker.take_tailscale_probe_result() {
            match probe_result {
                TailscaleProbeOutcome::Found(origin) => {
                    self.settings_form
                        .tailscale_origin_input
                        .clone_from(&origin);
                    self.settings_form.origin_user_edited = true;
                    self.set_notice(
                        format!(
                            "Detected Tailscale origin: {origin} (click Save Settings to persist)."
                        ),
                        ClipboardTheme::OK,
                    );
                }
                TailscaleProbeOutcome::NotFound => {
                    let port = self.server_info.listen_addr.port();
                    self.set_notice(
                        format!("No active `tailscale serve` route found for 127.0.0.1:{port}."),
                        ClipboardTheme::WARN,
                    );
                }
            }
        }
    }

    fn sync_window_placement(&mut self, now: Instant) {
        #[cfg(windows)]
        {
            if let Some(hwnd) = self.dpi_guard.hwnd_bits()
                && let Some(captured) =
                    win32_window::capture_window_placement(hwnd, self.last_normal_rect)
            {
                if !captured.maximized() {
                    self.last_normal_rect = Some(captured.normal_rect());
                }
                if self.saved_window_placement != Some(captured)
                    && self.pending_window_placement != Some(captured)
                {
                    self.pending_window_placement = Some(captured);
                    self.placement_dirty_since = Some(now);
                }
            }
            if let (Some(pending), Some(dirty_since)) =
                (self.pending_window_placement, self.placement_dirty_since)
                && now.saturating_duration_since(dirty_since) >= WINDOW_PLACEMENT_SAVE_DEBOUNCE
            {
                if self.saved_window_placement != Some(pending) {
                    match pending.save(&self.app_dir) {
                        Ok(()) => self.saved_window_placement = Some(pending),
                        Err(error) => warn!(%error, "Failed saving window placement"),
                    }
                }
                self.pending_window_placement = None;
                self.placement_dirty_since = None;
            }
        }
        #[cfg(not(windows))]
        let _ = now;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Header renders brand title, live loopback status pill, quick Inbox/Connection actions, tab strip, and global status feedback cohesively"
    )]
    fn render_header(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        detected_origin: Option<&str>,
        shared_count: usize,
        folder_state: &FolderPreviewState,
    ) {
        let active_cfg = self.server_info.live_config.snapshot_config();
        let copy_active = self
            .copied_conn_until
            .is_some_and(|until| Instant::now() < until);
        let has_origin = self.effective_tailscale_origin(detected_origin).is_some();

        // Row 1: Title, live loopback status pill, Open Inbox, Copy Connection String
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Teamy Mover")
                    .strong()
                    .size(16.0)
                    .color(ClipboardTheme::ACCENT),
            );
            let live_title = active_cfg.title();
            if live_title != "Teamy Mover Desktop" && live_title != "Teamy Mover" {
                ui.label(
                    RichText::new(format!("· {}", truncate_chars(live_title, 28)))
                        .small()
                        .color(ClipboardTheme::MUTED),
                )
                .on_hover_text(live_title);
            }

            let status_text = format!("Listening on {}", self.server_info.listen_addr);
            let status_hover = if self.server_info.standalone_mode {
                format!(
                    "Embedded loopback server ({live_title}) on {}",
                    self.server_info.listen_addr
                )
            } else {
                format!(
                    "Mobile transfer server ({live_title}) on {}",
                    self.server_info.listen_addr
                )
            };
            Frame::new()
                .fill(Color32::from_rgb(20, 44, 38))
                .stroke(Stroke::new(1.0, ClipboardTheme::ACCENT_FILL))
                .corner_radius(4.0)
                .inner_margin(Margin::symmetric(8, 2))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(status_text)
                            .small()
                            .monospace()
                            .color(ClipboardTheme::OK),
                    )
                    .on_hover_text(status_hover);
                });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let copy_label = if copy_active {
                    "Copied ✓"
                } else {
                    "Copy Connection String"
                };
                let copy_btn = Button::new(RichText::new(copy_label).small().strong().color(
                    if has_origin {
                        Color32::from_rgb(16, 21, 29)
                    } else {
                        ClipboardTheme::MUTED
                    },
                ))
                .fill(if has_origin {
                    ClipboardTheme::ACCENT
                } else {
                    ClipboardTheme::SURFACE_DARK
                });

                if ui
                    .add_enabled(has_origin, copy_btn)
                    .on_disabled_hover_text(
                        "Set a Tailscale HTTPS origin in Settings or start `tailscale serve` first",
                    )
                    .clicked()
                {
                    self.copy_connection_string(ctx, detected_origin);
                }

                if ui
                    .small_button("Open Inbox")
                    .on_hover_text(display_canonical_path(active_cfg.inbox().path()))
                    .clicked()
                {
                    explorer_actions::open_folder_in_explorer(
                        active_cfg.inbox().path().to_path_buf(),
                        true,
                        self.background_tx.clone(),
                        ctx.clone(),
                    );
                }
            });
        });

        ui.add_space(6.0);

        // Row 2: Tab strip + global status notice
        let inbox_and_shares_count =
            folder_state.inbox.total_entries + self.saved_profile.read_dirs.len();
        let needs_restart = SettingsFormState::requires_port_restart(
            &self.saved_profile,
            self.server_info.listen_addr.port(),
        ) || SettingsFormState::requires_token_restart(
            &self.saved_profile,
            &self.server_info.active_token_file,
        );

        let clipboard_label = if shared_count > 0 {
            format!("Clipboard ({shared_count})")
        } else {
            "Clipboard".to_owned()
        };
        let inbox_label = format!("Inbox & Shares ({inbox_and_shares_count})");
        let settings_label = if needs_restart {
            "Settings •".to_owned()
        } else {
            "Settings".to_owned()
        };

        ui.horizontal_wrapped(|ui| {
            let tabs = [
                (
                    MoverWindowTab::Clipboard,
                    clipboard_label,
                    "Intentionally shared clipboard items and Windows Clipboard History Top 20"
                        .to_owned(),
                ),
                (
                    MoverWindowTab::InboxAndShares,
                    inbox_label,
                    format!(
                        "{} inbox item(s) · {} configured read-only share folder(s)",
                        folder_state.inbox.total_entries,
                        self.saved_profile.read_dirs.len()
                    ),
                ),
                (
                    MoverWindowTab::Settings,
                    settings_label,
                    if needs_restart {
                        "Persistent serve-config.json settings (restart pending for port or token change)"
                            .to_owned()
                    } else {
                        "Persistent serve-config.json settings (full `teamy-mover config` parity)"
                            .to_owned()
                    },
                ),
            ];

            for (tab, label, tooltip) in tabs {
                let selected = self.active_tab == tab;
                let btn = Button::new(RichText::new(label).strong().color(if selected {
                    Color32::from_rgb(16, 21, 29)
                } else {
                    Color32::WHITE
                }))
                .fill(if selected {
                    ClipboardTheme::ACCENT
                } else {
                    ClipboardTheme::CARD_DARK
                })
                .stroke(Stroke::new(
                    1.0,
                    if selected {
                        ClipboardTheme::ACCENT
                    } else {
                        ClipboardTheme::BORDER_DARK
                    },
                ));
                if ui.add(btn).on_hover_text(tooltip).clicked() && self.active_tab != tab {
                    self.active_tab = tab;
                    if matches!(
                        tab,
                        MoverWindowTab::InboxAndShares | MoverWindowTab::Settings
                    ) {
                        self.trigger_folder_scan();
                    }
                }
            }

            if let Some((ref notice, color, until)) = self.status_notice {
                if Instant::now() < until {
                    ui.add_space(8.0);
                    ui.label(RichText::new(notice).small().color(color));
                } else {
                    self.status_notice = None;
                }
            }
        });
    }

    fn render_clipboard_tab(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        shared_entries: &[SharedClipboardEntry],
        shared_hashes: &HashSet<String>,
        now_ms: u64,
    ) {
        let available_width = ui.available_width();
        if available_width >= WIDE_SPLIT_THRESHOLD_PT {
            Panel::left("mover-shared-left")
                .resizable(true)
                .default_size((available_width * 0.38).clamp(320.0, 440.0))
                .min_size(290.0)
                .max_size((available_width * 0.55).max(320.0))
                .frame(
                    Frame::new()
                        .fill(ClipboardTheme::PANEL_DARK)
                        .inner_margin(Margin::symmetric(14, 12)),
                )
                .show(ui, |ui| {
                    self.render_shared_section(ui, ctx, shared_entries, now_ms);
                });

            CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(ClipboardTheme::PANEL_DARK)
                        .inner_margin(Margin::symmetric(14, 12)),
                )
                .show(ui, |ui| {
                    self.render_history_section(ui, ctx, shared_hashes, now_ms);
                });
        } else {
            Panel::top("mover-shared-top")
                .resizable(true)
                .default_size(230.0)
                .min_size(160.0)
                .frame(
                    Frame::new()
                        .fill(ClipboardTheme::PANEL_DARK)
                        .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
                        .inner_margin(Margin::symmetric(14, 10)),
                )
                .show(ui, |ui| {
                    self.render_shared_section(ui, ctx, shared_entries, now_ms);
                });

            CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(ClipboardTheme::PANEL_DARK)
                        .inner_margin(Margin::symmetric(14, 10)),
                )
                .show(ui, |ui| {
                    self.render_history_section(ui, ctx, shared_hashes, now_ms);
                });
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Shared clipboard pane renders the custom-text composer and live shared entries list cohesively"
    )]
    fn render_shared_section(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        shared_entries: &[SharedClipboardEntry],
        now_ms: u64,
    ) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Intentionally Shared with Phone ({})",
                    shared_entries.len()
                ))
                .strong()
                .size(14.5)
                .color(ClipboardTheme::ACCENT),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !shared_entries.is_empty() && ui.small_button("Unshare All").clicked() {
                    self.shared_store.clear();
                    self.expanded_shared_id = None;
                    self.set_notice("Unshared all clipboard entries.", ClipboardTheme::MUTED);
                }
            });
        });
        ui.label(
            RichText::new(
                "Strictly opt-in: nothing is synced automatically. Only items listed here are served on /v1/clipboard.",
            )
            .small()
            .color(ClipboardTheme::MUTED),
        );
        ui.add_space(6.0);

        // Quick Share Custom Text box
        Frame::new()
            .fill(ClipboardTheme::SURFACE_DARK)
            .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(8, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let text_resp = ui.add(
                    TextEdit::singleline(&mut self.custom_share_text)
                        .desired_width(ui.available_width())
                        .hint_text("Type or paste custom text to share with phone…"),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let label_width = (ui.available_width() - 128.0).max(80.0);
                    ui.add(
                        TextEdit::singleline(&mut self.custom_share_label)
                            .desired_width(label_width)
                            .hint_text("Optional label…"),
                    );
                    let can_share = !self.custom_share_text.trim().is_empty();
                    let enter_pressed =
                        text_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                    let clicked = ui
                        .add_enabled(can_share, Button::new("Share Custom Text"))
                        .clicked();
                    if (clicked || enter_pressed) && can_share {
                        let text = std::mem::take(&mut self.custom_share_text);
                        let label = std::mem::take(&mut self.custom_share_label);
                        match self.shared_store.share(
                            text,
                            "desktop",
                            (!label.trim().is_empty()).then_some(label.as_str()),
                        ) {
                            Ok(entry) => {
                                self.worker.record_use(entry.sha256, false);
                                self.set_notice(
                                    "Shared custom text with phone.",
                                    ClipboardTheme::OK,
                                );
                            }
                            Err(err) => {
                                self.set_notice(
                                    format!("Share failed: {err}"),
                                    ClipboardTheme::ERR,
                                );
                            }
                        }
                    }
                });
            });

        ui.add_space(8.0);

        if shared_entries.is_empty() {
            Frame::new()
                .fill(ClipboardTheme::SURFACE_DARK)
                .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
                .corner_radius(6.0)
                .inner_margin(Margin::symmetric(10, 14))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Nothing is currently shared with your phone.")
                            .color(ClipboardTheme::MUTED),
                    );
                    ui.label(
                        RichText::new(
                            "Click Share on any Windows Clipboard History item, or send custom text above.",
                        )
                        .small()
                        .color(ClipboardTheme::MUTED),
                    );
                });
            return;
        }

        ScrollArea::vertical()
            .id_salt("shared-clipboard-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for entry in shared_entries {
                    self.render_shared_row(ui, ctx, entry, now_ms);
                    ui.add_space(6.0);
                }
            });
    }

    fn render_shared_row(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        entry: &SharedClipboardEntry,
        now_ms: u64,
    ) {
        let is_expanded = self.expanded_shared_id.as_deref() == Some(entry.id.as_str());
        Frame::new()
            .fill(ClipboardTheme::CARD_DARK)
            .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                ui.horizontal(|ui| {
                    let (dir_label, dir_color) = if entry.source == "phone" {
                        ("Phone -> Desktop", ClipboardTheme::WARN)
                    } else {
                        ("Desktop -> Phone", ClipboardTheme::ACCENT)
                    };
                    ui.label(RichText::new(dir_label).small().strong().color(dir_color));
                    if let Some(ref lbl) = entry.label {
                        ui.label(
                            RichText::new(format!("· {lbl}"))
                                .small()
                                .color(ClipboardTheme::OK),
                        );
                    }
                    ui.label(
                        RichText::new(format_age(entry.shared_at_unix_ms, now_ms))
                            .small()
                            .color(ClipboardTheme::MUTED),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .small_button(RichText::new("Unshare").color(ClipboardTheme::ERR))
                            .clicked()
                        {
                            self.shared_store.remove(&entry.id);
                            if is_expanded {
                                self.expanded_shared_id = None;
                            }
                            self.set_notice("Unshared entry from phone.", ClipboardTheme::MUTED);
                        }
                        if ui.small_button("Copy").clicked() {
                            ctx.copy_text(entry.text.clone());
                            self.worker.record_use(entry.sha256.clone(), true);
                            self.set_notice("Copied to desktop clipboard.", ClipboardTheme::OK);
                        }
                    });
                });

                ui.add_space(3.0);

                let preview = entry.preview(120);
                let tooltip = truncate_chars(&entry.text, MAX_HOVER_TOOLTIP_CHARS);
                let resp = ui
                    .add(Label::new(RichText::new(preview).monospace()).truncate())
                    .on_hover_text(tooltip);
                if resp.clicked() {
                    self.expanded_shared_id = if is_expanded {
                        None
                    } else {
                        Some(entry.id.clone())
                    };
                }

                if is_expanded {
                    ui.add_space(4.0);
                    let mut full_text = entry.text.clone();
                    ui.add(
                        TextEdit::multiline(&mut full_text)
                            .desired_width(ui.available_width())
                            .desired_rows(4)
                            .code_editor()
                            .interactive(false),
                    );
                }
            });
    }

    fn render_history_section(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        shared_hashes: &HashSet<String>,
        now_ms: u64,
    ) {
        let worker_state = self.worker.snapshot();

        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Windows Clipboard History (Top 20)")
                    .strong()
                    .size(14.5),
            );
            ui.add_space(6.0);
            let (badge_text, badge_color) =
                history_availability_badge(worker_state.loading, worker_state.availability);
            ui.label(RichText::new(badge_text).small().color(badge_color));

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Refresh History").clicked() {
                    self.worker.request_refresh();
                    self.set_notice(
                        "Refreshing Windows clipboard history…",
                        ClipboardTheme::MUTED,
                    );
                }
            });
        });

        if let Some(ref note) = worker_state.status_note {
            ui.label(RichText::new(note).small().color(ClipboardTheme::WARN));
        }

        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Filter:")
                    .small()
                    .color(ClipboardTheme::MUTED),
            );
            let filter_width = (ui.available_width() - 250.0).clamp(140.0, 340.0);
            ui.add(
                TextEdit::singleline(&mut self.search_query)
                    .desired_width(filter_width)
                    .hint_text("Search clipboard snippets…"),
            );
            if !self.search_query.is_empty() && ui.small_button("Clear").clicked() {
                self.search_query.clear();
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                for mode in [ClipboardSortMode::Recent, ClipboardSortMode::Usage] {
                    let selected = self.sort_mode == mode;
                    let btn = Button::new(RichText::new(mode.label()).small().color(if selected {
                        Color32::from_rgb(16, 21, 29)
                    } else {
                        Color32::WHITE
                    }))
                    .fill(if selected {
                        ClipboardTheme::ACCENT
                    } else {
                        ClipboardTheme::SURFACE_DARK
                    });
                    if ui.add(btn).clicked() {
                        self.sort_mode = mode;
                    }
                }
                ui.label(RichText::new("Sort:").small().color(ClipboardTheme::MUTED));
            });
        });

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);

        let needle = self.search_query.trim().to_ascii_lowercase();
        let mut ranked: Vec<ClipboardHistoryEntry> = worker_state
            .entries
            .into_iter()
            .filter(|entry| needle.is_empty() || entry.text.to_ascii_lowercase().contains(&needle))
            .collect();
        ClipboardHistoryEntry::rank_entries(&mut ranked, self.sort_mode);
        ranked.truncate(MAX_HISTORY_ITEMS_DISPLAYED);

        if ranked.is_empty() {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                let empty_msg = if needle.is_empty() {
                    "No text clipboard items captured yet."
                } else {
                    "No clipboard history items match your filter."
                };
                ui.label(RichText::new(empty_msg).color(ClipboardTheme::MUTED));
                ui.label(
                    RichText::new(
                        "Copy any snippet on Windows or click Refresh History while this window is focused.",
                    )
                    .small()
                    .color(ClipboardTheme::MUTED),
                );
            });
            return;
        }

        ScrollArea::vertical()
            .id_salt("windows-clipboard-history-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (index, entry) in ranked.iter().enumerate() {
                    let is_shared = shared_hashes.contains(&entry.sha256);
                    self.render_history_row(ui, ctx, index + 1, entry, is_shared, now_ms);
                    ui.add_space(5.0);
                }
            });
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Single clipboard history card renders metadata badges, Copy/Share buttons, preview, and expandable text"
    )]
    fn render_history_row(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        rank: usize,
        entry: &ClipboardHistoryEntry,
        is_shared: bool,
        now_ms: u64,
    ) {
        let is_expanded = self.expanded_history_sha.as_deref() == Some(entry.sha256.as_str());
        let stroke_color = if is_shared {
            ClipboardTheme::ACCENT_FILL
        } else {
            ClipboardTheme::BORDER_DARK
        };

        Frame::new()
            .fill(ClipboardTheme::SURFACE_DARK)
            .stroke(Stroke::new(1.0, stroke_color))
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                ui.horizontal(|ui| {
                    let rank_badge = if entry.usage_count > 0 {
                        format!("#{rank} · {}x", entry.usage_count)
                    } else {
                        format!("#{rank}")
                    };
                    ui.label(
                        RichText::new(rank_badge)
                            .small()
                            .monospace()
                            .strong()
                            .color(if entry.usage_count > 0 {
                                ClipboardTheme::ACCENT
                            } else {
                                ClipboardTheme::MUTED
                            }),
                    );

                    let origin_badge = if entry.from_windows_history {
                        "Win History"
                    } else {
                        "Live"
                    };
                    ui.label(
                        RichText::new(origin_badge)
                            .small()
                            .color(ClipboardTheme::MUTED),
                    );

                    let ts = entry.last_used_unix_ms.max(entry.captured_at_unix_ms);
                    ui.label(
                        RichText::new(format!(
                            "· {} · {} chars",
                            format_age(ts, now_ms),
                            entry.text.chars().count()
                        ))
                        .small()
                        .color(ClipboardTheme::MUTED),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if is_shared {
                            let btn = Button::new(
                                RichText::new("Shared ✓ (Unshare)")
                                    .small()
                                    .strong()
                                    .color(ClipboardTheme::OK),
                            )
                            .fill(Color32::from_rgb(22, 52, 42));
                            if ui.add(btn).clicked() {
                                self.shared_store.remove_by_sha256(&entry.sha256);
                                self.set_notice(
                                    "Unshared entry from phone.",
                                    ClipboardTheme::MUTED,
                                );
                            }
                        } else {
                            let btn = Button::new(
                                RichText::new("Share")
                                    .small()
                                    .strong()
                                    .color(Color32::from_rgb(16, 21, 29)),
                            )
                            .fill(ClipboardTheme::ACCENT);
                            if ui.add(btn).clicked() {
                                match self.shared_store.share(entry.text.clone(), "desktop", None) {
                                    Ok(_) => {
                                        self.worker.record_use(entry.sha256.clone(), false);
                                        self.set_notice(
                                            "Shared with phone (/v1/clipboard).",
                                            ClipboardTheme::OK,
                                        );
                                    }
                                    Err(err) => {
                                        self.set_notice(
                                            format!("Share failed: {err}"),
                                            ClipboardTheme::ERR,
                                        );
                                    }
                                }
                            }
                        }

                        if ui.small_button("Copy").clicked() {
                            ctx.copy_text(entry.text.clone());
                            self.worker.record_use(entry.sha256.clone(), true);
                            self.set_notice("Copied to Windows clipboard.", ClipboardTheme::OK);
                        }
                    });
                });

                ui.add_space(3.0);

                let tooltip = truncate_chars(&entry.text, MAX_HOVER_TOOLTIP_CHARS);
                let preview_resp = ui
                    .add(Label::new(RichText::new(&entry.preview).monospace()).truncate())
                    .on_hover_text(tooltip);
                if preview_resp.clicked() {
                    self.expanded_history_sha = if is_expanded {
                        None
                    } else {
                        Some(entry.sha256.clone())
                    };
                }

                if is_expanded {
                    ui.add_space(4.0);
                    let mut full_text = entry.text.clone();
                    ui.add(
                        TextEdit::multiline(&mut full_text)
                            .desired_width(ui.available_width())
                            .desired_rows(5)
                            .code_editor()
                            .interactive(false),
                    );
                }
            });
    }

    fn render_inbox_and_shares_tab(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        folder_state: &FolderPreviewState,
    ) {
        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(ClipboardTheme::PANEL_DARK)
                    .inner_margin(Margin::symmetric(14, 12)),
            )
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("inbox-and-shares-page-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.render_inbox_config_card(ui, ctx, folder_state);
                        ui.add_space(10.0);
                        self.render_inbox_preview_card(ui, ctx, folder_state);
                        ui.add_space(10.0);
                        self.render_shared_folders_card(ui, ctx, folder_state);
                    });
            });
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Preferred Inbox Folder card renders active path, live summary pill, Explorer/Reset actions, editable path + Browse, and switch safety notice"
    )]
    fn render_inbox_config_card(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        folder_state: &FolderPreviewState,
    ) {
        let active_inbox = self.active_inbox_path();
        let active_inbox_display = display_canonical_path(&active_inbox);
        let default_inbox = ServeProfileConfig::default().resolve_inbox_dir();
        let default_inbox_display = display_canonical_path(&default_inbox);
        let is_custom_inbox = self.saved_profile.inbox_dir.is_some()
            || normalized_path_key(&active_inbox_display)
                != normalized_path_key(&default_inbox_display);

        Frame::new()
            .fill(ClipboardTheme::SURFACE_DARK)
            .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                // Header row: title + summary pill + Open/Refresh/Reset buttons
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Preferred Inbox Folder")
                            .strong()
                            .size(14.5)
                            .color(ClipboardTheme::ACCENT),
                    );

                    let (pill_text, pill_color) = if folder_state.loading
                        && folder_state.inbox.inbox_path.as_os_str().is_empty()
                    {
                        ("Scanning…".to_owned(), ClipboardTheme::MUTED)
                    } else if folder_state.inbox.error.is_some() {
                        ("Unavailable".to_owned(), ClipboardTheme::ERR)
                    } else if !folder_state.inbox.exists {
                        ("Not created yet".to_owned(), ClipboardTheme::WARN)
                    } else if folder_state.inbox.total_entries == 0 {
                        ("Empty".to_owned(), ClipboardTheme::OK)
                    } else {
                        (folder_state.inbox.summary_pill(), ClipboardTheme::ACCENT)
                    };
                    Frame::new()
                        .fill(ClipboardTheme::CARD_DARK)
                        .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
                        .corner_radius(4.0)
                        .inner_margin(Margin::symmetric(7, 2))
                        .show(ui, |ui| {
                            let resp = ui.label(RichText::new(pill_text).small().color(pill_color));
                            if let Some(ref err) = folder_state.inbox.error {
                                let _ = resp.on_hover_text(err);
                            } else if folder_state.inbox.exists {
                                let _ = resp.on_hover_text(format!(
                                    "{} file(s), {} folder(s), {} bytes total",
                                    folder_state.inbox.total_files,
                                    folder_state.inbox.total_dirs,
                                    folder_state.inbox.total_bytes
                                ));
                            }
                        });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(is_custom_inbox, Button::new("Reset to Default").small())
                            .on_hover_text(format!("Switch back to {default_inbox_display}"))
                            .clicked()
                        {
                            self.reset_inbox_to_default();
                        }
                        if ui.small_button("Refresh").clicked() {
                            self.trigger_folder_scan();
                        }
                        if ui.small_button("Open in Explorer").clicked() {
                            explorer_actions::open_folder_in_explorer(
                                active_inbox.clone(),
                                true,
                                self.background_tx.clone(),
                                ctx.clone(),
                            );
                        }
                    });
                });

                ui.add_space(4.0);

                // Active path display
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Active:")
                            .small()
                            .color(ClipboardTheme::MUTED),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(&active_inbox_display)
                                .small()
                                .monospace()
                                .color(ClipboardTheme::OK),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&active_inbox_display);
                    if !is_custom_inbox {
                        ui.label(
                            RichText::new("(default)")
                                .small()
                                .color(ClipboardTheme::MUTED),
                        );
                    }
                });

                ui.add_space(6.0);

                // Editable inbox path + Apply + Browse
                let mut submit_inbox = false;
                ui.horizontal(|ui| {
                    let input_width = (ui.available_width() - 155.0).max(150.0);
                    let resp = ui.add(
                        TextEdit::singleline(&mut self.inbox_path_input)
                            .desired_width(input_width)
                            .hint_text("Path to preferred inbox folder…"),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        submit_inbox = true;
                    }

                    let can_apply = !self.inbox_path_input.trim().is_empty();
                    if ui
                        .add_enabled(
                            can_apply,
                            Button::new(
                                RichText::new("Apply")
                                    .strong()
                                    .color(Color32::from_rgb(16, 21, 29)),
                            )
                            .fill(ClipboardTheme::ACCENT),
                        )
                        .clicked()
                    {
                        submit_inbox = true;
                    }

                    let browse_enabled = self.dialog_in_flight.is_none();
                    if ui
                        .add_enabled(browse_enabled, Button::new("Browse…"))
                        .clicked()
                    {
                        self.dialog_in_flight = Some(FileDialogTarget::InboxFolder);
                        explorer_actions::spawn_file_dialog(
                            FileDialogTarget::InboxFolder,
                            Some(active_inbox.clone()),
                            self.background_tx.clone(),
                            ctx.clone(),
                        );
                    }
                });

                if submit_inbox {
                    let path_text = self.inbox_path_input.clone();
                    self.apply_inbox_path(&path_text);
                }

                // Non-blocking switch safety status line when edited path differs from active inbox
                let trimmed_input = self.inbox_path_input.trim();
                if !trimmed_input.is_empty()
                    && normalized_path_key(trimmed_input)
                        != normalized_path_key(&active_inbox_display)
                {
                    ui.add_space(5.0);
                    let (safety_msg, is_empty_safe) = folder_state.inbox.switch_safety_message();
                    ui.label(RichText::new(safety_msg).small().color(if is_empty_safe {
                        ClipboardTheme::OK
                    } else {
                        ClipboardTheme::WARN
                    }));
                }
            });
    }

    fn render_inbox_preview_card(
        &self,
        ui: &mut Ui,
        ctx: &Context,
        folder_state: &FolderPreviewState,
    ) {
        let snapshot = &folder_state.inbox;
        Frame::new()
            .fill(ClipboardTheme::SURFACE_DARK)
            .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Inbox Contents Preview")
                            .strong()
                            .size(14.0),
                    );
                    let subtitle = if snapshot.truncated {
                        format!(
                            "Showing first {} of {} items (folders first, newest first)",
                            snapshot.entries.len(),
                            snapshot.total_entries
                        )
                    } else if snapshot.total_entries > 0 {
                        format!(
                            "{} item(s) · {}",
                            snapshot.total_entries,
                            format_byte_size(snapshot.total_bytes)
                        )
                    } else {
                        "0 items".to_owned()
                    };
                    ui.label(RichText::new(subtitle).small().color(ClipboardTheme::MUTED));
                    if folder_state.loading {
                        ui.label(
                            RichText::new("· Scanning…")
                                .small()
                                .color(ClipboardTheme::MUTED),
                        );
                    }
                });

                ui.add_space(6.0);

                if let Some(ref error) = snapshot.error {
                    ui.label(RichText::new(error).small().color(ClipboardTheme::ERR));
                    return;
                }

                if snapshot.entries.is_empty() {
                    Frame::new()
                        .fill(ClipboardTheme::CARD_DARK)
                        .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
                        .corner_radius(4.0)
                        .inner_margin(Margin::symmetric(10, 10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            let headline = if snapshot.exists {
                                "Inbox is currently empty."
                            } else {
                                "Inbox directory does not exist yet."
                            };
                            ui.label(RichText::new(headline).color(ClipboardTheme::MUTED));
                            ui.label(
                                RichText::new(
                                    "Files uploaded from your Android phone will appear here so you can inspect or open them before changing folders.",
                                )
                                .small()
                                .color(ClipboardTheme::MUTED),
                            );
                        });
                    return;
                }

                ScrollArea::vertical()
                    .id_salt("inbox-preview-entries-scroll")
                    .max_height(260.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for entry in &snapshot.entries {
                            self.render_inbox_preview_row(ui, ctx, entry);
                            ui.add_space(4.0);
                        }
                    });
            });
    }

    fn render_inbox_preview_row(&self, ui: &mut Ui, ctx: &Context, entry: &InboxPreviewEntry) {
        let full_path_display = display_canonical_path(&entry.path);
        let size_label = if entry.is_dir {
            "—".to_owned()
        } else {
            format_byte_size(entry.size_bytes)
        };
        let modified_label = format_local_timestamp(entry.modified_unix_ms);

        Frame::new()
            .fill(ClipboardTheme::CARD_DARK)
            .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
            .corner_radius(4.0)
            .inner_margin(Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                Sides::new().shrink_left().show(
                    ui,
                    |ui| {
                        let (badge, badge_color) = if entry.is_dir {
                            ("[DIR]", ClipboardTheme::ACCENT)
                        } else {
                            ("[FILE]", ClipboardTheme::MUTED)
                        };
                        ui.label(
                            RichText::new(badge)
                                .small()
                                .monospace()
                                .strong()
                                .color(badge_color),
                        );
                        ui.add(Label::new(RichText::new(&entry.name).monospace()).truncate())
                            .on_hover_text(format!(
                                "{full_path_display}\nSize: {size_label} · Modified: {modified_label}"
                            ));
                    },
                    |ui| {
                        if ui.small_button("Show in Explorer").clicked() {
                            explorer_actions::reveal_file_in_explorer(
                                entry.path.clone(),
                                self.background_tx.clone(),
                                ctx.clone(),
                            );
                        }
                        if ui.small_button("Open").clicked() {
                            if entry.is_dir {
                                explorer_actions::open_folder_in_explorer(
                                    entry.path.clone(),
                                    false,
                                    self.background_tx.clone(),
                                    ctx.clone(),
                                );
                            } else {
                                explorer_actions::open_file_default(
                                    entry.path.clone(),
                                    self.background_tx.clone(),
                                    ctx.clone(),
                                );
                            }
                        }
                        ui.label(
                            RichText::new(&modified_label)
                                .small()
                                .monospace()
                                .color(ClipboardTheme::MUTED),
                        );
                        ui.label(
                            RichText::new(&size_label)
                                .small()
                                .monospace()
                                .color(ClipboardTheme::MUTED),
                        );
                    },
                );
            });
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Shared Read-Only Folders card renders add/browse/clear bar and all configured share rows with Explorer and Remove actions"
    )]
    fn render_shared_folders_card(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        folder_state: &FolderPreviewState,
    ) {
        let mut share_to_remove: Option<String> = None;

        Frame::new()
            .fill(ClipboardTheme::SURFACE_DARK)
            .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Shared Read-Only Folders ({})",
                            self.saved_profile.read_dirs.len()
                        ))
                        .strong()
                        .size(14.5)
                        .color(ClipboardTheme::ACCENT),
                    );
                    ui.label(
                        RichText::new("Exposed read-only to your Android phone for browsing and download.")
                            .small()
                            .color(ClipboardTheme::MUTED),
                    );
                });

                if !self.server_info.include_saved_shares
                    || !self.server_info.extra_cli_read_dirs.is_empty()
                {
                    ui.add_space(4.0);
                    let cli_note = if self.server_info.include_saved_shares {
                        format!(
                            "Note: {} additional ad-hoc `--read-dir` CLI folder(s) are also served for this session.",
                            self.server_info.extra_cli_read_dirs.len()
                        )
                    } else {
                        "Note: Launched with `--no-saved-shares`; saved shares below are stored for future runs."
                            .to_owned()
                    };
                    ui.label(RichText::new(cli_note).small().color(ClipboardTheme::WARN));
                }

                ui.add_space(6.0);

                // Input bar: path + Add + Browse & Add + Clear All
                let mut submit_add = false;
                let mut trigger_clear_all = false;
                ui.horizontal_wrapped(|ui| {
                    let input_width = (ui.available_width() - 255.0).max(160.0);
                    let resp = ui.add(
                        TextEdit::singleline(&mut self.add_share_input)
                            .desired_width(input_width)
                            .hint_text("Existing folder path to share read-only…"),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        submit_add = true;
                    }

                    let can_add = !self.add_share_input.trim().is_empty();
                    if ui
                        .add_enabled(
                            can_add,
                            Button::new(
                                RichText::new("Add")
                                    .strong()
                                    .color(Color32::from_rgb(16, 21, 29)),
                            )
                            .fill(ClipboardTheme::ACCENT),
                        )
                        .clicked()
                    {
                        submit_add = true;
                    }

                    let browse_enabled = self.dialog_in_flight.is_none();
                    if ui
                        .add_enabled(browse_enabled, Button::new("Browse & Add…"))
                        .clicked()
                    {
                        self.dialog_in_flight = Some(FileDialogTarget::AddShareFolder);
                        explorer_actions::spawn_file_dialog(
                            FileDialogTarget::AddShareFolder,
                            None,
                            self.background_tx.clone(),
                            ctx.clone(),
                        );
                    }

                    let can_clear = !self.saved_profile.read_dirs.is_empty();
                    if ui
                        .add_enabled(
                            can_clear,
                            Button::new(RichText::new("Clear All").color(if can_clear {
                                ClipboardTheme::ERR
                            } else {
                                ClipboardTheme::MUTED
                            })),
                        )
                        .clicked()
                    {
                        trigger_clear_all = true;
                    }
                });

                if submit_add {
                    let candidate = self.add_share_input.clone();
                    self.add_share_folder(&candidate);
                }
                if trigger_clear_all {
                    self.clear_all_share_folders();
                }

                ui.add_space(8.0);

                if self.saved_profile.read_dirs.is_empty() {
                    Frame::new()
                        .fill(ClipboardTheme::CARD_DARK)
                        .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
                        .corner_radius(4.0)
                        .inner_margin(Margin::symmetric(10, 10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new("No read-only share folders configured.")
                                    .color(ClipboardTheme::MUTED),
                            );
                            ui.label(
                                RichText::new(
                                    "Add any desktop folder above (or via `teamy-mover config share add <dir>`) to browse and download it from your phone.",
                                )
                                .small()
                                .color(ClipboardTheme::MUTED),
                            );
                        });
                    return;
                }

                let read_dirs = self.saved_profile.read_dirs.clone();
                for (idx, dir_str) in read_dirs.iter().enumerate() {
                    let expected_root_id = format!("share-{}", idx + 1);
                    let status = folder_state
                        .shares
                        .iter()
                        .find(|item| {
                            normalized_path_key(&display_canonical_path(&item.path))
                                == normalized_path_key(dir_str)
                        })
                        .or_else(|| folder_state.shares.get(idx));
                    if self.render_share_folder_row(
                        ui,
                        ctx,
                        &expected_root_id,
                        dir_str,
                        status,
                    ) {
                        share_to_remove = Some(dir_str.clone());
                    }
                    ui.add_space(4.0);
                }
            });

        if let Some(dir) = share_to_remove {
            self.remove_share_folder(&dir);
        }
    }

    fn render_share_folder_row(
        &self,
        ui: &mut Ui,
        ctx: &Context,
        root_id: &str,
        dir_str: &str,
        status: Option<&ShareFolderStatus>,
    ) -> bool {
        let mut remove_clicked = false;
        let exists = status.is_none_or(|item| item.exists);

        Frame::new()
            .fill(ClipboardTheme::CARD_DARK)
            .stroke(Stroke::new(
                1.0,
                if exists {
                    ClipboardTheme::BORDER_DARK
                } else {
                    ClipboardTheme::WARN
                },
            ))
            .corner_radius(4.0)
            .inner_margin(Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                Sides::new().shrink_left().show(
                    ui,
                    |ui| {
                        Frame::new()
                            .fill(Color32::from_rgb(20, 44, 38))
                            .stroke(Stroke::new(1.0, ClipboardTheme::ACCENT_FILL))
                            .corner_radius(3.0)
                            .inner_margin(Margin::symmetric(6, 1))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(root_id)
                                        .small()
                                        .monospace()
                                        .strong()
                                        .color(ClipboardTheme::ACCENT),
                                );
                            });

                        ui.add(Label::new(RichText::new(dir_str).monospace()).truncate())
                            .on_hover_text(dir_str);
                    },
                    |ui| {
                        if ui
                            .small_button(RichText::new("Remove").color(ClipboardTheme::ERR))
                            .clicked()
                        {
                            remove_clicked = true;
                        }
                        if ui
                            .add_enabled(exists, Button::new("Open in Explorer").small())
                            .clicked()
                        {
                            explorer_actions::open_folder_in_explorer(
                                PathBuf::from(dir_str),
                                false,
                                self.background_tx.clone(),
                                ctx.clone(),
                            );
                        }
                        match status {
                            None => {
                                ui.label(
                                    RichText::new("Checking…")
                                        .small()
                                        .color(ClipboardTheme::MUTED),
                                );
                            }
                            Some(info) if !info.exists => {
                                ui.label(
                                    RichText::new("Missing")
                                        .small()
                                        .strong()
                                        .color(ClipboardTheme::WARN),
                                )
                                .on_hover_text(
                                    "Directory does not exist or is no longer accessible",
                                );
                            }
                            Some(info) => {
                                let count_label = match info.item_count {
                                    Some(0) => "Empty".to_owned(),
                                    Some(1) => "1 item".to_owned(),
                                    Some(n) => format!("{n} items"),
                                    None => "Readable".to_owned(),
                                };
                                ui.label(
                                    RichText::new(count_label).small().color(ClipboardTheme::OK),
                                );
                            }
                        }
                    },
                );
            });

        remove_clicked
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Settings tab exposes every ServeProfileConfig field with live reload, validation hints, token status, and 2-click config reset"
    )]
    fn render_settings_tab(
        &mut self,
        ui: &mut Ui,
        ctx: &Context,
        detected_origin: Option<&str>,
        folder_state: &FolderPreviewState,
    ) {
        let config_path_display = display_canonical_path(&self.server_info.config_path);
        let default_profile = ServeProfileConfig::default();
        let default_token_hint = display_canonical_path(&default_profile.resolve_token_file());
        let default_ledger_hint = display_canonical_path(&default_profile.resolve_ledger_file());
        let bound_port = self.server_info.listen_addr.port();
        let port_restart_needed =
            SettingsFormState::requires_port_restart(&self.saved_profile, bound_port);
        let token_restart_needed = SettingsFormState::requires_token_restart(
            &self.saved_profile,
            &self.server_info.active_token_file,
        );

        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(ClipboardTheme::PANEL_DARK)
                    .inner_margin(Margin::symmetric(14, 12)),
            )
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("settings-page-scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Card 1: Config file location
                        Frame::new()
                            .fill(ClipboardTheme::SURFACE_DARK)
                            .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
                            .corner_radius(6.0)
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                Sides::new().shrink_left().show(
                                    ui,
                                    |ui| {
                                        ui.label(
                                            RichText::new("Config file:")
                                                .small()
                                                .strong()
                                                .color(ClipboardTheme::MUTED),
                                        );
                                        ui.add(
                                            Label::new(
                                                RichText::new(&config_path_display)
                                                    .small()
                                                    .monospace(),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&config_path_display);
                                        let state_tag = if self.config_file_exists {
                                            ("(saved)", ClipboardTheme::OK)
                                        } else {
                                            ("(defaults)", ClipboardTheme::MUTED)
                                        };
                                        ui.label(RichText::new(state_tag.0).small().color(state_tag.1));
                                    },
                                    |ui| {
                                        if ui.small_button("Open Config Folder").clicked() {
                                            let folder = self
                                                .server_info
                                                .config_path
                                                .parent()
                                                .map_or_else(default_app_data_dir, Path::to_path_buf);
                                            explorer_actions::open_folder_in_explorer(
                                                folder,
                                                true,
                                                self.background_tx.clone(),
                                                ctx.clone(),
                                            );
                                        }
                                    },
                                );
                            });

                        ui.add_space(10.0);

                        // Card 2: Editable ServeProfileConfig fields
                        Frame::new()
                            .fill(ClipboardTheme::SURFACE_DARK)
                            .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
                            .corner_radius(6.0)
                            .inner_margin(Margin::symmetric(12, 12))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(
                                    RichText::new("Server & Connection Profile")
                                        .strong()
                                        .size(14.5)
                                        .color(ClipboardTheme::ACCENT),
                                );
                                ui.label(
                                    RichText::new(
                                        "Shared with `teamy-mover config`, `teamy-mover serve`, and `teamy-mover clipboard`.",
                                    )
                                    .small()
                                    .color(ClipboardTheme::MUTED),
                                );
                                ui.add_space(10.0);

                                // 1. Display Title
                                ui.label(RichText::new("Display Title").strong());
                                ui.horizontal(|ui| {
                                    let width = (ui.available_width() - 68.0).max(160.0);
                                    ui.add(
                                        TextEdit::singleline(&mut self.settings_form.title_input)
                                            .desired_width(width)
                                            .hint_text("Teamy Mover Desktop (default)"),
                                    );
                                    if ui
                                        .add_enabled(
                                            !self.settings_form.title_input.is_empty(),
                                            Button::new("Clear"),
                                        )
                                        .clicked()
                                    {
                                        self.settings_form.title_input.clear();
                                    }
                                });
                                ui.label(
                                    RichText::new(
                                        "Shown in the desktop window and Android client — hot-reloads live.",
                                    )
                                    .small()
                                    .color(ClipboardTheme::MUTED),
                                );
                                ui.add_space(10.0);

                                // 2. Tailscale HTTPS Origin
                                ui.label(RichText::new("Tailscale HTTPS Origin").strong());
                                ui.horizontal_wrapped(|ui| {
                                    let width = (ui.available_width() - 175.0).max(180.0);
                                    let origin_hint = detected_origin.map_or_else(
                                        || "https://<host>.<tailnet>.ts.net:8444".to_owned(),
                                        |origin| format!("Auto-detected: {origin}"),
                                    );
                                    let edit = ui.add(
                                        TextEdit::singleline(
                                            &mut self.settings_form.tailscale_origin_input,
                                        )
                                        .desired_width(width)
                                        .hint_text(origin_hint),
                                    );
                                    if edit.changed() {
                                        self.settings_form.origin_user_edited = true;
                                    }

                                    let detect_label = if folder_state.probing_tailscale {
                                        "Detecting…"
                                    } else {
                                        "Auto-Detect"
                                    };
                                    if ui
                                        .add_enabled(
                                            !folder_state.probing_tailscale,
                                            Button::new(detect_label),
                                        )
                                        .on_hover_text(format!(
                                            "Query `tailscale serve status --json` for port {bound_port}"
                                        ))
                                        .clicked()
                                    {
                                        self.folder_worker.request_tailscale_probe(bound_port);
                                    }
                                    if ui
                                        .add_enabled(
                                            !self.settings_form.tailscale_origin_input.is_empty(),
                                            Button::new("Clear"),
                                        )
                                        .clicked()
                                    {
                                        self.settings_form.tailscale_origin_input.clear();
                                        self.settings_form.origin_user_edited = false;
                                    }
                                });

                                ui.horizontal_wrapped(|ui| {
                                    let trimmed_origin =
                                        self.settings_form.tailscale_origin_input.trim();
                                    if !trimmed_origin.is_empty()
                                        && normalize_tailscale_https_origin(trimmed_origin)
                                            .is_none()
                                    {
                                        ui.label(
                                            RichText::new(
                                                "Expected `https://<host>.<tailnet>.ts.net[:port]`",
                                            )
                                            .small()
                                            .color(ClipboardTheme::ERR),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new("Used when copying Android connection strings.")
                                                .small()
                                                .color(ClipboardTheme::MUTED),
                                        );
                                    }
                                    if ui
                                        .small_button("Copy `tailscale serve` Command")
                                        .clicked()
                                    {
                                        ctx.copy_text(format!(
                                            "tailscale serve --bg --https=8444 http://127.0.0.1:{bound_port}"
                                        ));
                                        self.set_notice(
                                            "Copied `tailscale serve` command to clipboard.",
                                            ClipboardTheme::ACCENT,
                                        );
                                    }
                                });
                                ui.add_space(10.0);

                                // 3. Loopback Port & 4. Max Upload Size (MiB)
                                ui.horizontal_wrapped(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new("Loopback Port").strong());
                                        ui.horizontal(|ui| {
                                            ui.add(
                                                TextEdit::singleline(
                                                    &mut self.settings_form.port_input,
                                                )
                                                .desired_width(90.0)
                                                .hint_text("7356"),
                                            );
                                            ui.label(
                                                RichText::new(format!(
                                                    "127.0.0.1 (bound: {bound_port})"
                                                ))
                                                .small()
                                                .color(ClipboardTheme::MUTED),
                                            );
                                        });
                                    });

                                    ui.add_space(20.0);

                                    ui.vertical(|ui| {
                                        ui.label(RichText::new("Max Upload Size (MiB)").strong());
                                        ui.horizontal(|ui| {
                                            ui.add(
                                                TextEdit::singleline(
                                                    &mut self.settings_form.max_upload_mib_input,
                                                )
                                                .desired_width(90.0)
                                                .hint_text("2048"),
                                            );
                                            ui.label(
                                                RichText::new("1..=16384 MiB (hot-reloads live)")
                                                    .small()
                                                    .color(ClipboardTheme::MUTED),
                                            );
                                        });
                                    });
                                });

                                if port_restart_needed {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "Saved — restart Teamy Mover to bind new port ({})",
                                            self.saved_profile.port
                                        ))
                                        .small()
                                        .color(ClipboardTheme::WARN),
                                    );
                                }
                                ui.add_space(10.0);

                                // 5. Token File
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new("Token File").strong());
                                    match &folder_state.token_status {
                                        TokenFileStatus::Checking => {
                                            ui.label(
                                                RichText::new("Checking…")
                                                    .small()
                                                    .color(ClipboardTheme::MUTED),
                                            );
                                        }
                                        TokenFileStatus::Valid { .. } => {
                                            ui.label(
                                                RichText::new("Valid 64-hex token")
                                                    .small()
                                                    .color(ClipboardTheme::OK),
                                            );
                                        }
                                        TokenFileStatus::Missing { .. } => {
                                            ui.label(
                                                RichText::new(
                                                    "Not found (auto-generated on next start)",
                                                )
                                                .small()
                                                .color(ClipboardTheme::WARN),
                                            );
                                        }
                                        TokenFileStatus::Invalid { reason, .. } => {
                                            ui.label(
                                                RichText::new("Invalid token file")
                                                    .small()
                                                    .color(ClipboardTheme::ERR),
                                            )
                                            .on_hover_text(reason);
                                        }
                                    }
                                });
                                let mut rescan_token = false;
                                ui.horizontal(|ui| {
                                    let width = (ui.available_width() - 155.0).max(160.0);
                                    let edit = ui.add(
                                        TextEdit::singleline(
                                            &mut self.settings_form.token_file_input,
                                        )
                                        .desired_width(width)
                                        .hint_text(&default_token_hint),
                                    );
                                    if edit.changed() {
                                        rescan_token = true;
                                    }
                                    let browse_enabled = self.dialog_in_flight.is_none();
                                    if ui
                                        .add_enabled(browse_enabled, Button::new("Browse…"))
                                        .clicked()
                                    {
                                        self.dialog_in_flight = Some(FileDialogTarget::TokenFile);
                                        let init_dir = self
                                            .settings_form
                                            .effective_token_file()
                                            .parent()
                                            .map(Path::to_path_buf);
                                        explorer_actions::spawn_file_dialog(
                                            FileDialogTarget::TokenFile,
                                            init_dir,
                                            self.background_tx.clone(),
                                            ctx.clone(),
                                        );
                                    }
                                    if ui
                                        .add_enabled(
                                            !self.settings_form.token_file_input.is_empty(),
                                            Button::new("Default"),
                                        )
                                        .clicked()
                                    {
                                        self.settings_form.token_file_input.clear();
                                        rescan_token = true;
                                    }
                                });
                                if rescan_token {
                                    self.trigger_folder_scan();
                                }
                                if token_restart_needed {
                                    ui.label(
                                        RichText::new(
                                            "Saved — restart Teamy Mover to use new token file.",
                                        )
                                        .small()
                                        .color(ClipboardTheme::WARN),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(
                                            "Secret token contents are never stored in serve-config.json or displayed here.",
                                        )
                                        .small()
                                        .color(ClipboardTheme::MUTED),
                                    );
                                }
                                ui.add_space(10.0);

                                // 6. Backup Ledger File
                                ui.label(RichText::new("Backup Ledger File").strong());
                                ui.horizontal(|ui| {
                                    let width = (ui.available_width() - 155.0).max(160.0);
                                    ui.add(
                                        TextEdit::singleline(
                                            &mut self.settings_form.ledger_file_input,
                                        )
                                        .desired_width(width)
                                        .hint_text(&default_ledger_hint),
                                    );
                                    let browse_enabled = self.dialog_in_flight.is_none();
                                    if ui
                                        .add_enabled(browse_enabled, Button::new("Browse…"))
                                        .clicked()
                                    {
                                        self.dialog_in_flight = Some(FileDialogTarget::LedgerFile);
                                        let init_dir = self
                                            .settings_form
                                            .effective_ledger_file()
                                            .parent()
                                            .map(Path::to_path_buf);
                                        explorer_actions::spawn_file_dialog(
                                            FileDialogTarget::LedgerFile,
                                            init_dir,
                                            self.background_tx.clone(),
                                            ctx.clone(),
                                        );
                                    }
                                    if ui
                                        .add_enabled(
                                            !self.settings_form.ledger_file_input.is_empty(),
                                            Button::new("Default"),
                                        )
                                        .clicked()
                                    {
                                        self.settings_form.ledger_file_input.clear();
                                    }
                                });
                                ui.label(
                                    RichText::new(
                                        "Append-only NDJSON backup receipt & tombstone ledger — hot-reloads live.",
                                    )
                                    .small()
                                    .color(ClipboardTheme::MUTED),
                                );
                            });

                        ui.add_space(12.0);

                        // Action row: Save Settings, Copy Connection String, Reset Saved Config (2-click confirm)
                        let has_origin = self.effective_tailscale_origin(detected_origin).is_some();
                        let copy_active = self
                            .copied_conn_until
                            .is_some_and(|until| Instant::now() < until);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("Save Settings")
                                            .strong()
                                            .color(Color32::from_rgb(16, 21, 29)),
                                    )
                                    .fill(ClipboardTheme::ACCENT),
                                )
                                .clicked()
                            {
                                self.save_settings(ctx);
                            }

                            let copy_label = if copy_active {
                                "Connection String Copied ✓"
                            } else {
                                "Copy Connection String"
                            };
                            if ui
                                .add_enabled(has_origin, Button::new(copy_label))
                                .on_disabled_hover_text(
                                    "Enter or auto-detect a valid https://*.ts.net[:port] origin first",
                                )
                                .clicked()
                            {
                                self.copy_connection_string(ctx, detected_origin);
                            }

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if self.settings_form.confirm_reset_pending {
                                    if ui.button("Cancel").clicked() {
                                        self.settings_form.confirm_reset_pending = false;
                                    }
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new("Confirm Reset?")
                                                    .strong()
                                                    .color(Color32::from_rgb(16, 21, 29)),
                                            )
                                            .fill(ClipboardTheme::ERR),
                                        )
                                        .on_hover_text(
                                            "Removes serve-config.json only; never deletes inbox files, token, or ledger",
                                        )
                                        .clicked()
                                    {
                                        self.reset_saved_config(ctx);
                                    }
                                } else if ui
                                    .button(
                                        RichText::new("Reset Saved Config")
                                            .color(ClipboardTheme::ERR),
                                    )
                                    .on_hover_text(
                                        "Matches `teamy-mover config reset`: removes serve-config.json only; never touches user files, token, or ledger",
                                    )
                                    .clicked()
                                {
                                    self.settings_form.confirm_reset_pending = true;
                                }
                            });
                        });
                    });
            });
    }
}

impl eframe::App for ClipboardWindowApp {
    fn logic(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        if self.cancellation.is_cancelled() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        self.drain_background_events();

        let zoom = ctx.zoom_factor();
        if (zoom - self.last_zoom_factor).abs() > f32::EPSILON {
            self.last_zoom_factor = zoom;
            self.dpi_guard.update_zoom_factor(zoom);
        }
        let now = Instant::now();
        self.sync_window_placement(now);

        // Windows requires foreground focus for `Clipboard::GetHistoryItemsAsync()`. Whenever the
        // window gains focus (including right after startup), schedule a short-debounced refresh
        // so Windows Clipboard History and Inbox/Share previews stay fresh automatically.
        let is_focused = ctx.input(|i| i.viewport().focused.unwrap_or(false));
        if is_focused && !self.was_focused {
            let worker_state = self.worker.snapshot();
            let cooldown_elapsed = self
                .last_focus_refresh_at
                .is_none_or(|prev| now.saturating_duration_since(prev) >= FOCUS_REFRESH_COOLDOWN);
            if worker_state.availability.is_access_denied() || cooldown_elapsed {
                self.pending_focus_refresh_at = Some(now + FOCUS_REFRESH_DELAY);
            }
        } else if !is_focused {
            self.pending_focus_refresh_at = None;
        }
        self.was_focused = is_focused;

        if is_focused
            && let Some(due) = self.pending_focus_refresh_at
            && now >= due
        {
            self.pending_focus_refresh_at = None;
            self.last_focus_refresh_at = Some(now);
            self.worker.request_refresh();
            self.trigger_folder_scan();
        }

        // While actively viewing Inbox & Shares in focus, gently refresh inbox contents so new
        // phone uploads or Explorer moves show up automatically off the render thread.
        if is_focused
            && self.active_tab == MoverWindowTab::InboxAndShares
            && now.saturating_duration_since(self.last_inbox_refresh_at)
                >= INBOX_LIVE_REFRESH_INTERVAL
            && !self.folder_worker.snapshot().loading
        {
            self.trigger_folder_scan();
        }

        let current_shared_ver = self.shared_store.version();
        if current_shared_ver == self.last_shared_version {
            let repaint_delay = if self.pending_focus_refresh_at.is_some() {
                Duration::from_millis(50)
            } else {
                Duration::from_millis(350)
            };
            ctx.request_repaint_after(repaint_delay);
        } else {
            self.last_shared_version = current_shared_ver;
            ctx.request_repaint();
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if std::mem::take(&mut self.pending_initial_maximize) {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(true));
        }

        let detected_origin = self.worker.snapshot().detected_tailscale_origin;
        let folder_state = self.folder_worker.snapshot();
        let shared_entries = self.shared_store.list();
        let shared_hashes: HashSet<String> = shared_entries
            .iter()
            .map(|entry| entry.sha256.clone())
            .collect();
        let now_ms = current_unix_ms();

        Panel::top("mover-clipboard-header")
            .frame(
                Frame::new()
                    .fill(ClipboardTheme::SURFACE_DARK)
                    .stroke(Stroke::new(1.0, ClipboardTheme::BORDER_DARK))
                    .inner_margin(Margin::symmetric(14, 10)),
            )
            .show(ui, |ui| {
                self.render_header(
                    ui,
                    &ctx,
                    detected_origin.as_deref(),
                    shared_entries.len(),
                    &folder_state,
                );
            });

        match self.active_tab {
            MoverWindowTab::Clipboard => {
                self.render_clipboard_tab(ui, &ctx, &shared_entries, &shared_hashes, now_ms);
            }
            MoverWindowTab::InboxAndShares => {
                self.render_inbox_and_shares_tab(ui, &ctx, &folder_state);
            }
            MoverWindowTab::Settings => {
                self.render_settings_tab(ui, &ctx, detected_origin.as_deref(), &folder_state);
            }
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(placement) = self.pending_window_placement
            && self.saved_window_placement != Some(placement)
            && let Err(error) = placement.save(&self.app_dir)
        {
            warn!(%error, "Failed saving window placement on exit");
        }
        self.watcher.shutdown();
        self.worker.shutdown();
        self.folder_worker.shutdown();
    }
}

fn history_availability_badge(
    loading: bool,
    availability: ClipboardHistoryAvailability,
) -> (&'static str, Color32) {
    if loading {
        return ("Reading history…", ClipboardTheme::MUTED);
    }
    match availability {
        ClipboardHistoryAvailability::Enabled
        | ClipboardHistoryAvailability::EnabledAccessDenied => {
            ("Windows Clipboard History: Enabled", ClipboardTheme::OK)
        }
        ClipboardHistoryAvailability::Disabled => (
            "Windows Clipboard History: Off (Win+V to enable)",
            ClipboardTheme::WARN,
        ),
        ClipboardHistoryAvailability::QueryFailed => (
            "Windows Clipboard History: Unavailable",
            ClipboardTheme::ERR,
        ),
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut iter = text.chars();
    let prefix: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn format_local_timestamp(unix_ms: u64) -> String {
    if unix_ms == 0 {
        return "—".to_owned();
    }
    if let Ok(ms_i64) = i64::try_from(unix_ms)
        && let Ok(ts) = Timestamp::from_millisecond(ms_i64)
    {
        let zoned = ZonedDateTime::new(ts, TimeZone::system());
        return zoned.strftime("%Y-%m-%d %H:%M").to_string();
    }
    "—".to_owned()
}

fn format_age(unix_ms: u64, now_ms: u64) -> String {
    if unix_ms == 0 {
        return "unknown time".to_owned();
    }
    if now_ms >= unix_ms {
        let diff_secs = (now_ms - unix_ms) / 1000;
        if diff_secs < 10 {
            return "just now".to_owned();
        }
        if diff_secs < 60 {
            return format!("{diff_secs}s ago");
        }
        if diff_secs < 3600 {
            return format!("{}m ago", diff_secs / 60);
        }
        if diff_secs < 86_400 {
            return format!("{}h ago", diff_secs / 3600);
        }
    }
    if let Ok(ms_i64) = i64::try_from(unix_ms)
        && let Ok(ts) = Timestamp::from_millisecond(ms_i64)
    {
        let zoned = ZonedDateTime::new(ts, TimeZone::system());
        return zoned.strftime("%Y-%m-%d %H:%M").to_string();
    }
    format!("{unix_ms} ms")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_eframe_persisted_window_geometry_strips_stale_state() {
        let polluted = ViewportBuilder::default()
            .with_position([9999.0, 9999.0])
            .with_maximized(true)
            .with_fullscreen(true);
        let cleaned = clear_eframe_persisted_window_geometry(polluted);
        assert_eq!(cleaned.position, None);
        assert_eq!(cleaned.inner_size, Some(DEFAULT_WINDOW_INNER_SIZE.into()));
        assert_eq!(cleaned.maximized, None);
        assert_eq!(cleaned.fullscreen, None);
    }

    #[test]
    fn formats_relative_ages_cleanly() {
        let now = 1_750_000_000_000_u64;
        assert_eq!(format_age(now - 3_000, now), "just now");
        assert_eq!(format_age(now - 45_000, now), "45s ago");
        assert_eq!(format_age(now - 180_000, now), "3m ago");
        assert_eq!(format_age(now - 7_200_000, now), "2h ago");
    }

    #[test]
    fn formats_local_timestamps_and_zero_sentinel() {
        assert_eq!(format_local_timestamp(0), "—");
        let rendered = format_local_timestamp(1_750_000_000_000);
        assert_eq!(rendered.len(), 16);
        assert_eq!(&rendered[4..5], "-");
        assert_eq!(&rendered[7..8], "-");
    }
}
