//! Native `eframe`/`egui` desktop window for intentional clipboard sharing between desktop and phone.

use super::clipboard_server_info::ClipboardServerInfo;
use super::clipboard_theme::ClipboardTheme;
use super::clipboard_watcher::ClipboardWatcher;
use super::clipboard_worker::ClipboardWorker;
use super::screen_rect::ScreenRect;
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
use crate::mobile_serve::normalize_tailscale_https_origin;
use crate::paths::default_app_data_dir;
use crate::paths::display_canonical_path;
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
use eframe::egui::Stroke;
use eframe::egui::TextEdit;
use eframe::egui::Ui;
use eframe::egui::ViewportBuilder;
use eframe::egui::ViewportCommand;
use jiff::Timestamp;
use jiff::ZonedDateTime;
use jiff::tz::TimeZone;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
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

/// Launch the interactive desktop clipboard-sharing window on the main OS thread.
///
/// # Errors
/// Returns an error if the native window or graphics backend fails to initialize.
pub fn run_clipboard_window(
    server_info: ClipboardServerInfo,
    shared_store: Arc<SharedClipboardStore>,
    cancellation: &CancellationScope,
) -> eyre::Result<()> {
    let window_title = format!("{} — Clipboard Sharing", server_info.title);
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
    .map_err(|error| eyre::eyre!("desktop clipboard window failed: {error}"))
}

struct ClipboardWindowApp {
    app_dir: PathBuf,
    server_info: ClipboardServerInfo,
    shared_store: Arc<SharedClipboardStore>,
    worker: ClipboardWorker,
    watcher: ClipboardWatcher,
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

    // Interactive UI state
    tailscale_origin_input: String,
    origin_user_edited: bool,
    custom_share_text: String,
    custom_share_label: String,
    search_query: String,
    sort_mode: ClipboardSortMode,
    expanded_history_sha: Option<String>,
    expanded_shared_id: Option<String>,
    status_notice: Option<(String, Color32, Instant)>,
    copied_conn_until: Option<Instant>,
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

        let probe_tailscale = server_info.configured_tailscale_origin.is_none();
        let tailscale_origin_input = server_info
            .configured_tailscale_origin
            .clone()
            .unwrap_or_default();

        let worker = ClipboardWorker::start(
            cc.egui_ctx.clone(),
            ClipboardUsageStore::default_path(),
            server_info.listen_addr.port(),
            probe_tailscale,
        );
        let watcher = ClipboardWatcher::start(worker.command_sender());
        let last_shared_version = shared_store.version();

        Self {
            app_dir,
            server_info,
            shared_store,
            worker,
            watcher,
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
            tailscale_origin_input,
            origin_user_edited: false,
            custom_share_text: String::new(),
            custom_share_label: String::new(),
            search_query: String::new(),
            sort_mode: ClipboardSortMode::Usage,
            expanded_history_sha: None,
            expanded_shared_id: None,
            status_notice: None,
            copied_conn_until: None,
        }
    }

    fn set_notice(&mut self, message: impl Into<String>, color: Color32) {
        self.status_notice = Some((
            message.into(),
            color,
            Instant::now() + Duration::from_secs(5),
        ));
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
        reason = "Top header bar renders server status, Tailscale origin, and connection-string copy controls together"
    )]
    fn render_header(&mut self, ui: &mut Ui, ctx: &Context, detected_origin: Option<&str>) {
        if !self.origin_user_edited
            && self.tailscale_origin_input.is_empty()
            && let Some(origin) = detected_origin
        {
            origin.clone_into(&mut self.tailscale_origin_input);
        }

        // Row 1: App title, live server badge, Refresh History button
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(&self.server_info.title)
                    .strong()
                    .size(16.0)
                    .color(ClipboardTheme::ACCENT),
            );
            ui.add_space(8.0);
            let mode_tag = if self.server_info.standalone_mode {
                format!("Listening on {} (standalone)", self.server_info.listen_addr)
            } else {
                format!("Listening on {}", self.server_info.listen_addr)
            };
            Frame::new()
                .fill(Color32::from_rgb(20, 44, 38))
                .stroke(Stroke::new(1.0, ClipboardTheme::ACCENT_FILL))
                .corner_radius(4.0)
                .inner_margin(Margin::symmetric(8, 2))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(mode_tag)
                            .small()
                            .monospace()
                            .color(ClipboardTheme::OK),
                    );
                });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Refresh History").clicked() {
                    self.worker.request_refresh();
                    self.set_notice(
                        "Refreshing Windows clipboard history…",
                        ClipboardTheme::MUTED,
                    );
                }
            });
        });

        ui.add_space(6.0);

        // Row 2: Tailscale HTTPS origin & one-tap Copy Connection String
        let copy_active = self
            .copied_conn_until
            .is_some_and(|until| Instant::now() < until);
        let normalized_origin = normalize_tailscale_https_origin(&self.tailscale_origin_input);

        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Tailscale Origin:")
                    .small()
                    .color(ClipboardTheme::MUTED),
            );
            let edit = ui.add(
                TextEdit::singleline(&mut self.tailscale_origin_input)
                    .desired_width(275.0)
                    .hint_text("https://<host>.<tailnet>.ts.net:8444"),
            );
            if edit.changed() {
                self.origin_user_edited = true;
            }

            let copy_label = if copy_active {
                "Connection String Copied ✓"
            } else {
                "Copy Connection String"
            };
            let copy_btn = Button::new(RichText::new(copy_label).strong().color(
                if normalized_origin.is_some() {
                    Color32::from_rgb(16, 21, 29)
                } else {
                    ClipboardTheme::MUTED
                },
            ))
            .fill(if normalized_origin.is_some() {
                ClipboardTheme::ACCENT
            } else {
                ClipboardTheme::SURFACE_DARK
            });

            if ui
                .add_enabled(normalized_origin.is_some(), copy_btn)
                .on_disabled_hover_text(
                    "Enter or start `tailscale serve` for a valid https://*.ts.net[:port] origin first",
                )
                .clicked()
                && let Some(ref origin) = normalized_origin
                && let Some(conn_str) = self.server_info.config.connection_string(origin)
            {
                ctx.copy_text(conn_str);
                self.copied_conn_until = Some(Instant::now() + Duration::from_secs(3));
                self.set_notice(
                    "Connection string copied (paste into Android Teamy Mover).",
                    ClipboardTheme::OK,
                );
            }

            if normalized_origin.is_none()
                && ui
                    .small_button("Copy `tailscale serve` Command")
                    .on_hover_text("Copy the private Tailscale Serve command for this loopback port")
                    .clicked()
            {
                let port = self.server_info.listen_addr.port();
                ctx.copy_text(format!(
                    "tailscale serve --bg --https=8444 http://127.0.0.1:{port}"
                ));
                self.set_notice(
                    "Copied `tailscale serve` command to clipboard.",
                    ClipboardTheme::ACCENT,
                );
            }

            if let Some((ref notice, color, until)) = self.status_notice {
                if Instant::now() < until {
                    ui.add_space(6.0);
                    ui.label(RichText::new(notice).small().color(color));
                } else {
                    self.status_notice = None;
                }
            }
        });

        ui.add_space(4.0);

        // Row 3: Active Inbox & configured read-only share count (hover lists all shared folders)
        let inbox_display = display_canonical_path(self.server_info.config.inbox().path());
        let read_only_roots: Vec<_> = self
            .server_info
            .config
            .roots()
            .iter()
            .filter(|root| !root.is_writable())
            .collect();
        let share_summary = match read_only_roots.len() {
            0 => "Shares: 0 read-only folders".to_owned(),
            1 => "Shares: 1 read-only folder".to_owned(),
            count => format!("Shares: {count} read-only folders"),
        };
        let share_hover = if read_only_roots.is_empty() {
            "No read-only share folders configured. Add one with `teamy-mover config share add <dir>`."
                .to_owned()
        } else {
            read_only_roots
                .iter()
                .map(|root| {
                    format!(
                        "{} ({}): {}",
                        root.id(),
                        root.label(),
                        display_canonical_path(root.path())
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Inbox:").small().color(ClipboardTheme::MUTED));
            ui.add(
                Label::new(
                    RichText::new(truncate_chars(&inbox_display, 64))
                        .small()
                        .monospace()
                        .color(ClipboardTheme::OK),
                )
                .truncate(),
            )
            .on_hover_text(&inbox_display);

            ui.label(RichText::new("·").small().color(ClipboardTheme::MUTED));

            ui.label(
                RichText::new(share_summary)
                    .small()
                    .color(if read_only_roots.is_empty() {
                        ClipboardTheme::MUTED
                    } else {
                        ClipboardTheme::ACCENT
                    }),
            )
            .on_hover_text(share_hover);
        });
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

                // Action & badge top row (buttons right-aligned so they never clip)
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

                // Truncated single-line preview (click to expand full text, hover for tooltip)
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

        // Section heading + Windows Clipboard History status badge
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
        });

        if let Some(ref note) = worker_state.status_note {
            ui.label(RichText::new(note).small().color(ClipboardTheme::WARN));
        }

        ui.add_space(6.0);

        // Search filter + Sort toggle row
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

        // Rank & filter entries, capped at Top 20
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

                // Top metadata + action buttons row (buttons right-aligned so zero horizontal clipping)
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

                // Preview line — single-line truncated, click to expand, hover for full snippet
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
}

impl eframe::App for ClipboardWindowApp {
    fn logic(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        if self.cancellation.is_cancelled() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        let zoom = ctx.zoom_factor();
        if (zoom - self.last_zoom_factor).abs() > f32::EPSILON {
            self.last_zoom_factor = zoom;
            self.dpi_guard.update_zoom_factor(zoom);
        }
        let now = Instant::now();
        self.sync_window_placement(now);

        // Windows requires foreground focus for `Clipboard::GetHistoryItemsAsync()`. Whenever the
        // window gains focus (including right after startup), schedule a short-debounced refresh
        // so Windows Clipboard History loads automatically while this window is active.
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
                self.render_header(ui, &ctx, detected_origin.as_deref());
            });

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
                    self.render_shared_section(ui, &ctx, &shared_entries, now_ms);
                });

            CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(ClipboardTheme::PANEL_DARK)
                        .inner_margin(Margin::symmetric(14, 12)),
                )
                .show(ui, |ui| {
                    self.render_history_section(ui, &ctx, &shared_hashes, now_ms);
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
                    self.render_shared_section(ui, &ctx, &shared_entries, now_ms);
                });

            CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(ClipboardTheme::PANEL_DARK)
                        .inner_margin(Margin::symmetric(14, 10)),
                )
                .show(ui, |ui| {
                    self.render_history_section(ui, &ctx, &shared_hashes, now_ms);
                });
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
}
