use eframe::egui::Color32;
use eframe::egui::Context;
use eframe::egui::Stroke;
use eframe::egui::Visuals;

/// Restrained dark palette matching Teamy Mover Android and Teamy Downloader desktop ergonomics.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClipboardTheme;

impl ClipboardTheme {
    pub(crate) const ACCENT: Color32 = Color32::from_rgb(112, 231, 207);
    pub(crate) const ACCENT_FILL: Color32 = Color32::from_rgb(31, 108, 96);
    pub(crate) const OK: Color32 = Color32::from_rgb(134, 239, 172);
    pub(crate) const WARN: Color32 = Color32::from_rgb(252, 211, 77);
    pub(crate) const ERR: Color32 = Color32::from_rgb(255, 169, 178);
    pub(crate) const MUTED: Color32 = Color32::from_rgb(154, 170, 190);
    pub(crate) const PANEL_DARK: Color32 = Color32::from_rgb(16, 21, 29);
    pub(crate) const SURFACE_DARK: Color32 = Color32::from_rgb(25, 34, 46);
    pub(crate) const CARD_DARK: Color32 = Color32::from_rgb(31, 43, 58);
    pub(crate) const BORDER_DARK: Color32 = Color32::from_rgb(47, 63, 82);

    /// Apply a high-contrast dark theme with subtle borders and calm visual hierarchy.
    pub(crate) fn apply(ctx: &Context) {
        let mut visuals = Visuals::dark();
        visuals.panel_fill = Self::PANEL_DARK;
        visuals.window_fill = Self::SURFACE_DARK;
        visuals.extreme_bg_color = Color32::from_rgb(13, 17, 24);
        visuals.faint_bg_color = Color32::from_rgb(22, 30, 41);
        visuals.selection.bg_fill = Self::ACCENT_FILL;
        visuals.selection.stroke = Stroke::new(1.0, Self::ACCENT);
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Self::BORDER_DARK);
        visuals.widgets.inactive.bg_fill = Color32::from_rgb(34, 46, 61);
        visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(34, 46, 61);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(45, 61, 80);
        visuals.widgets.active.bg_fill = Color32::from_rgb(54, 73, 96);
        ctx.set_visuals(visuals);
    }
}
