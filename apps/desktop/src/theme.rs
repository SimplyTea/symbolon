//! Colours, spacing and fonts for the Symbolon window.
//! Everything visual lives here so the rest of the app only says
//! "use the accent" or "use the muted text colour".

use eframe::egui::{self, Color32, CornerRadius, FontId, Stroke, TextStyle};

pub const BG: Color32 = Color32::from_rgb(0x0e, 0x11, 0x15); // window background
pub const PANEL: Color32 = Color32::from_rgb(0x14, 0x18, 0x1e); // sidebar / wire panel
pub const RAISED: Color32 = Color32::from_rgb(0x1c, 0x22, 0x2a); // cards, inputs, their bubbles
pub const LINE: Color32 = Color32::from_rgb(0x26, 0x2d, 0x37); // hairlines
pub const TEXT: Color32 = Color32::from_rgb(0xe6, 0xea, 0xef);
pub const MUTED: Color32 = Color32::from_rgb(0x8a, 0x95, 0xa3);
pub const ACCENT: Color32 = Color32::from_rgb(0x2d, 0xd4, 0xbf); // teal
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x12, 0x4a, 0x45); // my bubbles
pub const WARN: Color32 = Color32::from_rgb(0xf5, 0xb9, 0x4a);
pub const BAD: Color32 = Color32::from_rgb(0xf0, 0x6a, 0x6a);

/// Installs the dark theme on the context. Call once at start-up.
pub fn apply(ctx: &egui::Context) {
    let mut style = (*ctx.global_style()).clone();
    style.visuals = egui::Visuals::dark();
    let v = &mut style.visuals;
    v.panel_fill = BG;
    v.window_fill = PANEL;
    v.extreme_bg_color = RAISED; // text-edit background
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = ACCENT_DIM;
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    v.window_stroke = Stroke::new(1.0, LINE);
    let r = CornerRadius::same(8);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = r;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
    v.widgets.inactive.bg_fill = RAISED;
    v.widgets.inactive.weak_bg_fill = RAISED;
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x25, 0x2d, 0x38);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT_DIM);
    v.widgets.active.weak_bg_fill = ACCENT_DIM;

    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.text_styles = [
        (TextStyle::Heading, FontId::proportional(18.0)),
        (TextStyle::Body, FontId::proportional(14.5)),
        (TextStyle::Button, FontId::proportional(14.0)),
        (TextStyle::Small, FontId::proportional(11.5)),
        (TextStyle::Monospace, FontId::monospace(12.5)),
    ]
    .into();
    ctx.set_global_style(style);
}
