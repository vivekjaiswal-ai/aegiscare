//! Prism-inspired UI widgets, egui style engine, Breathing Health Orb,
//! Recessed Segmented Tabs, Toolbar Icon Buttons, and Collapsible Sidebar Rail.

use egui::{
    pos2, vec2, Align, Align2, Color32, FontFamily, FontId, Frame, Layout, Margin, Painter, Pos2,
    Rect, Response, RichText, Rounding, Sense, Shadow, Stroke, TextStyle, Ui, Vec2,
};

use asc_core::Category;

use crate::backend::{health_label, Health, ModuleInfo};
use crate::theme::brand::{accent_gradient, lerp_color, translucent, NavIcon};
use crate::theme::charts::mini_sparkline;
use crate::theme::icons::{paint_icon, Icon};
use crate::theme::palette::{
    ThemeMode, ThemePalette, ACCENT, ACCENT2, ACCENT_DARK, ACCENT_SOFT, BG, BORDER, CARD_MARGIN,
    CARD_ROUNDING, GLASS, GREEN, MUTED, RED, ROUNDING, SURFACE, TEXT, TEXT_BODY, TEXT_LG, TEXT_MD,
    TEXT_SMALL, TEXT_XL, WARN,
};

fn shadow_for(palette: &ThemePalette, offset_y: f32, blur: f32) -> Shadow {
    Shadow {
        offset: vec2(0.0, offset_y),
        blur,
        spread: 0.0,
        color: palette.shadow_color,
    }
}

/// Apply a runtime [`ThemePalette`] to `egui::Context`.
pub fn apply_palette(ctx: &egui::Context, p: &ThemePalette) {
    let mut style = (*ctx.style()).clone();
    let is_light = p.is_light();
    style.visuals = if is_light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    style.visuals.dark_mode = !is_light;
    style.visuals.panel_fill = p.bg_top;
    style.visuals.window_fill = p.surface;
    style.visuals.extreme_bg_color = p.surface_code;
    style.visuals.faint_bg_color = p.surface_raised;
    style.visuals.code_bg_color = p.surface_code;
    style.visuals.override_text_color = Some(p.text);
    style.visuals.hyperlink_color = p.accent;
    style.visuals.warn_fg_color = p.warn;
    style.visuals.error_fg_color = p.red;
    style.visuals.window_rounding = Rounding::same(12.0);
    style.visuals.menu_rounding = Rounding::same(ROUNDING);
    style.visuals.window_stroke = Stroke::new(1.0_f32, p.glass_border);
    style.visuals.window_shadow = shadow_for(p, 8.0, 24.0);
    style.visuals.popup_shadow = shadow_for(p, 6.0, 18.0);
    style.visuals.selection.bg_fill = translucent(p.accent, 0.24);
    style.visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    style.visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);

    let w = &mut style.visuals.widgets;
    w.noninteractive.bg_fill = p.surface;
    w.noninteractive.weak_bg_fill = p.surface;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.glass_border);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.noninteractive.rounding = Rounding::same(ROUNDING);

    w.inactive.bg_fill = p.surface_raised;
    w.inactive.weak_bg_fill = p.control_fill;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, p.glass_border);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.inactive.rounding = Rounding::same(ROUNDING);

    w.hovered.bg_fill = p.glass_hover;
    w.hovered.weak_bg_fill = p.control_hover;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, translucent(p.accent, 0.55));
    w.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.hovered.rounding = Rounding::same(ROUNDING);

    w.active.bg_fill = p.accent;
    w.active.weak_bg_fill = p.accent;
    w.active.bg_stroke = Stroke::new(1.0_f32, translucent(p.accent, 0.78));
    w.active.fg_stroke = Stroke::new(1.0_f32, p.text_on_accent);
    w.active.rounding = Rounding::same(ROUNDING);

    w.open.bg_fill = p.surface_raised;
    w.open.weak_bg_fill = p.surface_raised;
    w.open.bg_stroke = Stroke::new(1.0_f32, translucent(p.accent, 0.48));
    w.open.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.open.rounding = Rounding::same(ROUNDING);

    style.spacing.item_spacing = vec2(10.0, 8.0);
    style.spacing.button_padding = vec2(14.0, 7.0);
    style.spacing.window_margin = Margin::same(14.0);
    style.spacing.menu_margin = Margin::same(8.0);
    style.spacing.interact_size = vec2(36.0, 30.0);
    style.spacing.icon_width = 16.0;
    style.spacing.icon_width_inner = 10.0;
    style.spacing.icon_spacing = 6.0;
    let mut scroll = egui::style::ScrollStyle::thin();
    scroll.bar_width = 7.0;
    scroll.floating_allocated_width = 0.0;
    style.spacing.scroll = scroll;
    style.animation_time = 0.18;

    let proportional = FontFamily::Proportional;
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(TEXT_XL, proportional.clone()),
    );
    style.text_styles.insert(
        TextStyle::Name("Title".into()),
        FontId::new(TEXT_LG, proportional.clone()),
    );
    style.text_styles.insert(
        TextStyle::Name("H2".into()),
        FontId::new(TEXT_LG, proportional.clone()),
    );
    style.text_styles.insert(
        TextStyle::Name("Subtitle".into()),
        FontId::new(TEXT_MD, proportional.clone()),
    );
    style.text_styles.insert(
        TextStyle::Name("H3".into()),
        FontId::new(TEXT_MD, proportional.clone()),
    );
    style.text_styles.insert(
        TextStyle::Body,
        FontId::new(TEXT_BODY, proportional.clone()),
    );
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(TEXT_BODY, proportional.clone()),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(TEXT_SMALL, proportional.clone()),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(12.0, FontFamily::Monospace),
    );

    #[cfg(debug_assertions)]
    {
        style.debug = egui::style::DebugOptions::default();
    }

    ctx.set_style(style);
}

/// Install the default dark style (backwards-compatible).
pub fn apply(ctx: &egui::Context) {
    apply_palette(ctx, &ThemePalette::dark());
}

/// Current animation clock from egui, in seconds.
pub fn animation_time(ctx: &egui::Context) -> f32 {
    ctx.input(|input| input.time as f32)
}

// ---------------------------------------------------------------------------
// Prism-inspired surface cards & headers
// ---------------------------------------------------------------------------

/// Reusable card frame with crisp 1 px border and subtle elevation.
pub fn glass_frame_themed(p: &ThemePalette) -> Frame {
    Frame::none()
        .fill(p.glass_fill)
        .stroke(Stroke::new(1.0_f32, p.glass_border))
        .rounding(Rounding::same(CARD_ROUNDING))
        .inner_margin(Margin::same(CARD_MARGIN))
        .shadow(shadow_for(p, 4.0, 14.0))
}

/// Full-width card with crisp 1 px top specular hairline.
pub fn glass_card_themed(ui: &mut Ui, p: &ThemePalette, add: impl FnOnce(&mut Ui)) -> Response {
    let response = glass_frame_themed(p)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui);
        })
        .response;
    let rect = response.rect;
    if rect.width() > 36.0 {
        let left = pos2(rect.left() + CARD_ROUNDING, rect.top() + 1.0);
        let right = pos2(rect.right() - CARD_ROUNDING, rect.top() + 1.0);
        ui.painter()
            .line_segment([left, right], Stroke::new(1.0_f32, p.specular_top));
    }
    response
}

/// Clean Prism page heading: bold 20px title + 12px muted subtitle.
pub fn page_header_themed(ui: &mut Ui, p: &ThemePalette, title: &str, subtitle: &str) {
    ui.vertical(|ui| {
        ui.label(RichText::new(title).size(20.0).strong().color(p.text));
        ui.add_space(1.0);
        ui.label(RichText::new(subtitle).size(12.0).color(p.text_muted));
    });
    ui.add_space(12.0);
}

/// Small uppercase section label with a clean accent tick.
pub fn section_title_themed(ui: &mut Ui, p: &ThemePalette, text: impl Into<String>) {
    let text = text.into();
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(3.0, 12.0), Sense::hover());
        ui.painter()
            .rect_filled(rect, Rounding::same(1.5), p.accent2);
        ui.add_space(2.0);
        ui.label(
            RichText::new(text.to_uppercase())
                .size(10.5)
                .strong()
                .color(p.text_muted),
        );
    });
}

/// Clean solid Prism primary CTA button (NO vertical split seam).
pub fn accent_button_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    text: impl Into<String>,
    size: Vec2,
) -> Response {
    accent_button_with_icon(ui, p, None, text, size)
}

/// Clean solid Prism primary CTA button with an optional crisp vector icon on the left.
pub fn accent_button_with_icon(
    ui: &mut Ui,
    p: &ThemePalette,
    icon: Option<Icon>,
    text: impl Into<String>,
    size: Vec2,
) -> Response {
    let text = text.into();
    let size = vec2(size.x.max(24.0), size.y.max(24.0));
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hover = ui.ctx().animate_bool_with_time(
        ui.id().with(("accent-hover", text.as_str())),
        response.hovered(),
        0.15,
    );
    let pressed = response.is_pointer_button_down_on();
    let painter = ui.painter();

    let fill = if pressed {
        p.accent_dark
    } else {
        lerp_color(
            p.accent,
            Color32::WHITE,
            if p.is_light() {
                0.08 * hover
            } else {
                0.12 * hover
            },
        )
    };
    painter.rect_filled(rect, Rounding::same(ROUNDING), fill);
    painter.rect_stroke(
        rect,
        Rounding::same(ROUNDING),
        Stroke::new(
            1.0_f32,
            translucent(Color32::WHITE, if p.is_light() { 0.18 } else { 0.22 }),
        ),
    );

    if let Some(ic) = icon {
        let icon_x = rect.left() + 18.0;
        paint_icon(
            painter,
            ic,
            pos2(icon_x, rect.center().y),
            12.0,
            p.text_on_accent,
        );
        painter.text(
            pos2(rect.center().x + 6.0, rect.center().y),
            Align2::CENTER_CENTER,
            text,
            FontId::proportional(12.5),
            p.text_on_accent,
        );
    } else {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            text,
            FontId::proportional(12.5),
            p.text_on_accent,
        );
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Secondary button: subtle surface fill with crisp 1 px hairline border.
pub fn ghost_button_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    text: impl Into<String>,
    size: Vec2,
) -> Response {
    let text = text.into();
    let size = vec2(size.x.max(24.0), size.y.max(24.0));
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hover =
        ui.ctx()
            .animate_bool_with_time(response.id.with("ghost-hover"), response.hovered(), 0.15);
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(ROUNDING),
        lerp_color(p.control_fill, p.control_hover, hover),
    );
    painter.rect_stroke(
        rect,
        Rounding::same(ROUNDING),
        Stroke::new(
            1.0_f32,
            lerp_color(p.glass_border, p.glass_border_hover, hover),
        ),
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        FontId::proportional(12.0),
        p.text,
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Destructive / danger button.
pub fn danger_button_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    text: impl Into<String>,
    size: Vec2,
) -> Response {
    let text = text.into();
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let hover = response.hovered();
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(ROUNDING),
        translucent(p.red, if hover { 0.22 } else { 0.12 }),
    );
    painter.rect_stroke(
        rect,
        Rounding::same(ROUNDING),
        Stroke::new(1.0_f32, translucent(p.red, 0.50)),
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        FontId::proportional(12.0),
        p.red,
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Recessed Prism segmented filter capsule (`All 16 | Clean 4 | Optimize 7 | Security 5`).
pub fn prism_segmented_tabs(
    ui: &mut Ui,
    p: &ThemePalette,
    options: &[(&str, Option<u64>)],
    active_idx: usize,
) -> Option<usize> {
    let mut clicked = None;
    Frame::none()
        .fill(p.recessed_bg)
        .stroke(Stroke::new(1.0_f32, p.glass_border))
        .rounding(Rounding::same(ROUNDING))
        .inner_margin(Margin::symmetric(3.0, 3.0))
        .show(ui, |ui| {
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (idx, (label, count)) in options.iter().enumerate() {
                    let active = idx == active_idx;
                    let text = match count {
                        Some(c) => format!("{label}  {c}"),
                        None => (*label).to_string(),
                    };
                    let width = (text.chars().count() as f32 * 6.8 + 18.0).max(48.0);
                    let (rect, resp) = ui.allocate_exact_size(vec2(width, 26.0), Sense::click());
                    let painter = ui.painter();
                    if active {
                        painter.rect_filled(rect, Rounding::same(6.0), p.segment_active);
                        if p.is_light() {
                            painter.rect_stroke(
                                rect,
                                Rounding::same(6.0),
                                Stroke::new(1.0_f32, p.glass_border),
                            );
                        }
                    } else if resp.hovered() {
                        painter.rect_filled(rect, Rounding::same(6.0), p.row_hover);
                    }
                    let label_w = label.chars().count() as f32 * 6.6;
                    match count {
                        Some(c) => {
                            let start_x = rect.center().x - (text.chars().count() as f32 * 3.1);
                            painter.text(
                                pos2(start_x, rect.center().y),
                                Align2::LEFT_CENTER,
                                *label,
                                FontId::proportional(11.5),
                                if active { p.text } else { p.text_muted },
                            );
                            painter.text(
                                pos2(start_x + label_w + 5.0, rect.center().y),
                                Align2::LEFT_CENTER,
                                c.to_string(),
                                FontId::proportional(11.0),
                                p.text_muted,
                            );
                        }
                        None => {
                            painter.text(
                                rect.center(),
                                Align2::CENTER_CENTER,
                                *label,
                                FontId::proportional(11.5),
                                if active { p.text } else { p.text_muted },
                            );
                        }
                    }
                    if resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        clicked = Some(idx);
                    }
                }
            });
        });
    clicked
}

/// Compact `[List | Grid]` view toggle capsule matching Prism.
pub fn prism_view_toggle(ui: &mut Ui, p: &ThemePalette, grid_mode: &mut bool) -> bool {
    let mut changed = false;
    Frame::none()
        .fill(p.recessed_bg)
        .stroke(Stroke::new(1.0_f32, p.glass_border))
        .rounding(Rounding::same(ROUNDING))
        .inner_margin(Margin::symmetric(3.0, 3.0))
        .show(ui, |ui| {
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (is_grid, icon, tip) in [
                    (false, Icon::ListView, "Table view"),
                    (true, Icon::GridView, "Grid view"),
                ] {
                    let active = *grid_mode == is_grid;
                    let (rect, resp) = ui.allocate_exact_size(vec2(28.0, 26.0), Sense::click());
                    if active {
                        ui.painter()
                            .rect_filled(rect, Rounding::same(6.0), p.segment_active);
                    } else if resp.hovered() {
                        ui.painter()
                            .rect_filled(rect, Rounding::same(6.0), p.row_hover);
                    }
                    paint_icon(
                        ui.painter(),
                        icon,
                        rect.center(),
                        13.0,
                        if active { p.text } else { p.text_muted },
                    );
                    if resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(tip)
                        .clicked()
                        && *grid_mode != is_grid
                    {
                        *grid_mode = is_grid;
                        changed = true;
                    }
                }
            });
        });
    changed
}

/// Monochrome hairline toolbar icon button with hover highlight.
pub fn prism_toolbar_icon_button(
    ui: &mut Ui,
    p: &ThemePalette,
    icon: Icon,
    tooltip: &str,
    active: bool,
) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
    let painter = ui.painter();
    if active {
        painter.rect_filled(rect, Rounding::same(7.0), p.active_pill_fill);
        painter.rect_stroke(
            rect,
            Rounding::same(7.0),
            Stroke::new(1.0_f32, p.active_pill_border),
        );
    } else if resp.hovered() {
        painter.rect_filled(rect, Rounding::same(7.0), p.control_hover);
    }
    let tint = if active {
        p.accent2
    } else if resp.hovered() {
        p.text
    } else {
        p.text_muted
    };
    paint_icon(painter, icon, rect.center(), 14.0, tint);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tooltip)
}

/// Subtle 1 px vertical toolbar divider.
pub fn toolbar_divider(ui: &mut Ui, p: &ThemePalette) {
    let (rect, _) = ui.allocate_exact_size(vec2(1.0, 18.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, Rounding::ZERO, p.glass_border);
}

/// Tab / filter chip button (uses crisp Prism capsule style).
pub fn tab_button_themed(ui: &mut Ui, p: &ThemePalette, text: &str, selected: bool) -> Response {
    let width = (text.chars().count() as f32 * 7.0 + 24.0).max(60.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 30.0), Sense::click());
    let hover = response.hovered();
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(7.0),
        if selected {
            p.segment_active
        } else if hover {
            p.control_hover
        } else {
            p.recessed_bg
        },
    );
    painter.rect_stroke(
        rect,
        Rounding::same(7.0),
        Stroke::new(
            1.0_f32,
            if selected {
                p.glass_border_hover
            } else {
                p.glass_border
            },
        ),
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        FontId::proportional(11.5),
        if selected { p.text } else { p.text_muted },
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Compact status pill.
pub fn pill(ui: &mut Ui, text: &str, fill: Color32, text_color: Color32) -> Response {
    Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, translucent(text_color, 0.25)))
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::symmetric(8.0, 2.5))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).strong().color(text_color));
        })
        .response
}

pub fn small_chip_themed(ui: &mut Ui, p: &ThemePalette, text: &str, color: Color32) -> Response {
    pill(ui, text, p.pill_fill(color), color)
}

/// Status dot with soft halo.
pub fn status_dot(ui: &mut Ui, color: Color32) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
    let painter = ui.painter();
    painter.circle_filled(rect.center(), 5.0, translucent(color, 0.22));
    painter.circle_filled(rect.center(), 3.2, color);
    response
}

/// 1 px hairline divider.
pub fn divider_themed(ui: &mut Ui, p: &ThemePalette) {
    ui.add_space(6.0);
    let width = ui.available_width().max(1.0);
    let (rect, _) = ui.allocate_exact_size(vec2(width, 1.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, Rounding::ZERO, p.glass_border);
    ui.add_space(6.0);
}

/// Theme-aware toggle switch.
pub fn toggle_switch_themed(ui: &mut Ui, p: &ThemePalette, value: &mut bool) -> Response {
    let desired = vec2(42.0, 23.0);
    let (rect, mut response) = ui.allocate_exact_size(desired, Sense::click());
    if response.clicked() {
        *value = !*value;
        response.mark_changed();
    }
    let t = ui.ctx().animate_bool(response.id, *value);
    let painter = ui.painter();
    let track = lerp_color(p.toggle_off, p.accent, t);
    painter.rect_filled(rect, Rounding::same(12.0), track);
    let x = rect.left() + 11.5 + t * (rect.width() - 23.0);
    painter.circle_filled(pos2(x, rect.center().y), 8.5, Color32::WHITE);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn setting_switch_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    title: &str,
    description: &str,
    value: &mut bool,
) -> bool {
    let mut changed = false;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(title).size(12.5).strong().color(p.text));
            ui.label(RichText::new(description).size(10.5).color(p.text_muted));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            changed = toggle_switch_themed(ui, p, value).changed();
        });
    });
    ui.add_space(4.0);
    changed
}

/// Dark / Light / Auto theme toggle pill for Settings & overlays.
pub fn theme_toggle_pill(ui: &mut Ui, p: &ThemePalette, current: ThemeMode) -> Option<ThemeMode> {
    let mut selected = None;
    Frame::none()
        .fill(p.recessed_bg)
        .stroke(Stroke::new(1.0_f32, p.glass_border))
        .rounding(Rounding::same(999.0))
        .inner_margin(Margin::symmetric(4.0, 3.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for mode in ThemeMode::ALL {
                    let active = mode == current;
                    let (rect, resp) = ui.allocate_exact_size(vec2(28.0, 24.0), Sense::click());
                    if active {
                        ui.painter()
                            .rect_filled(rect, Rounding::same(999.0), p.active_pill_fill);
                        ui.painter().rect_stroke(
                            rect,
                            Rounding::same(999.0),
                            Stroke::new(1.0_f32, p.active_pill_border),
                        );
                    } else if resp.hovered() {
                        ui.painter()
                            .rect_filled(rect, Rounding::same(999.0), p.control_hover);
                    }
                    let icon = match mode {
                        ThemeMode::Dark => Icon::Moon,
                        ThemeMode::Light => Icon::Sun,
                        ThemeMode::System => Icon::AutoTheme,
                    };
                    let tint = if active { p.accent2 } else { p.text_muted };
                    paint_icon(ui.painter(), icon, rect.center(), 14.0, tint);
                    let resp = resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(mode.full_label());
                    if resp.clicked() && !active {
                        selected = Some(mode);
                    }
                }
            });
        });
    selected
}

/// Top-bar window control button (minimize / maximize / close).
pub fn window_button_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    icon: Icon,
    hover_color: Color32,
) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
    let painter = ui.painter();
    if response.hovered() {
        painter.rect_filled(rect, Rounding::same(7.0), translucent(hover_color, 0.16));
    }
    let tint = if response.hovered() {
        hover_color
    } else {
        p.text_muted
    };
    paint_icon(painter, icon, rect.center(), 12.5, tint);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Prism sidebar navigation row with translucent teal active pill + crisp 1 px
/// border and right-aligned count badge (NO vertical gradient split).
#[allow(clippy::too_many_arguments)]
pub fn sidebar_nav_item(
    ui: &mut Ui,
    p: &ThemePalette,
    label: &str,
    icon: Icon,
    selected: bool,
    collapsed: bool,
    badge: Option<u64>,
) -> Response {
    let width = ui.available_width().max(36.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, 32.0), Sense::click());
    let selected_t =
        ui.ctx()
            .animate_bool_with_time(ui.id().with(("nav-sel", label)), selected, 0.16);
    let hover_t =
        ui.ctx()
            .animate_bool_with_time(ui.id().with(("nav-hov", label)), response.hovered(), 0.14);
    let painter = ui.painter();

    if selected_t > 0.01 {
        painter.rect_filled(
            rect,
            Rounding::same(ROUNDING),
            p.active_pill_fill.gamma_multiply(selected_t),
        );
        painter.rect_stroke(
            rect,
            Rounding::same(ROUNDING),
            Stroke::new(1.0_f32, p.active_pill_border.gamma_multiply(selected_t)),
        );
    } else if hover_t > 0.01 {
        painter.rect_filled(
            rect,
            Rounding::same(ROUNDING),
            p.row_hover.gamma_multiply(hover_t),
        );
    }

    let active_icon_col = p.accent2;
    let icon_color = lerp_color(
        p.text_muted,
        active_icon_col,
        selected_t.max(hover_t * 0.45),
    );
    let icon_center = if collapsed {
        rect.center()
    } else {
        pos2(rect.left() + 18.0, rect.center().y)
    };
    paint_icon(painter, icon, icon_center, 15.0, icon_color);

    if !collapsed {
        painter.text(
            pos2(rect.left() + 34.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(12.5),
            lerp_color(p.text_muted, p.text, selected_t.max(hover_t * 0.4)),
        );
        if let Some(count) = badge.filter(|&c| c > 0) {
            let text = if count > 999 {
                "999+".to_string()
            } else {
                count.to_string()
            };
            painter.text(
                pos2(rect.right() - 10.0, rect.center().y),
                Align2::RIGHT_CENTER,
                text,
                FontId::proportional(11.0),
                if selected { p.accent2 } else { p.text_muted },
            );
        }
    }

    let resp = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    if collapsed {
        resp.on_hover_text(label)
    } else {
        resp
    }
}

/// Strictly equal-height Prism KPI stat card with optional thin 4px progress bar
/// and optional sparkline.
#[allow(clippy::too_many_arguments)]
pub fn stat_card_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    label: &str,
    value: &str,
    detail: &str,
    accent: Color32,
    fraction: Option<f32>,
    sparkline: Option<(&[f32], f32)>,
) -> Response {
    let card_h = ui.available_height().max(118.0);
    let (rect, response) = ui.allocate_exact_size(
        vec2(ui.available_width().max(120.0), card_h),
        Sense::hover(),
    );
    let painter = ui.painter();

    painter.rect_filled(rect, Rounding::same(CARD_ROUNDING), p.glass_fill);
    painter.rect_stroke(
        rect,
        Rounding::same(CARD_ROUNDING),
        Stroke::new(1.0_f32, p.glass_border),
    );
    // Top specular hairline
    painter.line_segment(
        [
            pos2(rect.left() + CARD_ROUNDING, rect.top() + 1.0),
            pos2(rect.right() - CARD_ROUNDING, rect.top() + 1.0),
        ],
        Stroke::new(1.0_f32, p.specular_top),
    );

    let inner = rect.shrink(14.0);
    // Label + small dot
    painter.circle_filled(pos2(inner.left() + 4.0, inner.top() + 6.0), 3.2, accent);
    painter.text(
        pos2(inner.left() + 14.0, inner.top() + 6.0),
        Align2::LEFT_CENTER,
        label.to_uppercase(),
        FontId::proportional(10.5),
        p.text_muted,
    );
    // Large tabular value
    painter.text(
        pos2(inner.left(), inner.top() + 24.0),
        Align2::LEFT_TOP,
        value,
        FontId::proportional(21.0),
        p.text,
    );
    // Detail line
    if !detail.is_empty() {
        painter.text(
            pos2(inner.left(), inner.top() + 52.0),
            Align2::LEFT_TOP,
            truncate(detail, 34),
            FontId::proportional(11.0),
            p.text_muted,
        );
    }

    if let Some((values, max_val)) = sparkline {
        let spark_rect = Rect::from_min_size(
            pos2(inner.left(), inner.bottom() - 26.0),
            vec2(inner.width().max(16.0), 16.0),
        );
        mini_sparkline(painter, spark_rect, values, max_val, accent);
    }

    if let Some(fraction) = fraction {
        let track = Rect::from_min_size(
            pos2(inner.left(), inner.bottom() - 4.0),
            vec2(inner.width().max(1.0), 4.0),
        );
        painter.rect_filled(track, Rounding::same(2.0), p.track_bg);
        painter.rect_filled(
            Rect::from_min_size(
                track.min,
                vec2(track.width() * fraction.clamp(0.0, 1.0), track.height()),
            ),
            Rounding::same(2.0),
            accent,
        );
    }
    response
}

pub fn hero_mini_stat_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    label: &str,
    value: &str,
    color: Color32,
) {
    Frame::none()
        .fill(p.recessed_bg)
        .stroke(Stroke::new(1.0_f32, p.glass_border))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(10.0, 6.0))
        .show(ui, |ui| {
            ui.set_min_width(104.0);
            ui.label(RichText::new(label).size(9.5).color(p.text_muted));
            ui.label(RichText::new(value).size(12.5).strong().color(color));
        });
}

pub fn empty_line_themed(ui: &mut Ui, p: &ThemePalette, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).size(11.5).color(p.text_muted));
    ui.add_space(2.0);
}

/// Empty state card content with a working CTA button.
pub fn empty_state_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    title: &str,
    body: &str,
    button_label: &str,
    mut on_click: impl FnMut(),
) {
    ui.vertical_centered(|ui| {
        ui.add_space(10.0);
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(48.0), Sense::hover());
        ui.painter()
            .circle_filled(rect.center(), 22.0, p.pill_fill(p.accent));
        paint_icon(
            ui.painter(),
            Icon::CheckCircle,
            rect.center(),
            26.0,
            p.accent,
        );
        ui.add_space(8.0);
        ui.label(RichText::new(title).size(17.0).strong().color(p.text));
        ui.label(RichText::new(body).size(12.0).color(p.text_muted));
        if !button_label.is_empty() {
            ui.add_space(10.0);
            if accent_button_themed(ui, p, button_label, vec2(168.0, 36.0)).clicked() {
                on_click();
            }
        }
        ui.add_space(8.0);
    });
}

// ---------------------------------------------------------------------------
// Sleek Progress Bars & Segmented Module Strip
// ---------------------------------------------------------------------------

/// Rounded track with continuous accent fill and subtle animated shimmer.
#[allow(clippy::too_many_arguments)]
pub fn shimmer_progress_bar(
    ui: &mut Ui,
    p: &ThemePalette,
    fraction: f32,
    height: f32,
    time: f32,
    animate: bool,
    label: Option<&str>,
) {
    let width = ui.available_width().max(40.0);
    let height = height.max(4.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter().with_clip_rect(rect);
    let rounding = Rounding::same(height * 0.5);

    painter.rect_filled(rect, rounding, p.track_bg);

    let fill_w = (rect.width() * fraction.clamp(0.0, 1.0)).max(0.0);
    if fill_w > 1.0 {
        let filled = Rect::from_min_size(rect.min, vec2(fill_w, rect.height()));
        painter.rect_filled(filled, rounding, p.accent2);

        if animate {
            let fill_painter = painter.with_clip_rect(filled);
            let phase = (time * 0.85).rem_euclid(1.4) - 0.2;
            let sx = filled.left() + phase * filled.width();
            let band = (height * 2.4).max(20.0);
            fill_painter.line_segment(
                [
                    pos2(sx - band * 0.4, filled.bottom()),
                    pos2(sx + band * 0.4, filled.top()),
                ],
                Stroke::new(band * 0.45, translucent(Color32::WHITE, 0.22)),
            );
        }
    }

    if let Some(label) = label {
        ui.add_space(4.0);
        ui.label(RichText::new(label).size(10.5).color(p.text_muted));
    }
}

/// Indeterminate animated wave progress bar.
pub fn indeterminate_progress_bar(
    ui: &mut Ui,
    p: &ThemePalette,
    height: f32,
    time: f32,
    label: Option<&str>,
) {
    let width = ui.available_width().max(40.0);
    let height = height.max(4.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter().with_clip_rect(rect);
    let rounding = Rounding::same(height * 0.5);

    painter.rect_filled(rect, rounding, p.track_bg);

    let seg_w = rect.width() * 0.34;
    let phase = (time * 0.72).rem_euclid(1.0);
    let start_x = rect.left() - seg_w + phase * (rect.width() + seg_w);
    let wave = Rect::from_min_size(pos2(start_x, rect.top()), vec2(seg_w, rect.height()));
    painter.rect_filled(wave, rounding, lerp_color(p.accent, p.accent2, phase));

    if let Some(label) = label {
        ui.add_space(4.0);
        ui.label(RichText::new(label).size(10.5).color(p.text_muted));
    }
}

/// Segmented per-module scan progress strip.
pub fn segmented_module_progress_strip(
    ui: &mut Ui,
    p: &ThemePalette,
    statuses: &[(String, crate::app::RowStatus)],
) {
    if statuses.is_empty() {
        return;
    }
    let avail = ui.available_width().max(80.0);
    let gap = 3.0;
    let n = statuses.len();
    let seg_w = ((avail - gap * (n.saturating_sub(1) as f32)) / n as f32).max(4.0);
    let (full_rect, _) = ui.allocate_exact_size(Vec2::new(avail, 6.0), Sense::hover());
    let painter = ui.painter();

    for (idx, (_, status)) in statuses.iter().enumerate() {
        let x = full_rect.left() + idx as f32 * (seg_w + gap);
        let seg = Rect::from_min_size(pos2(x, full_rect.top()), vec2(seg_w, full_rect.height()));
        let color = match status {
            crate::app::RowStatus::Pending => p.track_bg,
            crate::app::RowStatus::Running => p.accent,
            crate::app::RowStatus::Done => p.green,
            crate::app::RowStatus::Error => p.red,
        };
        painter.rect_filled(seg, Rounding::same(3.0), color);
    }
}

// ---------------------------------------------------------------------------
// Sleek Compact Breathing Health Orb (padded so halos NEVER clip)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HealthRingGeometry {
    pub center: Pos2,
    pub radius: f32,
    pub thickness: f32,
    pub segments: usize,
    pub sweep: f32,
}

pub fn health_ring_geometry(diameter: f32, level: u8) -> HealthRingGeometry {
    let diameter = diameter.max(1.0);
    let level = level.min(100);
    HealthRingGeometry {
        center: Pos2::ZERO,
        radius: diameter * 0.37,
        thickness: (diameter * 0.055).clamp(2.0, 14.0),
        segments: 48,
        sweep: std::f32::consts::TAU * level as f32 / 100.0,
    }
}

fn orb_gradient(p: &ThemePalette, level: u8) -> (Color32, Color32) {
    if level >= 80 {
        (p.green, p.accent)
    } else if level >= 55 {
        (p.warn, p.green)
    } else {
        (p.red, p.warn)
    }
}

/// Paint the sleek, properly padded Health Ring (never clips outside `rect`).
#[allow(clippy::too_many_arguments)]
pub fn health_orb_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    diameter: f32,
    health: &Health,
    displayed_score: f32,
    scan_progress: Option<f32>,
    time: f32,
    scanning: bool,
) -> Response {
    let diameter = diameter.max(64.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(diameter), Sense::hover());
    let painter = ui.painter();
    let center = rect.center();
    // Keep radius + outer halo strictly inside rect bounds (radius * 2 + halo <= diameter).
    let radius = diameter * 0.355;
    let thickness = (diameter * 0.055).clamp(3.0, 10.0);
    let time = if time.is_finite() { time } else { 0.0 };
    let breath = 0.5 + 0.5 * (time * 1.6).sin();

    let (start_col, end_col) = if scanning {
        (p.accent, p.accent2)
    } else if !health.scanned {
        (p.accent2, p.accent)
    } else {
        orb_gradient(p, displayed_score.round().clamp(0.0, 100.0) as u8)
    };

    // Subtle bounded breathing halo (strictly within rect)
    let halo_alpha = if p.is_light() { 0.05 } else { 0.065 };
    painter.circle_stroke(
        center,
        radius + thickness * 0.85,
        Stroke::new(
            thickness * 1.4,
            translucent(start_col, halo_alpha + 0.025 * breath),
        ),
    );

    // Track
    painter.circle_stroke(center, radius, Stroke::new(thickness, p.track_bg));

    let fill_frac = if scanning {
        scan_progress.unwrap_or(0.0).clamp(0.0, 1.0)
    } else if health.scanned {
        (displayed_score / 100.0).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let start_angle = -std::f32::consts::FRAC_PI_2;
    let sweep = std::f32::consts::TAU * fill_frac;
    if sweep > 0.005 {
        const MAX_SEGS: usize = 48;
        let drawn = ((MAX_SEGS as f32 * fill_frac).ceil() as usize).clamp(1, MAX_SEGS);
        for i in 0..drawn {
            let t0 = i as f32 / drawn as f32;
            let t1 = (i + 1) as f32 / drawn as f32;
            let a0 = start_angle + sweep * t0;
            let a1 = start_angle + sweep * t1;
            let p0 = center + vec2(a0.cos(), a0.sin()) * radius;
            let p1 = center + vec2(a1.cos(), a1.sin()) * radius;
            let col = lerp_color(start_col, end_col, (t0 + t1) * 0.5);
            painter.line_segment([p0, p1], Stroke::new(thickness, col));
        }
        let p_start = center + vec2(start_angle.cos(), start_angle.sin()) * radius;
        let p_end =
            center + vec2((start_angle + sweep).cos(), (start_angle + sweep).sin()) * radius;
        painter.circle_filled(p_start, thickness * 0.5, start_col);
        painter.circle_filled(p_end, thickness * 0.5, end_col);
    }

    if scanning {
        let orbit_r = radius + thickness * 0.9;
        let lead = time * 2.8;
        for s in 0..12 {
            let t0 = s as f32 / 12.0;
            let t1 = (s + 1) as f32 / 12.0;
            let a0 = lead - t0 * 1.3;
            let a1 = lead - t1 * 1.3;
            painter.line_segment(
                [
                    center + vec2(a0.cos(), a0.sin()) * orbit_r,
                    center + vec2(a1.cos(), a1.sin()) * orbit_r,
                ],
                Stroke::new(2.0_f32, translucent(p.accent, (1.0 - t0) * 0.85)),
            );
        }
    }

    // Inner recessed face
    let inner_r = (radius - thickness * 0.5 - 3.0).max(8.0);
    painter.circle_filled(center, inner_r, p.recessed_bg);
    painter.circle_stroke(center, inner_r, Stroke::new(1.0_f32, p.glass_border));

    if scanning {
        painter.text(
            center - vec2(0.0, diameter * 0.05),
            Align2::CENTER_CENTER,
            format!("{:.0}%", fill_frac * 100.0),
            FontId::proportional(diameter * 0.21),
            p.text,
        );
        painter.text(
            center + vec2(0.0, diameter * 0.13),
            Align2::CENTER_CENTER,
            "Scanning",
            FontId::proportional((diameter * 0.085).clamp(9.5, 12.0)),
            p.accent,
        );
    } else if health.scanned {
        let shown = displayed_score.round().clamp(0.0, 100.0) as u8;
        painter.text(
            center - vec2(0.0, diameter * 0.05),
            Align2::CENTER_CENTER,
            shown.to_string(),
            FontId::proportional(diameter * 0.24),
            p.text,
        );
        painter.text(
            center + vec2(0.0, diameter * 0.14),
            Align2::CENTER_CENTER,
            health_label(shown),
            FontId::proportional((diameter * 0.085).clamp(9.5, 12.0)),
            start_col,
        );
    } else {
        painter.text(
            center - vec2(0.0, diameter * 0.06),
            Align2::CENTER_CENTER,
            "--",
            FontId::proportional(diameter * 0.20),
            p.text_muted,
        );
        painter.text(
            center + vec2(0.0, diameter * 0.13),
            Align2::CENTER_CENTER,
            "Ready",
            FontId::proportional((diameter * 0.085).clamp(9.5, 12.0)),
            p.text_muted,
        );
    }

    response
}

// ---------------------------------------------------------------------------
// Backwards-compatible shims (for existing theme tests & callers)
// ---------------------------------------------------------------------------

pub fn paint_health_ring(painter: &Painter, rect: Rect, level: u8, pulse: f32) {
    let diameter = rect.width().min(rect.height());
    if diameter < 8.0 {
        return;
    }
    let p = ThemePalette::dark();
    let level = level.min(100);
    let geometry = health_ring_geometry(diameter, level);
    let center = rect.center();
    let radius = geometry.radius;
    let thickness = geometry.thickness;
    let pulse = if pulse.is_finite() { pulse } else { 0.0 };
    let breath = 0.5 + 0.5 * (pulse * std::f32::consts::TAU).sin();
    let (start_color, end_color) = orb_gradient(&p, level);

    painter.circle_stroke(
        center,
        radius,
        Stroke::new(
            thickness * 2.4,
            start_color.gamma_multiply(0.035 + 0.030 * breath),
        ),
    );
    painter.circle_stroke(center, radius, Stroke::new(thickness, p.track_bg));

    let sweep = geometry.sweep;
    if sweep > 0.0 {
        let drawn = ((geometry.segments as f32 * level as f32 / 100.0).ceil() as usize)
            .clamp(1, geometry.segments);
        let start = -std::f32::consts::FRAC_PI_2;
        for i in 0..drawn {
            let t0 = i as f32 / drawn as f32;
            let t1 = (i + 1) as f32 / drawn as f32;
            let a0 = start + sweep * t0;
            let a1 = start + sweep * t1;
            let p0 = center + vec2(a0.cos(), a0.sin()) * radius;
            let p1 = center + vec2(a1.cos(), a1.sin()) * radius;
            let color = lerp_color(start_color, end_color, (t0 + t1) * 0.5);
            painter.line_segment([p0, p1], Stroke::new(thickness, color));
        }
        let first = center + vec2(start.cos(), start.sin()) * radius;
        let last = center + vec2((start + sweep).cos(), (start + sweep).sin()) * radius;
        painter.circle_filled(first, thickness * 0.5, start_color);
        painter.circle_filled(last, thickness * 0.5, end_color);
    }

    let inner = (radius - thickness * 0.5 - 3.0).max(1.0);
    painter.circle_filled(center, inner, SURFACE);
    painter.text(
        center - vec2(0.0, diameter * 0.035),
        Align2::CENTER_CENTER,
        level.to_string(),
        FontId::proportional(diameter * 0.235),
        TEXT,
    );
    painter.text(
        center + vec2(0.0, diameter * 0.135),
        Align2::CENTER_CENTER,
        health_label(level),
        FontId::proportional((diameter * 0.055).clamp(9.0, 13.0)),
        MUTED,
    );
}

pub fn health_ring(ui: &mut Ui, diameter: f32, level: u8, pulse: f32) -> Response {
    health_ring_pulse(ui, diameter, level, pulse)
}

pub fn health_ring_pulse(ui: &mut Ui, diameter: f32, level: u8, pulse: f32) -> Response {
    let diameter = diameter.max(48.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(diameter), Sense::hover());
    paint_health_ring(ui.painter(), rect, level, pulse);
    response
}

pub fn health_ring_legacy(ui: &mut Ui, level: u8, diameter: f32) {
    let pulse = animation_time(ui.ctx());
    let _ = health_ring(ui, diameter, level, pulse);
}

pub fn glass_frame() -> Frame {
    glass_frame_themed(&ThemePalette::dark())
}

pub fn glass_card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) -> Response {
    glass_card_themed(ui, &ThemePalette::dark(), add)
}

pub fn card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) -> Response {
    glass_card(ui, add)
}

pub fn card_titled(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui)) -> Response {
    glass_card(ui, |ui| {
        ui.label(RichText::new(title).size(TEXT_MD).strong().color(TEXT));
        ui.add_space(6.0);
        add(ui);
    })
}

pub fn section_title(ui: &mut Ui, text: impl Into<String>) {
    section_title_themed(ui, &ThemePalette::dark(), text);
}

pub fn page_header(ui: &mut Ui, title: &str, subtitle: &str) {
    page_header_themed(ui, &ThemePalette::dark(), title, subtitle);
}

pub fn accent_button(ui: &mut Ui, text: impl Into<String>, size: Vec2) -> Response {
    accent_button_themed(ui, &ThemePalette::dark(), text, size)
}

pub fn ghost_button(ui: &mut Ui, text: impl Into<String>, size: Vec2) -> Response {
    ghost_button_themed(ui, &ThemePalette::dark(), text, size)
}

pub fn divider(ui: &mut Ui) {
    divider_themed(ui, &ThemePalette::dark());
}

pub fn stat_card(ui: &mut Ui, label: &str, value: &str, detail: &str, accent: Color32) -> Response {
    stat_card_themed(
        ui,
        &ThemePalette::dark(),
        label,
        value,
        detail,
        accent,
        None,
        None,
    )
}

pub fn toggle_switch(ui: &mut Ui, value: &mut bool) -> Response {
    toggle_switch_themed(ui, &ThemePalette::dark(), value)
}

pub fn hover_lift(ui: &Ui, response: &Response, amount: f32) -> f32 {
    let t =
        ui.ctx()
            .animate_bool_with_time(response.id.with("hover-lift"), response.hovered(), 0.16);
    -amount.max(0.0) * t
}

pub fn nav_item(ui: &mut Ui, label: &str, icon: NavIcon, selected: bool) -> Response {
    let mapped = match icon {
        NavIcon::Dashboard => Icon::Dashboard,
        NavIcon::Scan => Icon::Scan,
        NavIcon::Results => Icon::Results,
        NavIcon::Clean => Icon::Clean,
        NavIcon::Process => Icon::Process,
        NavIcon::Monitor => Icon::Monitor,
        NavIcon::Speed => Icon::SpeedUp,
        NavIcon::Shield => Icon::Protect,
        NavIcon::Updates => Icon::Updates,
        NavIcon::Rescue => Icon::Rescue,
        NavIcon::Settings => Icon::Settings,
        NavIcon::Info => Icon::About,
    };
    sidebar_nav_item(
        ui,
        &ThemePalette::dark(),
        label,
        mapped,
        selected,
        false,
        None,
    )
}

pub fn category_color(category: Category) -> Color32 {
    ThemePalette::dark().category_color(category)
}

pub fn risk_color(risk: asc_core::Risk) -> Color32 {
    ThemePalette::dark().risk_color(risk)
}

pub fn muted(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).size(11.0).color(MUTED));
}

pub fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push_str("...");
    out
}

pub fn module_tile(
    ui: &mut Ui,
    info: &ModuleInfo,
    count: u64,
    locked: bool,
    width: f32,
) -> Response {
    let desired = vec2(width, 88.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let hover = response.hovered();
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(ROUNDING),
        if hover {
            Color32::from_rgba_unmultiplied(255, 255, 255, 20)
        } else {
            GLASS
        },
    );
    painter.rect_stroke(
        rect,
        Rounding::same(ROUNDING),
        Stroke::new(
            1.0_f32,
            if hover {
                ACCENT.gamma_multiply(0.45)
            } else {
                BORDER
            },
        ),
    );
    let color = if info.available {
        category_color(info.category)
    } else {
        MUTED
    };
    painter.circle_filled(
        pos2(rect.left() + 20.0, rect.top() + 22.0),
        8.0,
        color.gamma_multiply(0.18),
    );
    painter.circle_filled(pos2(rect.left() + 20.0, rect.top() + 22.0), 4.5, color);
    painter.text(
        pos2(rect.left() + 34.0, rect.top() + 13.0),
        Align2::LEFT_TOP,
        truncate(&info.name, 24),
        FontId::proportional(14.0),
        if info.available { TEXT } else { MUTED },
    );
    painter.text(
        pos2(rect.left() + 18.0, rect.top() + 40.0),
        Align2::LEFT_TOP,
        truncate(&info.description, 38),
        FontId::proportional(10.5),
        MUTED,
    );
    painter.text(
        pos2(rect.left() + 18.0, rect.bottom() - 20.0),
        Align2::LEFT_TOP,
        if info.available {
            format!("{count} items")
        } else {
            "Scanner not registered".to_string()
        },
        FontId::proportional(10.5),
        if info.available { color } else { MUTED },
    );
    if locked {
        let badge = Rect::from_min_size(
            pos2(rect.right() - 58.0, rect.top() + 10.0),
            vec2(46.0, 18.0),
        );
        painter.rect_filled(badge, Rounding::same(999.0), ACCENT_SOFT);
        painter.text(
            badge.center(),
            Align2::CENTER_CENTER,
            "LOCKED",
            FontId::proportional(8.5),
            ACCENT,
        );
    }
    if info.available {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

pub fn protect_tile(
    ui: &mut Ui,
    title: &str,
    description: &str,
    value: &mut bool,
    color: Color32,
) -> Response {
    let desired = vec2(ui.available_width(), 92.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let toggle_rect = Rect::from_min_size(
        pos2(rect.right() - 62.0, rect.top() + 18.0),
        vec2(46.0, 25.0),
    );
    let toggle_response = ui.interact(toggle_rect, response.id.with("toggle"), Sense::click());
    if response.clicked() || toggle_response.clicked() {
        *value = !*value;
    }
    let hover = response.hovered() || toggle_response.hovered();
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(ROUNDING),
        if hover {
            Color32::from_rgba_unmultiplied(255, 255, 255, 20)
        } else {
            GLASS
        },
    );
    painter.rect_stroke(
        rect,
        Rounding::same(ROUNDING),
        Stroke::new(
            1.0_f32,
            if hover {
                ACCENT.gamma_multiply(0.35)
            } else {
                BORDER
            },
        ),
    );
    painter.circle_filled(
        pos2(rect.left() + 30.0, rect.top() + 30.0),
        17.0,
        color.gamma_multiply(0.16),
    );
    painter.circle_filled(pos2(rect.left() + 30.0, rect.top() + 30.0), 7.0, color);
    painter.text(
        pos2(rect.left() + 56.0, rect.top() + 13.0),
        Align2::LEFT_TOP,
        title,
        FontId::proportional(14.0),
        TEXT,
    );
    painter.text(
        pos2(rect.left() + 56.0, rect.top() + 39.0),
        Align2::LEFT_TOP,
        truncate(description, 52),
        FontId::proportional(10.5),
        MUTED,
    );
    let t = ui.ctx().animate_bool(toggle_response.id, *value);
    painter.rect_filled(
        toggle_rect,
        Rounding::same(13.0),
        if *value {
            ACCENT
        } else {
            Color32::from_rgb(0x1E, 0x29, 0x3B)
        },
    );
    let x = toggle_rect.left() + 13.0 + t * (toggle_rect.width() - 26.0);
    painter.circle_filled(pos2(x, toggle_rect.center().y), 9.5, Color32::WHITE);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn tool_tile(ui: &mut Ui, name: &str, description: &str, group: &str, width: f32) -> Response {
    let desired = vec2(width, 104.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    let hover = response.hovered();
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(ROUNDING),
        if hover {
            Color32::from_rgba_unmultiplied(255, 255, 255, 20)
        } else {
            GLASS
        },
    );
    painter.rect_stroke(
        rect,
        Rounding::same(ROUNDING),
        Stroke::new(
            1.0_f32,
            if hover {
                ACCENT.gamma_multiply(0.45)
            } else {
                BORDER
            },
        ),
    );
    painter.rect_filled(
        Rect::from_min_size(
            pos2(rect.left() + 16.0, rect.top() + 16.0),
            vec2(34.0, 34.0),
        ),
        Rounding::same(10.0),
        ACCENT_SOFT,
    );
    painter.text(
        pos2(rect.left() + 33.0, rect.top() + 33.0),
        Align2::CENTER_CENTER,
        name.chars().next().unwrap_or('A').to_string(),
        FontId::proportional(15.0),
        ACCENT,
    );
    painter.text(
        pos2(rect.left() + 16.0, rect.top() + 58.0),
        Align2::LEFT_TOP,
        truncate(name, 22),
        FontId::proportional(13.5),
        TEXT,
    );
    painter.text(
        pos2(rect.left() + 16.0, rect.top() + 78.0),
        Align2::LEFT_TOP,
        truncate(description, 40),
        FontId::proportional(10.0),
        MUTED,
    );
    painter.text(
        pos2(rect.right() - 12.0, rect.top() + 12.0),
        Align2::RIGHT_TOP,
        truncate(group, 16),
        FontId::proportional(8.5),
        MUTED,
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

#[allow(dead_code)]
fn _keep_exports() {
    let _ = (
        BG,
        ACCENT_DARK,
        ACCENT2,
        GREEN,
        RED,
        WARN,
        accent_gradient(0.5),
    );
}
