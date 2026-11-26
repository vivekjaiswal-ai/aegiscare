//! Modular Looking-Glass page views (12 pages).

pub mod about;
pub mod clean;
pub mod dashboard;
pub mod monitor;
pub mod process;
pub mod protect;
pub mod rescue;
pub mod results;
pub mod scan;
pub mod settings;
pub mod speedup;
pub mod updates;

use asc_core::model::ModuleId;
use egui::{Align, Align2, Color32, FontId, Layout, RichText, Rounding, Sense, Stroke, Ui, Vec2};

use crate::backend::{human_size, module_caption};
use crate::theme::{self, glass_card_themed, status_dot, truncate, ThemePalette};

/// Responsive flush multi-column card grid.
pub fn stat_grid(
    ui: &mut Ui,
    columns: usize,
    count: usize,
    height: f32,
    mut add: impl FnMut(&mut Ui, usize),
) {
    let columns = columns.max(1);
    let gap = 12.0;
    let available = ui.available_width().max(1.0);
    let width =
        ((available - gap * (columns.saturating_sub(1) as f32)) / columns as f32).max(120.0);
    let mut index = 0usize;
    for _row in 0..count.div_ceil(columns) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for column in 0..columns {
                if index >= count {
                    break;
                }
                ui.allocate_ui_with_layout(
                    Vec2::new(width, height),
                    Layout::top_down(Align::Min),
                    |ui| add(ui, index),
                );
                index += 1;
                if column + 1 < columns && index < count {
                    ui.add_space(gap);
                }
            }
        });
        ui.add_space(6.0);
    }
}

/// Responsive flush multi-column module tile grid.
pub fn module_grid(
    ui: &mut Ui,
    columns: usize,
    count: usize,
    row_height: f32,
    mut add: impl FnMut(&mut Ui, usize),
) {
    let columns = columns.max(1);
    let gap = 12.0;
    let available = ui.available_width().max(1.0);
    let width =
        ((available - gap * (columns.saturating_sub(1) as f32)) / columns as f32).max(150.0);
    let mut index = 0usize;
    for _row in 0..count.div_ceil(columns) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            for column in 0..columns {
                if index >= count {
                    break;
                }
                ui.allocate_ui_with_layout(
                    Vec2::new(width, row_height),
                    Layout::top_down(Align::Min),
                    |ui| add(ui, index),
                );
                index += 1;
                if column + 1 < columns && index < count {
                    ui.add_space(gap);
                }
            }
        });
        ui.add_space(6.0);
    }
}

pub fn action_card(
    ui: &mut Ui,
    p: &ThemePalette,
    title: &str,
    description: &str,
    accent: Color32,
    mut add: impl FnMut(&mut Ui) -> bool,
) -> bool {
    let mut activated = false;
    glass_card_themed(ui, p, |ui| {
        ui.set_min_height(96.0);
        ui.horizontal(|ui| {
            status_dot(ui, accent);
            ui.label(RichText::new(title).size(14.0).strong().color(p.text));
        });
        ui.label(RichText::new(description).size(10.5).color(p.text_muted));
        ui.add_space(6.0);
        activated = add(ui);
    });
    activated
}

pub fn activity_row(ui: &mut Ui, p: &ThemePalette, label: &str, when: &str, tone: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::hover());
    let painter = ui.painter();
    painter.circle_filled(egui::pos2(rect.left() + 6.0, rect.center().y), 3.5, tone);
    painter.text(
        egui::pos2(rect.left() + 18.0, rect.center().y),
        Align2::LEFT_CENTER,
        truncate(label, 92),
        FontId::proportional(11.0),
        p.text,
    );
    painter.text(
        egui::pos2(rect.right(), rect.center().y),
        Align2::RIGHT_CENTER,
        when,
        FontId::proportional(9.5),
        p.text_muted,
    );
}

pub fn module_summary_row(ui: &mut Ui, p: &ThemePalette, id: ModuleId, count: u64, bytes: u64) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::hover());
    let painter = ui.painter();
    painter.circle_filled(
        egui::pos2(rect.left() + 6.0, rect.center().y),
        4.0,
        p.category_color(id.category()),
    );
    painter.text(
        egui::pos2(rect.left() + 18.0, rect.center().y),
        Align2::LEFT_CENTER,
        module_caption(id).1,
        FontId::proportional(11.5),
        p.text,
    );
    painter.text(
        egui::pos2(rect.right() - 92.0, rect.center().y),
        Align2::RIGHT_CENTER,
        format!("{count} item(s)"),
        FontId::proportional(10.0),
        if count == 0 { p.text_muted } else { p.accent },
    );
    painter.text(
        egui::pos2(rect.right(), rect.center().y),
        Align2::RIGHT_CENTER,
        human_size(bytes),
        FontId::proportional(10.0),
        p.text_muted,
    );
}

pub fn file_row(ui: &mut Ui, p: &ThemePalette, path: &str, size: u64) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 26.0), Sense::hover());
    let painter = ui.painter();
    painter.text(
        egui::pos2(rect.left(), rect.center().y),
        Align2::LEFT_CENTER,
        truncate(path, 92),
        FontId::proportional(10.5),
        p.text_muted,
    );
    painter.text(
        egui::pos2(rect.right(), rect.center().y),
        Align2::RIGHT_CENTER,
        human_size(size),
        FontId::proportional(10.5),
        p.accent,
    );
}

pub fn category_label(category: asc_core::Category) -> &'static str {
    match category {
        asc_core::Category::Clean => "Clean",
        asc_core::Category::Optimize => "Optimize",
        asc_core::Category::Security => "Security",
        asc_core::Category::Toolbox => "Tools",
    }
}

pub fn module_short_subtitle(id: ModuleId) -> &'static str {
    match id {
        ModuleId::JunkFilesClean => "Temp & caches",
        ModuleId::RegistryFix => "Registry integrity",
        ModuleId::RegistryDefrag => "Hive compaction",
        ModuleId::MalwareRemoval => "Threat scan",
        ModuleId::PrivacySweep => "Browser traces",
        ModuleId::ShortcutFix => "Broken links",
        ModuleId::SoftwareHealth => "App status",
        ModuleId::InternetBoost => "TCP & DNS tuning",
        ModuleId::SystemOptimization => "OS responsiveness",
        ModuleId::DiskDefrag => "Volume TRIM",
        ModuleId::DiskCheck => "Sector health",
        ModuleId::HardwareHealth => "Sensor check",
        ModuleId::VulnerabilityFix => "OS patches",
        ModuleId::SystemSecurity => "Hardening audit",
        ModuleId::InternetSecurity => "Web shield",
        ModuleId::Reinforce => "System policy",
        ModuleId::StartupOptimize => "Startup speed",
        ModuleId::DriverUpdater => "Driver updates",
        ModuleId::SoftwareUpdater => "App updates",
        ModuleId::RamClean => "Working sets",
        ModuleId::BrowserClean => "Web caches",
        ModuleId::PluginClean => "Browser add-ons",
    }
}

#[allow(clippy::too_many_arguments)]
pub fn module_tile_themed(
    ui: &mut Ui,
    p: &ThemePalette,
    id: ModuleId,
    name: &str,
    category: asc_core::Category,
    count: u64,
    scanning: bool,
    available: bool,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(ui.available_size(), Sense::click());
    let hover = response.hovered();
    let lift = theme::hover_lift(ui, &response, 1.5);
    let rect = rect.translate(egui::vec2(0.0, lift));
    let painter = ui.painter();
    let rounding = Rounding::same(theme::CARD_ROUNDING);

    painter.rect_filled(
        rect,
        rounding,
        if hover { p.glass_hover } else { p.glass_fill },
    );
    painter.rect_stroke(
        rect,
        rounding,
        Stroke::new(
            1.0_f32,
            if hover {
                p.glass_border_hover
            } else {
                p.glass_border
            },
        ),
    );
    painter.line_segment(
        [
            egui::pos2(rect.left() + theme::CARD_ROUNDING, rect.top() + 1.0),
            egui::pos2(rect.right() - theme::CARD_ROUNDING, rect.top() + 1.0),
        ],
        Stroke::new(1.0_f32, p.specular_top),
    );

    let accent = p.category_color(category);
    let status_col = if scanning {
        p.accent
    } else if !available {
        p.text_muted
    } else if count == 0 {
        p.green
    } else {
        p.warn
    };

    // Colored status dot + Title
    painter.circle_filled(
        egui::pos2(rect.left() + 16.0, rect.top() + 21.0),
        3.5,
        if available { accent } else { p.text_muted },
    );
    painter.text(
        egui::pos2(rect.left() + 26.0, rect.top() + 21.0),
        Align2::LEFT_CENTER,
        truncate(name, 20),
        FontId::proportional(12.5),
        if available { p.text } else { p.text_muted },
    );

    // Right status pill ("Clean" / "3 issues" / "Scanning" / "N/A")
    let pill_text = if scanning {
        "Scanning".to_string()
    } else if !available {
        "N/A".to_string()
    } else if count == 0 {
        "Clean".to_string()
    } else if count == 1 {
        "1 issue".to_string()
    } else {
        format!("{count} issues")
    };
    let pill_w = (pill_text.chars().count() as f32 * 6.0 + 14.0).max(42.0);
    let pill_rect = egui::Rect::from_min_size(
        egui::pos2(rect.right() - pill_w - 12.0, rect.top() + 12.0),
        Vec2::new(pill_w, 18.0),
    );
    painter.rect_filled(
        pill_rect,
        Rounding::same(9.0),
        theme::translucent(status_col, if p.is_light() { 0.14 } else { 0.16 }),
    );
    painter.text(
        pill_rect.center(),
        Align2::CENTER_CENTER,
        pill_text,
        FontId::proportional(9.5),
        status_col,
    );

    // Concise 2-word subtitle
    painter.text(
        egui::pos2(rect.left() + 14.0, rect.top() + 43.0),
        Align2::LEFT_CENTER,
        if scanning {
            "Inspecting..."
        } else {
            module_short_subtitle(id)
        },
        FontId::proportional(10.5),
        p.text_muted,
    );

    // Thin 3px bottom progress accent bar
    let bar_rect = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 14.0, rect.bottom() - 14.0),
        Vec2::new((rect.width() - 28.0).max(20.0), 3.0),
    );
    painter.rect_filled(bar_rect, Rounding::same(1.5), p.track_bg);
    let fill_frac = if !available {
        0.15
    } else if count == 0 {
        1.0
    } else {
        (1.0 - (count as f32 * 0.10)).clamp(0.25, 0.88)
    };
    let fill_rect = egui::Rect::from_min_size(
        bar_rect.min,
        Vec2::new((bar_rect.width() * fill_frac).max(6.0), 3.0),
    );
    painter.rect_filled(fill_rect, Rounding::same(1.5), status_col);

    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
