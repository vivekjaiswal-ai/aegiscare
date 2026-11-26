//! Smart Scan page — segmented per-module scan strip, glass shimmer progress bar,
//! and interactive 16-module checklist.

use asc_core::model::ModuleId;
use egui::{Align, Align2, FontId, Layout, RichText, Rounding, Sense, Stroke, Ui, Vec2};

use crate::app::{AscApp, Page, RowStatus, ScanRow, ScanState};
use crate::backend::module_caption;
use crate::pages::module_grid;
use crate::theme::{
    accent_button_themed, danger_button_themed, ghost_button_themed, glass_card_themed,
    page_header_themed, segmented_module_progress_strip, shimmer_progress_bar,
    toggle_switch_themed, translucent, truncate, ThemePalette,
};

struct ScanRowResponse {
    checkbox_clicked: bool,
    row_clicked: bool,
}

impl AscApp {
    pub(crate) fn draw_scan(&mut self, ui: &mut Ui, p: &ThemePalette) {
        page_header_themed(
            ui,
            p,
            "Scan",
            "All 16 standard modules are selected by default.",
        );
        let busy = self.scan_state == ScanState::Running;
        let selected_count = self.scan_modules.len();
        let time = self.animation_time as f32;

        glass_card_themed(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut deep = self.deep_scan;
                if toggle_switch_themed(ui, p, &mut deep).changed() {
                    self.deep_scan = deep;
                    self.config.deep_scan = deep;
                }
                ui.label(RichText::new("Deep scan").size(13.0).strong().color(p.text));
                ui.label(
                    RichText::new("slower, more locations")
                        .size(10.5)
                        .color(p.text_muted),
                );
                ui.add_space(10.0);
                if ghost_button_themed(ui, p, "Select all", Vec2::new(92.0, 28.0)).clicked() {
                    self.select_all_scan_modules(true);
                }
                if ghost_button_themed(ui, p, "None", Vec2::new(66.0, 28.0)).clicked() {
                    self.select_all_scan_modules(false);
                }
                ui.label(
                    RichText::new(format!("{selected_count} of 16 selected"))
                        .size(11.0)
                        .color(p.text_muted),
                );
                if busy {
                    if danger_button_themed(ui, p, "Stop", Vec2::new(108.0, 38.0)).clicked() {
                        self.stop_scan();
                    }
                } else if accent_button_themed(ui, p, "Start scan", Vec2::new(146.0, 40.0))
                    .clicked()
                {
                    if self.scan_modules.is_empty() {
                        self.notify("Select at least one module.");
                    } else {
                        self.start_scan();
                    }
                }
            });

            // Segmented per-module scan strip
            if !self.scan_rows.is_empty() {
                ui.add_space(10.0);
                let statuses: Vec<(String, RowStatus)> = self
                    .scan_rows
                    .iter()
                    .map(|r| (r.name.clone(), r.status))
                    .collect();
                segmented_module_progress_strip(ui, p, &statuses);
            }

            if busy {
                ui.add_space(10.0);
                shimmer_progress_bar(
                    ui,
                    p,
                    self.scan_fraction,
                    10.0,
                    time,
                    true,
                    Some(&format!(
                        "{:.0}% | {}",
                        self.scan_fraction * 100.0,
                        self.scan_message
                    )),
                );
            } else if self.scan_state == ScanState::Done || self.scan_state == ScanState::Cancelled
            {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(self.scan_message.clone())
                        .size(12.0)
                        .color(p.text_muted),
                );
            }
        });

        ui.add_space(12.0);
        if self.scan_rows.is_empty() {
            self.scan_rows = ModuleId::ALL
                .into_iter()
                .map(|module| ScanRow {
                    module,
                    name: module_caption(module).1.to_string(),
                    status: RowStatus::Pending,
                    problems: 0,
                    bytes: 0,
                    fraction: 0.0,
                    message: String::new(),
                })
                .collect();
        }
        let rows = self.scan_rows.clone();
        let mut toggled = Vec::new();
        module_grid(ui, 2, rows.len(), 74.0, |ui, index| {
            let row = &rows[index];
            let enabled = self.scan_modules.contains(&row.module);
            let response = scan_module_row(ui, p, row, enabled);
            if response.checkbox_clicked || response.row_clicked {
                toggled.push((row.module, !enabled));
            }
        });
        for (module, enabled) in toggled {
            self.toggle_scan_module(module, enabled);
        }

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(
                    "Tip: click a module tile on the dashboard to scan only that module.",
                )
                .size(11.0)
                .color(p.text_muted),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.scan_summary.is_some()
                    && ghost_button_themed(ui, p, "View last results", Vec2::new(138.0, 30.0))
                        .clicked()
                {
                    self.navigate(Page::Results);
                }
            });
        });
    }
}

fn scan_module_row(ui: &mut Ui, p: &ThemePalette, row: &ScanRow, enabled: bool) -> ScanRowResponse {
    let (rect, response) = ui.allocate_exact_size(ui.available_size(), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(12.0),
        if response.hovered() {
            p.glass_hover
        } else {
            p.glass_fill
        },
    );
    painter.rect_stroke(
        rect,
        Rounding::same(12.0),
        Stroke::new(
            1.0_f32,
            if enabled {
                p.glass_border
            } else {
                p.glass_border.gamma_multiply(0.5)
            },
        ),
    );
    let check_rect = egui::Rect::from_center_size(
        egui::pos2(rect.left() + 22.0, rect.center().y),
        Vec2::splat(20.0),
    );
    let check = ui.interact(check_rect, response.id.with("check"), Sense::click());
    let checked = if check.clicked() { !enabled } else { enabled };
    painter.rect_filled(
        check_rect,
        Rounding::same(6.0),
        if checked {
            translucent(p.accent, 0.25)
        } else {
            p.control_fill
        },
    );
    painter.rect_stroke(
        check_rect,
        Rounding::same(6.0),
        Stroke::new(1.0_f32, if checked { p.accent } else { p.glass_border }),
    );
    if checked {
        painter.add(egui::Shape::line(
            vec![
                check_rect.left_top() + egui::vec2(5.0, 10.5),
                check_rect.left_top() + egui::vec2(8.5, 14.0),
                check_rect.left_top() + egui::vec2(15.0, 6.0),
            ],
            Stroke::new(1.8_f32, p.accent),
        ));
    }
    painter.text(
        egui::pos2(rect.left() + 42.0, rect.top() + 12.0),
        Align2::LEFT_TOP,
        truncate(&row.name, 34),
        FontId::proportional(12.0),
        if enabled { p.text } else { p.text_muted },
    );
    let (status, color) = match row.status {
        RowStatus::Pending => ("Ready".to_string(), p.text_muted),
        RowStatus::Running => ("Scanning".to_string(), p.accent),
        RowStatus::Done => (
            if row.problems == 0 {
                "No issues".to_string()
            } else {
                format!("{} item(s)", row.problems)
            },
            if row.problems == 0 { p.green } else { p.warn },
        ),
        RowStatus::Error => ("Error".to_string(), p.red),
    };
    painter.text(
        egui::pos2(rect.left() + 42.0, rect.top() + 32.0),
        Align2::LEFT_TOP,
        status,
        FontId::proportional(10.0),
        color,
    );
    let bar = egui::Rect::from_min_size(
        egui::pos2(rect.left() + 42.0, rect.bottom() - 14.0),
        egui::vec2((rect.width() - 58.0).max(10.0), 4.0),
    );
    painter.rect_filled(bar, Rounding::same(2.0), p.track_bg);
    if row.status == RowStatus::Running || row.status == RowStatus::Done {
        painter.rect_filled(
            egui::Rect::from_min_size(
                bar.min,
                egui::vec2(bar.width() * row.fraction.clamp(0.0, 1.0), bar.height()),
            ),
            Rounding::same(2.0),
            if row.status == RowStatus::Done {
                p.green
            } else {
                p.accent
            },
        );
    }
    ScanRowResponse {
        checkbox_clicked: check.clicked(),
        row_clicked: response.clicked() && !check.clicked(),
    }
}
