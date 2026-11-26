//! Results page — filterable findings across Clean, Optimize & Security tabs,
//! working empty-state CTA, ignore list, and confirmation-gated fixing.

use asc_core::model::ProblemItem;
use egui::{
    Align, Align2, FontId, Frame, Layout, Margin, RichText, Rounding, Sense, Stroke, Ui, Vec2,
};

use crate::app::{AscApp, FixState, ResultTab, ScanState};
use crate::backend::{human_size, module_caption};
use crate::theme::{
    accent_button_themed, empty_state_themed, ghost_button_themed, glass_card_themed,
    indeterminate_progress_bar, page_header_themed, section_title_themed, tab_button_themed,
    translucent, truncate, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_results(&mut self, ui: &mut Ui, p: &ThemePalette) {
        page_header_themed(
            ui,
            p,
            "Results",
            "Review findings, ignore what is expected, then fix.",
        );
        if self.scan_state == ScanState::Cancelled {
            Frame::none()
                .fill(translucent(p.warn, 0.12))
                .stroke(Stroke::new(1.0_f32, translucent(p.warn, 0.45)))
                .rounding(Rounding::same(12.0))
                .inner_margin(Margin::symmetric(14.0, 9.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            "The last scan was stopped before every module finished. These are partial results.",
                        )
                        .size(11.0)
                        .color(p.warn),
                    );
                });
            ui.add_space(8.0);
        }

        let has_summary = self.scan_summary.is_some();
        let mut selected_tab = None;
        ui.horizontal_wrapped(|ui| {
            for tab in ResultTab::ALL {
                let (items, _) = self.tab_counts(tab);
                let label = format!("{} {items}", tab.label());
                if tab_button_themed(ui, p, &label, self.result_tab == tab).clicked() {
                    selected_tab = Some(tab);
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.selected.is_empty() {
                    ui.label(
                        RichText::new("Nothing selected")
                            .size(11.0)
                            .color(p.text_muted),
                    );
                } else {
                    ui.label(
                        RichText::new(format!(
                            "{} selected | {}",
                            self.selected.len(),
                            human_size(self.selected_fix_size())
                        ))
                        .size(11.0)
                        .color(p.accent),
                    );
                }
            });
        });
        if let Some(tab) = selected_tab {
            self.set_active_tab(tab);
        }

        if !has_summary {
            ui.add_space(18.0);
            let mut start_now = false;
            glass_card_themed(ui, p, |ui| {
                empty_state_themed(
                    ui,
                    p,
                    "No scan results yet",
                    "Run a Smart Scan to check junk, performance and security.",
                    "Start Smart Scan",
                    || start_now = true,
                );
            });
            if start_now {
                self.start_scan();
            }
            return;
        }

        let (items, bytes) = self.tab_counts(self.result_tab);
        let selectable = self.tab_selectable_count(self.result_tab);
        let all_selected = self.tab_all_selected(self.result_tab);
        let time = self.animation_time as f32;

        glass_card_themed(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                section_title_themed(ui, p, self.result_tab.label());
                ui.label(
                    RichText::new(format!("{items} item(s) | {}", human_size(bytes)))
                        .size(12.0)
                        .color(p.text_muted),
                );
                ui.add_space(8.0);
                if ghost_button_themed(
                    ui,
                    p,
                    if all_selected {
                        "Deselect all"
                    } else {
                        "Select all"
                    },
                    Vec2::new(98.0, 28.0),
                )
                .clicked()
                {
                    self.select_all_tab(self.result_tab, !all_selected);
                }
                if ghost_button_themed(ui, p, "Ignore", Vec2::new(78.0, 28.0)).clicked() {
                    let ignored = self.ignore_selected();
                    if ignored == 0 {
                        self.notify("Select the items you want to ignore first.");
                    }
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.results_filter)
                        .hint_text("Filter findings...")
                        .desired_width(180.0),
                );
                if self.fix_state != FixState::Running
                    && accent_button_themed(
                        ui,
                        p,
                        format!("Fix selected ({})", self.selected.len()),
                        Vec2::new(180.0, 38.0),
                    )
                    .clicked()
                {
                    self.request_fix();
                }
            });

            if let Some(summary) = &self.scan_summary {
                let errors: Vec<String> = summary
                    .results
                    .iter()
                    .filter_map(|result| {
                        result
                            .error
                            .as_ref()
                            .map(|error| format!("{}: {error}", module_caption(result.module).1))
                    })
                    .collect();
                if !errors.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "{} module(s) could not complete - {}",
                            errors.len(),
                            errors.join("; ")
                        ))
                        .size(10.5)
                        .color(p.red),
                    );
                }
            }

            if self.fix_state == FixState::Running {
                ui.add_space(8.0);
                indeterminate_progress_bar(
                    ui,
                    p,
                    7.0,
                    time,
                    Some("Applying selected fixes safely..."),
                );
            }
        });

        if self.fix_state == FixState::Done && !self.fix_results.is_empty() {
            let fixed: u64 = self.fix_results.iter().map(|result| result.fixed).sum();
            let failed: u64 = self.fix_results.iter().map(|result| result.failed).sum();
            let freed: u64 = self
                .fix_results
                .iter()
                .map(|result| result.bytes_freed)
                .sum();
            ui.add_space(8.0);
            Frame::none()
                .fill(translucent(p.green, 0.12))
                .stroke(Stroke::new(1.0_f32, translucent(p.green, 0.42)))
                .rounding(Rounding::same(12.0))
                .inner_margin(Margin::symmetric(14.0, 9.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Fix summary: {fixed} fixed | {failed} failed | {} released",
                            human_size(freed)
                        ))
                        .size(11.0)
                        .color(p.green),
                    );
                });
        }

        ui.add_space(10.0);
        if items == 0 {
            let mut rescan = false;
            glass_card_themed(ui, p, |ui| {
                let heading = match self.result_tab {
                    ResultTab::Clean => "No junk or privacy issues found",
                    ResultTab::Optimize => "Nothing to optimize",
                    ResultTab::Security => "No security issues found",
                };
                empty_state_themed(
                    ui,
                    p,
                    heading,
                    "This tab is clear. Switch tabs or run another Smart Scan.",
                    "Run Smart Scan",
                    || rescan = true,
                );
            });
            if rescan {
                self.start_scan();
            }
            return;
        }

        let needle = self.results_filter.trim().to_ascii_lowercase();
        let items_view: Vec<ProblemItem> = self
            .tab_items(self.result_tab)
            .into_iter()
            .filter(|item| {
                needle.is_empty()
                    || item.title.to_ascii_lowercase().contains(&needle)
                    || item.description.to_ascii_lowercase().contains(&needle)
                    || item.path.as_ref().is_some_and(|path| {
                        path.to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle)
                    })
            })
            .collect();

        let mut toggle: Option<String> = None;
        let max_rows = 300usize;
        for item in items_view.iter().take(max_rows) {
            let selected = self.selected.contains(&item.id);
            if result_row(ui, p, item, selected, item.fixable) {
                toggle = Some(item.id.clone());
            }
        }
        if let Some(id) = toggle {
            if self.selected.contains(&id) {
                self.selected.remove(&id);
            } else {
                self.selected.insert(id);
            }
        }
        if items_view.len() > max_rows {
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "Showing {max_rows} of {} items. Fix or ignore this batch, then rescan.",
                    items_view.len()
                ))
                .size(11.0)
                .color(p.text_muted),
            );
        }
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!("{selectable} item(s) selectable in this tab."))
                .size(10.5)
                .color(p.text_muted),
        );
    }
}

fn result_row(
    ui: &mut Ui,
    p: &ThemePalette,
    item: &ProblemItem,
    selected: bool,
    selectable: bool,
) -> bool {
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 50.0), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(10.0),
        if response.hovered() {
            p.glass_hover
        } else {
            p.glass_fill
        },
    );
    painter.rect_stroke(
        rect,
        Rounding::same(10.0),
        Stroke::new(1.0_f32, p.glass_border),
    );
    let check_rect = egui::Rect::from_center_size(
        egui::pos2(rect.left() + 22.0, rect.center().y),
        Vec2::splat(18.0),
    );
    painter.rect_filled(
        check_rect,
        Rounding::same(5.0),
        if !selectable {
            p.track_bg.gamma_multiply(0.5)
        } else if selected {
            translucent(p.accent, 0.28)
        } else {
            p.control_fill
        },
    );
    painter.rect_stroke(
        check_rect,
        Rounding::same(5.0),
        Stroke::new(
            1.0_f32,
            if !selectable {
                p.glass_border.gamma_multiply(0.5)
            } else if selected {
                p.accent
            } else {
                p.glass_border
            },
        ),
    );
    if selected && selectable {
        painter.add(egui::Shape::line(
            vec![
                check_rect.left_top() + egui::vec2(4.0, 9.0),
                check_rect.left_top() + egui::vec2(7.5, 12.5),
                check_rect.left_top() + egui::vec2(13.0, 5.0),
            ],
            Stroke::new(1.6_f32, p.accent),
        ));
    }
    painter.text(
        egui::pos2(rect.left() + 40.0, rect.center().y - 12.0),
        Align2::LEFT_TOP,
        truncate(&item.title, 64),
        FontId::proportional(12.0),
        p.text,
    );
    let detail = item
        .path
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| item.description.clone());
    painter.text(
        egui::pos2(rect.left() + 40.0, rect.center().y + 3.0),
        Align2::LEFT_TOP,
        truncate(&detail, 76),
        FontId::proportional(9.5),
        p.text_muted,
    );
    if item.size > 0 {
        painter.text(
            egui::pos2(rect.right() - 88.0, rect.center().y),
            Align2::RIGHT_CENTER,
            human_size(item.size),
            FontId::proportional(10.5),
            p.accent,
        );
    }
    let risk_color = p.risk_color(item.risk);
    let badge = egui::Rect::from_center_size(
        egui::pos2(rect.right() - 42.0, rect.center().y),
        Vec2::new(56.0, 18.0),
    );
    painter.rect_filled(badge, Rounding::same(9.0), p.pill_fill(risk_color));
    painter.text(
        badge.center(),
        Align2::CENTER_CENTER,
        format!("{:?}", item.risk),
        FontId::proportional(9.0),
        risk_color,
    );
    response.clicked() && selectable
}
