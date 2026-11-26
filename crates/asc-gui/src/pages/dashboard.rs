//! Dashboard page -- Prism clarity + IObit ASC Care bento quick-care grid,
//! flush telemetry cards, and filterable module status views.

use asc_core::model::{Category, ModuleId};
use egui::{
    Align, Align2, FontId, Frame, Layout, Margin, RichText, Rounding, Sense, Stroke, Ui, Vec2,
};

use crate::app::{AscApp, Page, PendingAction, ProtectKind, RowStatus, ScanState, ShellMetrics};
use crate::backend::{human_size, rate_text, Health};
use crate::pages::{activity_row, category_label, module_grid, module_tile_themed, stat_grid};
use crate::theme::{
    self, accent_button_with_icon, empty_line_themed, ghost_button_themed, glass_card_themed,
    health_orb_themed, paint_icon, prism_segmented_tabs, prism_view_toggle, section_title_themed,
    stat_card_themed, Icon, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_dashboard(&mut self, ui: &mut Ui, p: &ThemePalette) {
        let has_results = self.scan_summary.is_some();
        let health = if has_results {
            self.health.clone()
        } else {
            Health::unscanned()
        };
        let scanning = self.scan_state == ScanState::Running;
        let scan_progress = if scanning {
            Some(self.scan_fraction)
        } else {
            None
        };
        let summary_counts = self.counters();
        let reclaimable = self
            .scan_summary
            .as_ref()
            .map(|summary| summary.total_bytes)
            .unwrap_or(0);
        let time = self.animation_time as f32;
        let displayed_score = self.health_spring.value;

        let metrics = ShellMetrics::for_width(
            crate::app::viewport_width(ui.ctx()).min(1920.0),
            self.sidebar_collapsed,
        );

        let all_modules: Vec<(ModuleId, String, Category, u64, bool)> = ModuleId::ALL
            .into_iter()
            .map(|id| {
                let info = self.module_info(id);
                (
                    id,
                    info.name,
                    info.category,
                    self.module_count(id),
                    info.available,
                )
            })
            .collect();
        let clean_n = all_modules
            .iter()
            .filter(|m| m.2 == Category::Clean)
            .count() as u64;
        let opt_n = all_modules
            .iter()
            .filter(|m| m.2 == Category::Optimize)
            .count() as u64;
        let sec_n = all_modules
            .iter()
            .filter(|m| m.2 == Category::Security)
            .count() as u64;

        // Top Page Header Row: Title + Subtitle on left; Segmented Filter + View Toggle on right
        ui.horizontal_wrapped(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Dashboard").size(20.0).strong().color(p.text));
                ui.label(
                    RichText::new(
                        "Overview of system health, live telemetry, and 16 diagnostic modules.",
                    )
                    .size(12.0)
                    .color(p.text_muted),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                prism_view_toggle(ui, p, &mut self.dashboard_grid_view);
                ui.add_space(6.0);
                if let Some(tab_idx) = prism_segmented_tabs(
                    ui,
                    p,
                    &[
                        ("All", Some(16)),
                        ("Clean", Some(clean_n)),
                        ("Optimize", Some(opt_n)),
                        ("Security", Some(sec_n)),
                    ],
                    self.dashboard_category,
                ) {
                    self.dashboard_category = tab_idx;
                }
            });
        });
        ui.add_space(12.0);

        // Sleek Clean Hero Strip (96px Health Ring, single concise summary line, 2 non-wrapping buttons)
        glass_card_themed(ui, p, |ui| {
            if metrics.hero_stacked {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.allocate_ui_with_layout(
                            Vec2::new(98.0, 98.0),
                            Layout::centered_and_justified(egui::Direction::TopDown),
                            |ui| {
                                health_orb_themed(
                                    ui,
                                    p,
                                    96.0,
                                    &health,
                                    displayed_score,
                                    scan_progress,
                                    time,
                                    scanning,
                                );
                            },
                        );
                        ui.add_space(14.0);
                        ui.vertical(|ui| {
                            self.dashboard_banner_summary(
                                ui,
                                p,
                                &health,
                                scanning,
                                summary_counts,
                                reclaimable,
                            );
                        });
                    });
                    ui.add_space(10.0);
                    self.dashboard_banner_actions(ui, p, scanning, summary_counts, reclaimable);
                });
            } else {
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(98.0, 98.0),
                        Layout::centered_and_justified(egui::Direction::TopDown),
                        |ui| {
                            health_orb_themed(
                                ui,
                                p,
                                96.0,
                                &health,
                                displayed_score,
                                scan_progress,
                                time,
                                scanning,
                            );
                        },
                    );
                    ui.add_space(16.0);
                    ui.vertical(|ui| {
                        self.dashboard_banner_summary(
                            ui,
                            p,
                            &health,
                            scanning,
                            summary_counts,
                            reclaimable,
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        self.dashboard_banner_actions(ui, p, scanning, summary_counts, reclaimable);
                    });
                });
            }
        });

        ui.add_space(12.0);
        // Strictly Equal-Height Flush KPI Stat Cards
        let stats = self.stats.clone();
        let cpu_hist = self.cpu_history.values();
        let mem_hist = self.mem_history.values();
        let net_hist = self.net_rx_history.values();
        let net_peak = self.net_rx_history.peak().max(1024.0 * 1024.0);
        stat_grid(
            ui,
            metrics.stat_columns,
            4,
            118.0,
            |ui, index| match index {
                0 => {
                    stat_card_themed(
                        ui,
                        p,
                        "CPU",
                        &format!("{:.1}%", stats.cpu_percent),
                        "Live host sample",
                        p.accent,
                        Some(stats.cpu_percent / 100.0),
                        Some((&cpu_hist, 100.0)),
                    );
                }
                1 => {
                    stat_card_themed(
                        ui,
                        p,
                        "Memory",
                        &format!("{:.0}%", stats.mem_percent),
                        &format!(
                            "{} of {}",
                            human_size(stats.mem_used),
                            human_size(stats.mem_total)
                        ),
                        p.accent2,
                        Some(stats.mem_percent / 100.0),
                        Some((&mem_hist, 100.0)),
                    );
                }
                2 => {
                    let (total, free) = stats.disk_totals();
                    let detail = if total > 0 {
                        format!("{} free of {}", human_size(free), human_size(total))
                    } else {
                        "Volume info unavailable".to_string()
                    };
                    stat_card_themed(
                        ui,
                        p,
                        "Disk",
                        &format!("{:.0}% used", stats.used_disk_percent()),
                        &detail,
                        p.green,
                        Some(stats.used_disk_percent() / 100.0),
                        None,
                    );
                }
                _ => {
                    stat_card_themed(
                        ui,
                        p,
                        "Network",
                        &rate_text(stats.total_net_bps()),
                        &format!(
                            "Down {} | Up {}",
                            rate_text(stats.net_rx_bps),
                            rate_text(stats.net_tx_bps)
                        ),
                        p.warn,
                        Some(
                            (stats.total_net_bps() as f32 / (5.0 * 1024.0 * 1024.0))
                                .clamp(0.0, 1.0),
                        ),
                        Some((&net_hist, net_peak)),
                    );
                }
            },
        );

        ui.add_space(10.0);
        // Module Bento Grid (Default) or Compact Prism Table
        let filtered: Vec<(ModuleId, String, Category, u64, bool)> = all_modules
            .into_iter()
            .filter(|(_, _, cat, _, _)| match self.dashboard_category {
                1 => *cat == Category::Clean,
                2 => *cat == Category::Optimize,
                3 => *cat == Category::Security,
                _ => true,
            })
            .collect();

        let mut clicked_module = None;
        if self.dashboard_grid_view {
            module_grid(
                ui,
                metrics.module_columns,
                filtered.len(),
                84.0,
                |ui, index| {
                    let (id, name, category, count, available) = filtered[index].clone();
                    let row_scanning = self
                        .scan_rows
                        .iter()
                        .any(|row| row.module == id && row.status == RowStatus::Running);
                    if module_tile_themed(
                        ui,
                        p,
                        id,
                        &name,
                        category,
                        count,
                        row_scanning,
                        available,
                    )
                    .clicked()
                    {
                        clicked_module = Some(id);
                    }
                },
            );
        } else {
            Frame::none()
                .fill(p.glass_fill)
                .stroke(Stroke::new(1.0_f32, p.glass_border))
                .rounding(Rounding::same(theme::CARD_ROUNDING))
                .inner_margin(Margin::symmetric(0.0, 4.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let (hdr_rect, _) = ui
                        .allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::hover());
                    let hp = ui.painter();
                    let w = hdr_rect.width();
                    let l = hdr_rect.left();
                    let cy = hdr_rect.center().y;
                    hp.text(
                        egui::pos2(l + 16.0, cy),
                        Align2::LEFT_CENTER,
                        "MODULE",
                        FontId::proportional(10.5),
                        p.text_muted,
                    );
                    hp.text(
                        egui::pos2(l + w * 0.36, cy),
                        Align2::LEFT_CENTER,
                        "CATEGORY",
                        FontId::proportional(10.5),
                        p.text_muted,
                    );
                    hp.text(
                        egui::pos2(l + w * 0.51, cy),
                        Align2::LEFT_CENTER,
                        "STATUS",
                        FontId::proportional(10.5),
                        p.text_muted,
                    );
                    hp.text(
                        egui::pos2(l + w * 0.67, cy),
                        Align2::LEFT_CENTER,
                        "HEALTH",
                        FontId::proportional(10.5),
                        p.text_muted,
                    );
                    hp.text(
                        egui::pos2(hdr_rect.right() - 56.0, cy),
                        Align2::RIGHT_CENTER,
                        "FINDINGS",
                        FontId::proportional(10.5),
                        p.text_muted,
                    );
                    hp.line_segment(
                        [
                            egui::pos2(hdr_rect.left(), hdr_rect.bottom()),
                            egui::pos2(hdr_rect.right(), hdr_rect.bottom()),
                        ],
                        Stroke::new(1.0_f32, p.row_divider),
                    );

                    for (idx, (id, name, category, count, available)) in filtered.iter().enumerate()
                    {
                        let row_scanning = self
                            .scan_rows
                            .iter()
                            .any(|row| row.module == *id && row.status == RowStatus::Running);
                        let (row_rect, resp) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 34.0),
                            Sense::click(),
                        );
                        let painter = ui.painter();
                        if resp.hovered() {
                            painter.rect_filled(row_rect, Rounding::ZERO, p.row_hover);
                        }
                        if idx + 1 < filtered.len() {
                            painter.line_segment(
                                [
                                    egui::pos2(row_rect.left() + 14.0, row_rect.bottom()),
                                    egui::pos2(row_rect.right() - 14.0, row_rect.bottom()),
                                ],
                                Stroke::new(1.0_f32, p.row_divider),
                            );
                        }
                        let ry = row_rect.center().y;
                        let accent = p.category_color(*category);
                        painter.circle_filled(
                            egui::pos2(l + 18.0, ry),
                            3.5,
                            if *available { accent } else { p.text_muted },
                        );
                        painter.text(
                            egui::pos2(l + 30.0, ry),
                            Align2::LEFT_CENTER,
                            theme::truncate(name, 30),
                            FontId::proportional(12.0),
                            if *available { p.text } else { p.text_muted },
                        );
                        painter.text(
                            egui::pos2(l + w * 0.36, ry),
                            Align2::LEFT_CENTER,
                            category_label(*category),
                            FontId::proportional(11.5),
                            accent,
                        );
                        let (status_label, status_col) = if row_scanning {
                            ("Scanning...", p.accent)
                        } else if !*available {
                            ("Unavailable", p.text_muted)
                        } else if *count == 0 {
                            ("Clean", p.green)
                        } else {
                            ("Attention", p.warn)
                        };
                        painter.text(
                            egui::pos2(l + w * 0.51, ry),
                            Align2::LEFT_CENTER,
                            status_label,
                            FontId::proportional(11.5),
                            status_col,
                        );

                        let bar_w = (w * 0.14).clamp(48.0, 110.0);
                        let bar_rect = egui::Rect::from_min_size(
                            egui::pos2(l + w * 0.67, ry - 2.0),
                            Vec2::new(bar_w, 4.0),
                        );
                        painter.rect_filled(bar_rect, Rounding::same(2.0), p.track_bg);
                        let fill_frac = if !*available {
                            0.15
                        } else if *count == 0 {
                            1.0
                        } else {
                            (1.0 - (*count as f32 * 0.08)).clamp(0.25, 0.90)
                        };
                        let fill_rect = egui::Rect::from_min_size(
                            bar_rect.min,
                            Vec2::new((bar_rect.width() * fill_frac).max(4.0), 4.0),
                        );
                        painter.rect_filled(fill_rect, Rounding::same(2.0), status_col);

                        let count_text = if *count > 0 {
                            format!("{count} item(s)")
                        } else {
                            "0".to_string()
                        };
                        painter.text(
                            egui::pos2(row_rect.right() - 56.0, ry),
                            Align2::RIGHT_CENTER,
                            count_text,
                            FontId::proportional(11.5),
                            if *count > 0 { p.warn } else { p.text_muted },
                        );
                        paint_icon(
                            painter,
                            Icon::ArrowRight,
                            egui::pos2(row_rect.right() - 24.0, ry),
                            12.0,
                            if resp.hovered() { p.text } else { p.text_muted },
                        );
                        if resp
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            clicked_module = Some(*id);
                        }
                    }
                });
        }
        if let Some(id) = clicked_module {
            self.scan_modules.clear();
            self.scan_modules.insert(id);
            self.navigate(Page::Scan);
        }

        ui.add_space(12.0);
        glass_card_themed(ui, p, |ui| {
            ui.horizontal(|ui| {
                section_title_themed(ui, p, "Recent activity");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost_button_themed(ui, p, "Rescue Center", Vec2::new(118.0, 28.0)).clicked()
                    {
                        self.navigate(Page::Rescue);
                    }
                    if ghost_button_themed(ui, p, "System Monitor", Vec2::new(124.0, 28.0))
                        .clicked()
                    {
                        self.navigate(Page::Monitor);
                    }
                });
            });
            ui.add_space(4.0);
            if self.history.is_empty() {
                empty_line_themed(
                    ui,
                    p,
                    "No activity yet. A scan, fix or cleanup will appear here.",
                );
            } else {
                for entry in self.history.iter().take(6) {
                    let tone = if entry.kind == "fix" {
                        p.green
                    } else if entry.kind == "action" {
                        p.accent2
                    } else {
                        p.accent
                    };
                    activity_row(
                        ui,
                        p,
                        &entry.label,
                        &entry.timestamp.format("%Y-%m-%d %H:%M").to_string(),
                        tone,
                    );
                }
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn dashboard_banner_summary(
        &self,
        ui: &mut Ui,
        p: &ThemePalette,
        health: &Health,
        scanning: bool,
        summary_counts: (u64, u64, u64),
        reclaimable: u64,
    ) {
        let total_issues = summary_counts.0 + summary_counts.1 + summary_counts.2;
        let headline = if scanning {
            "Scanning your system".to_string()
        } else if !health.scanned {
            "System ready to scan".to_string()
        } else if total_issues == 0 {
            "System protected".to_string()
        } else {
            format!("{total_issues} issue(s) need attention")
        };

        let last_scan = self
            .scan_summary
            .as_ref()
            .map(|summary| summary.finished_at.format("%H:%M").to_string())
            .unwrap_or_else(|| "Not scanned yet".to_string());
        let protected = format!("{}/{}", self.protection_on_count(), ProtectKind::ALL.len());
        let backup_label = if self.config.backup_before_fix {
            "Backups on"
        } else {
            "Backups off"
        };
        let subtitle = if scanning {
            self.scan_message.clone()
        } else {
            format!(
                "Last scan {last_scan}  |  {} reclaimable  |  {backup_label}  |  {protected} shields active",
                human_size(reclaimable)
            )
        };

        ui.label(RichText::new(headline).size(19.0).strong().color(p.text));
        ui.add_space(4.0);
        ui.label(RichText::new(subtitle).size(12.0).color(p.text_muted));
    }

    fn dashboard_banner_actions(
        &mut self,
        ui: &mut Ui,
        p: &ThemePalette,
        scanning: bool,
        summary_counts: (u64, u64, u64),
        reclaimable: u64,
    ) {
        let total_issues = summary_counts.0 + summary_counts.1 + summary_counts.2;
        ui.horizontal(|ui| {
            let (secondary_label, open_results) = if total_issues > 0 && reclaimable == 0 {
                ("Review Results", true)
            } else {
                ("Clean Now", false)
            };
            if ghost_button_themed(ui, p, secondary_label, Vec2::new(118.0, 36.0)).clicked()
                && !scanning
            {
                if open_results {
                    self.navigate(Page::Results);
                } else {
                    self.pending = Some(PendingAction::CleanJunk);
                }
            }
            let scan = accent_button_with_icon(
                ui,
                p,
                Some(Icon::Scan),
                if scanning {
                    "Scanning..."
                } else {
                    "Smart Scan"
                },
                Vec2::new(132.0, 36.0),
            );
            if scan.clicked() && !scanning {
                self.scan_modules.extend(ModuleId::ALL);
                self.start_scan();
            }
        });
    }
}
