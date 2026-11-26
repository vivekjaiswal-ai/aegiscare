//! Rescue Center page — unified backups list, restore/delete confirmation,
//! and working empty-state CTA.

use egui::{Align, Layout, RichText, Sense, Ui, Vec2};

use crate::app::{AscApp, Page};
use crate::backend::human_size;
use crate::theme::{
    danger_button_themed, empty_state_themed, ghost_button_themed, glass_card_themed,
    page_header_themed, paint_icon, small_chip_themed, Icon, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_rescue(&mut self, ui: &mut Ui, p: &ThemePalette) {
        if !self.rescue_loaded {
            self.refresh_rescue();
        }
        page_header_themed(
            ui,
            p,
            "Rescue Center",
            "Backups created before fixes, registry edits, startup changes, hosts updates and quarantine.",
        );
        let backups = self.rescue.clone();
        let total_bytes: u64 = backups.iter().map(|backup| backup.bytes).sum();
        glass_card_themed(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Stored backups")
                            .size(11.0)
                            .color(p.text_muted),
                    );
                    ui.label(
                        RichText::new(format!("{} | {}", backups.len(), human_size(total_bytes)))
                            .size(24.0)
                            .strong()
                            .color(p.text),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost_button_themed(ui, p, "Refresh", Vec2::new(88.0, 30.0)).clicked() {
                        self.refresh_rescue();
                    }
                });
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Backup folder: {}",
                    self.paths.backup_dir().display()
                ))
                .size(10.5)
                .monospace()
                .color(p.text_muted),
            );
        });

        ui.add_space(12.0);
        if backups.is_empty() {
            let mut open_settings = false;
            glass_card_themed(ui, p, |ui| {
                empty_state_themed(
                    ui,
                    p,
                    "No backups stored yet",
                    "Enable backups in Settings and run a clean or fix to populate Rescue Center.",
                    "Open Settings",
                    || open_settings = true,
                );
            });
            if open_settings {
                self.navigate(Page::Settings);
            }
            return;
        }

        let mut restore = None;
        let mut delete = None;
        for backup in &backups {
            glass_card_themed(ui, p, |ui| {
                ui.horizontal_top(|ui| {
                    let tone = if backup.restorable {
                        p.green
                    } else {
                        p.text_muted
                    };
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                    ui.painter()
                        .circle_filled(rect.center(), 17.0, p.pill_fill(tone));
                    paint_icon(ui.painter(), Icon::Archive, rect.center(), 18.0, tone);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(&backup.label)
                                    .size(13.5)
                                    .strong()
                                    .color(p.text),
                            );
                            if backup.restorable {
                                small_chip_themed(ui, p, "Restorable", p.green);
                            } else {
                                small_chip_themed(ui, p, "Archive only", p.text_muted);
                            }
                        });
                        ui.label(
                            RichText::new(format!(
                                "{} | {} item(s) | {}",
                                backup
                                    .created_at
                                    .map(|date| date.format("%Y-%m-%d %H:%M").to_string())
                                    .unwrap_or_else(|| "unknown date".into()),
                                backup.items,
                                human_size(backup.bytes),
                            ))
                            .size(10.5)
                            .color(p.text_muted),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if danger_button_themed(ui, p, "Delete", Vec2::new(78.0, 30.0)).clicked() {
                            delete = Some(backup.id.clone());
                        }
                        if backup.restorable
                            && ghost_button_themed(ui, p, "Restore", Vec2::new(86.0, 30.0))
                                .clicked()
                        {
                            restore = Some(backup.id.clone());
                        }
                    });
                });
            });
            ui.add_space(6.0);
        }
        if let Some(id) = restore {
            self.request_restore(&id);
        }
        if let Some(id) = delete {
            self.request_delete_backup(&id);
        }
    }
}
