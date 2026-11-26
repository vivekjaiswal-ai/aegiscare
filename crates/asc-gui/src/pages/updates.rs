//! Updates page — OS/Apps, Libraries/Packages, and Drivers/Firmware tabs,
//! offline-mode indicator, dry-run command preview, and consent-gated apply.

use egui::{Align, Layout, RichText, Ui, Vec2};

use crate::app::{AscApp, PendingAction};
use crate::backend::{human_size, UpdateCategoryView};
use crate::theme::{
    accent_button_themed, empty_state_themed, ghost_button_themed, glass_card_themed,
    page_header_themed, section_title_themed, small_chip_themed, tab_button_themed,
    toggle_switch_themed, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_updates(&mut self, ui: &mut Ui, p: &ThemePalette) {
        if !self.updates_loaded {
            self.refresh_updates();
        }
        page_header_themed(
            ui,
            p,
            "Updates",
            "Inspect OS apps, developer libraries, and drivers/firmware with dry-run previews and consent-gated apply.",
        );

        let check = self.update_check.clone();
        glass_card_themed(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                for cat in UpdateCategoryView::ALL {
                    let count = check.items.iter().filter(|u| u.category == cat).count();
                    let label = format!("{} ({count})", cat.label());
                    if tab_button_themed(ui, p, &label, self.updates_tab == cat).clicked() {
                        self.updates_tab = cat;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if accent_button_themed(ui, p, "Check updates", Vec2::new(130.0, 34.0))
                        .clicked()
                    {
                        self.refresh_updates();
                    }
                });
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let mut offline = self.updates_offline;
                if toggle_switch_themed(ui, p, &mut offline).changed() {
                    self.updates_offline = offline;
                    self.refresh_updates();
                }
                ui.label(RichText::new("Offline mode").size(12.0).color(p.text));
                small_chip_themed(
                    ui,
                    p,
                    if self.updates_offline {
                        "Offline | Local Inventory"
                    } else {
                        "Provider Check"
                    },
                    if self.updates_offline {
                        p.accent
                    } else {
                        p.green
                    },
                );
                if !check.note.is_empty() {
                    ui.label(RichText::new(&check.note).size(10.5).color(p.text_muted));
                }
            });
        });

        ui.add_space(12.0);
        let visible: Vec<_> = check
            .items
            .iter()
            .filter(|item| item.category == self.updates_tab)
            .cloned()
            .collect();

        if visible.is_empty() {
            let mut recheck = false;
            glass_card_themed(ui, p, |ui| {
                empty_state_themed(
                    ui,
                    p,
                    "Everything is up to date",
                    "No pending updates were reported in this category.",
                    "Re-check updates",
                    || recheck = true,
                );
            });
            if recheck {
                self.refresh_updates();
            }
            return;
        }

        let mut dry_run_id: Option<String> = None;
        let mut apply_item: Option<(String, String, String)> = None;

        for item in &visible {
            glass_card_themed(ui, p, |ui| {
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&item.name).size(14.0).strong().color(p.text));
                            small_chip_themed(ui, p, &item.provider, p.accent2);
                            if item.requires_reboot {
                                small_chip_themed(ui, p, "Reboot required", p.warn);
                            }
                            if let Some(sz) = item.size_bytes {
                                small_chip_themed(ui, p, &human_size(sz), p.text_muted);
                            }
                        });
                        ui.label(
                            RichText::new(format!(
                                "{}  ->  {}",
                                item.current_version, item.available_version
                            ))
                            .size(11.5)
                            .monospace()
                            .color(p.accent),
                        );
                        ui.add_space(4.0);
                        egui::Frame::none()
                            .fill(p.surface_code)
                            .stroke(egui::Stroke::new(1.0_f32, p.glass_border))
                            .rounding(egui::Rounding::same(8.0))
                            .inner_margin(egui::Margin::symmetric(10.0, 5.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!("$ {}", item.command_preview))
                                        .size(10.5)
                                        .monospace()
                                        .color(p.text_muted),
                                );
                            });
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if accent_button_themed(ui, p, "Apply", Vec2::new(82.0, 32.0)).clicked() {
                            apply_item = Some((
                                item.id.clone(),
                                item.name.clone(),
                                item.command_preview.clone(),
                            ));
                        }
                        if ghost_button_themed(ui, p, "Dry-run", Vec2::new(82.0, 32.0)).clicked() {
                            dry_run_id = Some(item.id.clone());
                        }
                    });
                });
            });
            ui.add_space(8.0);
        }

        if let Some(id) = dry_run_id {
            self.apply_update_action(&id, true);
        }
        if let Some((id, name, command)) = apply_item {
            self.pending = Some(PendingAction::ApplyUpdate { id, name, command });
        }

        ui.add_space(6.0);
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "Safety & Verification");
            ui.label(
                RichText::new(
                    "Updates are never applied silently. Each provider command is previewed above and requires explicit confirmation.",
                )
                .size(10.5)
                .color(p.text_muted),
            );
        });
    }
}
