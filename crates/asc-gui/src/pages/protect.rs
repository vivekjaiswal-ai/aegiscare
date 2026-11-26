//! Protect page — local privacy switches, OS Security Posture checks,
//! Surfing Protection (hosts blocklist), Quarantine Vault, and Safe Folder Vault.

use std::path::PathBuf;

use asc_core::model::Category;
use egui::{Align, Align2, FontId, Layout, RichText, Rounding, Sense, Ui, Vec2};

use crate::app::{AscApp, Page, ProtectKind, ResultTab};
use crate::backend::human_size;
use crate::theme::{
    accent_button_themed, danger_button_themed, empty_line_themed, ghost_button_themed,
    glass_card_themed, page_header_themed, paint_icon, section_title_themed, small_chip_themed,
    status_dot, toggle_switch_themed, translucent, Icon, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_protect(&mut self, ui: &mut Ui, p: &ThemePalette) {
        if !self.protect_loaded {
            self.refresh_protect_views();
        }
        page_header_themed(
            ui,
            p,
            "Protect",
            "Local security posture, Surfing Protection, Quarantine Vault and Encrypted Safe Folder.",
        );

        let on = self.protection_on_count();
        let total = ProtectKind::ALL.len();
        glass_card_themed(ui, p, |ui| {
            let stacked = ui.available_width() < 720.0;
            let draw_copy = |ui: &mut Ui| {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(52.0), Sense::hover());
                    let tone = if on == total { p.green } else { p.accent };
                    ui.painter()
                        .circle_filled(rect.center(), 24.0, p.pill_fill(tone));
                    paint_icon(ui.painter(), Icon::Protect, rect.center(), 28.0, tone);
                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(format!("{on} of {total} protections active"))
                                .size(20.0)
                                .strong()
                                .color(p.text),
                        );
                        ui.label(
                            RichText::new(
                                "Privacy Shield, Browser Protect, DNS Protect and Real-time checks are 100% local.",
                            )
                            .size(11.5)
                            .color(p.text_muted),
                        );
                    });
                });
            };
            if stacked {
                draw_copy(ui);
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if accent_button_themed(ui, p, "Run spyware scan", Vec2::new(168.0, 38.0))
                        .clicked()
                    {
                        self.start_security_scan();
                    }
                    if ghost_button_themed(ui, p, "Privacy scan", Vec2::new(120.0, 38.0)).clicked()
                    {
                        self.start_privacy_scan();
                    }
                });
            } else {
                ui.horizontal_top(|ui| {
                    draw_copy(ui);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if accent_button_themed(ui, p, "Run spyware scan", Vec2::new(168.0, 38.0))
                            .clicked()
                        {
                            self.start_security_scan();
                        }
                        if ghost_button_themed(ui, p, "Privacy scan", Vec2::new(120.0, 38.0))
                            .clicked()
                        {
                            self.start_privacy_scan();
                        }
                    });
                });
            }
        });

        ui.add_space(12.0);
        let mut changes = Vec::new();
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "Local Protection Switches");
            ui.add_space(4.0);
            for kind in ProtectKind::ALL {
                let mut enabled = self.protect_value(kind);
                if protect_row(ui, p, kind, &mut enabled) {
                    changes.push((kind, enabled));
                }
            }
        });
        for (kind, enabled) in changes {
            if let Err(error) = self.set_protect(kind, enabled) {
                self.notify_tone(error, p.red);
            }
        }

        // Native OS Security Posture + Surfing Protection
        ui.add_space(12.0);
        let posture = self.security_posture.clone();
        glass_card_themed(ui, p, |ui| {
            ui.horizontal(|ui| {
                section_title_themed(ui, p, "OS Security Posture");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost_button_themed(ui, p, "Refresh", Vec2::new(82.0, 26.0)).clicked() {
                        self.refresh_protect_views();
                    }
                });
            });
            ui.add_space(6.0);
            if posture.is_empty() {
                empty_line_themed(
                    ui,
                    p,
                    "Run a security scan to inspect host security posture.",
                );
            } else {
                for item in &posture {
                    ui.horizontal_wrapped(|ui| {
                        status_dot(ui, if item.passed { p.green } else { p.warn });
                        ui.label(RichText::new(&item.name).size(12.0).strong().color(p.text));
                        small_chip_themed(
                            ui,
                            p,
                            &item.status,
                            if item.passed { p.green } else { p.warn },
                        );
                        ui.label(RichText::new(&item.detail).size(10.5).color(p.text_muted));
                    });
                    ui.add_space(3.0);
                }
            }
        });

        // Surfing Protection (asc-surfing)
        ui.add_space(12.0);
        let surfing = self.surfing_status.clone();
        let mut toggle_surfing = None;
        glass_card_themed(ui, p, |ui| {
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        section_title_themed(ui, p, "Surfing Protection");
                        small_chip_themed(
                            ui,
                            p,
                            if surfing.enabled {
                                "Active"
                            } else {
                                "Disabled"
                            },
                            if surfing.enabled {
                                p.green
                            } else {
                                p.text_muted
                            },
                        );
                        if surfing.blocked_domains > 0 {
                            small_chip_themed(
                                ui,
                                p,
                                &format!(
                                    "{} active rule{}",
                                    surfing.blocked_domains,
                                    if surfing.blocked_domains == 1 {
                                        ""
                                    } else {
                                        "s"
                                    }
                                ),
                                p.accent,
                            );
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&surfing.detail)
                            .size(11.0)
                            .color(p.text_muted),
                    );
                    ui.label(
                        RichText::new(format!("Config / Rules: {}", surfing.hosts_path))
                            .size(10.0)
                            .monospace()
                            .color(p.text_muted),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let mut val = surfing.enabled;
                    if toggle_switch_themed(ui, p, &mut val).changed() {
                        toggle_surfing = Some(val);
                    }
                });
            });
        });
        if let Some(enabled) = toggle_surfing {
            self.set_surfing_enabled(enabled);
        }

        // Quarantine Vault (asc-vault)
        ui.add_space(12.0);
        let quarantine = self.quarantine_entries.clone();
        let mut q_restore = None;
        let mut q_purge = None;
        glass_card_themed(ui, p, |ui| {
            ui.horizontal(|ui| {
                section_title_themed(ui, p, "Quarantine Vault");
                small_chip_themed(
                    ui,
                    p,
                    &format!("{} isolated", quarantine.len()),
                    if quarantine.is_empty() {
                        p.green
                    } else {
                        p.warn
                    },
                );
            });
            ui.add_space(6.0);
            if quarantine.is_empty() {
                empty_line_themed(ui, p, "No quarantined threats. Isolated files appear here.");
            } else {
                for entry in &quarantine {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(&entry.original_path)
                                    .size(11.5)
                                    .strong()
                                    .monospace()
                                    .color(p.text),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} | {} | {}",
                                    entry.reason,
                                    human_size(entry.size_bytes),
                                    entry.sha256.chars().take(12).collect::<String>()
                                ))
                                .size(10.0)
                                .color(p.text_muted),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if danger_button_themed(ui, p, "Purge", Vec2::new(68.0, 26.0)).clicked()
                            {
                                q_purge = Some(entry.id.clone());
                            }
                            if ghost_button_themed(ui, p, "Restore", Vec2::new(76.0, 26.0))
                                .clicked()
                            {
                                q_restore = Some(entry.id.clone());
                            }
                        });
                    });
                    ui.add_space(4.0);
                }
            }
        });
        if let Some(id) = q_restore {
            self.restore_quarantine(&id);
        }
        if let Some(id) = q_purge {
            self.purge_quarantine(&id);
        }

        // Encrypted Safe Folder Vault (asc-vault)
        ui.add_space(12.0);
        let vault = self.vault_status.clone();
        let mut do_init = false;
        let mut do_unlock = false;
        let mut do_lock = false;
        let mut do_add: Option<PathBuf> = None;
        let mut do_extract: Option<String> = None;

        glass_card_themed(ui, p, |ui| {
            ui.horizontal(|ui| {
                section_title_themed(ui, p, "Safe Folder Vault (Encrypted)");
                small_chip_themed(
                    ui,
                    p,
                    if !vault.initialized {
                        "Not initialized"
                    } else if vault.unlocked {
                        "Unlocked"
                    } else {
                        "Locked"
                    },
                    if vault.unlocked { p.green } else { p.accent2 },
                );
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Vault location: {}", vault.vault_path))
                    .size(10.0)
                    .monospace()
                    .color(p.text_muted),
            );
            ui.add_space(8.0);

            if !vault.unlocked {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.vault_passphrase)
                            .password(true)
                            .hint_text("Vault passphrase")
                            .desired_width(240.0),
                    );
                    if !vault.initialized {
                        if accent_button_themed(ui, p, "Initialize Vault", Vec2::new(136.0, 32.0))
                            .clicked()
                        {
                            do_init = true;
                        }
                    } else if accent_button_themed(ui, p, "Unlock Vault", Vec2::new(124.0, 32.0))
                        .clicked()
                    {
                        do_unlock = true;
                    }
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.vault_file_draft)
                            .hint_text("/path/to/sensitive-file")
                            .desired_width(300.0),
                    );
                    if accent_button_themed(ui, p, "Add file", Vec2::new(92.0, 30.0)).clicked()
                        && !self.vault_file_draft.trim().is_empty()
                    {
                        do_add = Some(PathBuf::from(self.vault_file_draft.trim()));
                        self.vault_file_draft.clear();
                    }
                    if ghost_button_themed(ui, p, "Lock Vault", Vec2::new(100.0, 30.0)).clicked() {
                        do_lock = true;
                    }
                });
                ui.add_space(8.0);
                if vault.items.is_empty() {
                    empty_line_themed(
                        ui,
                        p,
                        "Vault is empty. Add sensitive files to encrypt them.",
                    );
                } else {
                    for item in &vault.items {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&item.name).size(11.5).strong().color(p.text));
                            ui.label(
                                RichText::new(human_size(item.size_bytes))
                                    .size(10.5)
                                    .color(p.text_muted),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ghost_button_themed(ui, p, "Extract", Vec2::new(76.0, 24.0))
                                    .clicked()
                                {
                                    do_extract = Some(item.id.clone());
                                }
                            });
                        });
                        ui.add_space(3.0);
                    }
                }
            }
        });

        if do_init {
            let pass = std::mem::take(&mut self.vault_passphrase);
            self.vault_init_action(&pass);
        } else if do_unlock {
            let pass = std::mem::take(&mut self.vault_passphrase);
            self.vault_unlock_action(&pass);
        } else if do_lock {
            self.vault_lock_action();
        }
        if let Some(path) = do_add {
            self.vault_add_file_action(&path);
        }
        if let Some(id) = do_extract {
            let dest = self.paths.user_profile.join("AegisVaultExtracted");
            self.vault_extract_action(&id, &dest);
        }

        // Security findings link
        ui.add_space(12.0);
        let security = self
            .scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .results
                    .iter()
                    .filter(|result| result.module.category() == Category::Security)
                    .map(|result| result.problems)
                    .sum::<u64>()
            })
            .unwrap_or(0);
        glass_card_themed(ui, p, |ui| {
            ui.horizontal(|ui| {
                section_title_themed(ui, p, "Security findings");
                ui.label(
                    RichText::new(if security == 0 {
                        "None from the last scan".to_string()
                    } else {
                        format!("{security} from the last scan")
                    })
                    .size(11.5)
                    .color(if security == 0 { p.green } else { p.warn }),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost_button_themed(ui, p, "Open security results", Vec2::new(168.0, 30.0))
                        .clicked()
                    {
                        self.result_tab = ResultTab::Security;
                        self.navigate(Page::Results);
                    }
                });
            });
        });
    }
}

fn protect_row(ui: &mut Ui, p: &ThemePalette, kind: ProtectKind, enabled: &mut bool) -> bool {
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 56.0), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(11.0),
        if response.hovered() {
            p.glass_hover
        } else {
            egui::Color32::TRANSPARENT
        },
    );
    let color = match kind {
        ProtectKind::PrivacyShield => p.accent2,
        ProtectKind::Browser => p.accent,
        ProtectKind::Dns => p.green,
        ProtectKind::Realtime => p.warn,
    };
    painter.circle_filled(
        egui::pos2(rect.left() + 18.0, rect.center().y),
        14.0,
        translucent(color, 0.16),
    );
    painter.circle_filled(egui::pos2(rect.left() + 18.0, rect.center().y), 6.0, color);
    painter.text(
        egui::pos2(rect.left() + 40.0, rect.center().y - 10.0),
        Align2::LEFT_TOP,
        crate::app::kind_label(kind),
        FontId::proportional(12.5),
        p.text,
    );
    let description = match kind {
        ProtectKind::PrivacyShield => "Keep browser-trace scanning on for privacy sweeps.",
        ProtectKind::Browser => "Include browser caches and traces in privacy scans.",
        ProtectKind::Dns => "Prefer protective DNS settings when available.",
        ProtectKind::Realtime => "Run local real-time checks while the app is open.",
    };
    painter.text(
        egui::pos2(rect.left() + 40.0, rect.center().y + 5.0),
        Align2::LEFT_TOP,
        description,
        FontId::proportional(9.5),
        p.text_muted,
    );
    let toggle_rect = egui::Rect::from_center_size(
        egui::pos2(rect.right() - 26.0, rect.center().y),
        Vec2::new(44.0, 24.0),
    );
    let toggle = ui.interact(toggle_rect, response.id.with("toggle"), Sense::click());
    let t = ui.ctx().animate_bool_with_time(toggle.id, *enabled, 0.14);
    painter.rect_filled(
        toggle_rect,
        Rounding::same(12.0),
        if *enabled {
            translucent(p.accent, 0.88)
        } else {
            p.toggle_off
        },
    );
    let x = toggle_rect.left() + 12.0 + t * (toggle_rect.width() - 24.0);
    painter.circle_filled(
        egui::pos2(x, toggle_rect.center().y),
        9.0,
        egui::Color32::WHITE,
    );
    if toggle.clicked() {
        *enabled = !*enabled;
        return true;
    }
    false
}
