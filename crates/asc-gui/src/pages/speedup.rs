//! Speed Up page — reversible Turbo Mode profile selector, RAM/Disk/Network/DNS
//! optimizers, mounted volumes + TRIM/SMART status, DNS Latency Benchmark widget,
//! and Startup Manager.

use egui::{Align, Align2, FontId, Layout, RichText, Rounding, Sense, Ui, Vec2};

use crate::app::{ActionKind, AscApp, PendingAction};
use crate::backend::{human_size, StartupItemView, TurboProfileKind};
use crate::pages::{action_card, stat_grid};
use crate::theme::{
    accent_button_themed, empty_line_themed, ghost_button_themed, glass_card_themed,
    page_header_themed, section_title_themed, small_chip_themed, tab_button_themed,
    toggle_switch_themed, translucent, truncate, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_speedup(&mut self, ui: &mut Ui, p: &ThemePalette) {
        if !self.startup_loaded {
            self.refresh_startup();
        }
        if !self.monitor_loaded {
            self.refresh_monitor_snapshot();
        }
        page_header_themed(
            ui,
            p,
            "Speed Up",
            "Reversible performance tuning, DNS latency benchmarking, storage health and startup control.",
        );

        // Reversible Turbo Mode Profile Selector
        let turbo = self.turbo;
        glass_card_themed(ui, p, |ui| {
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Reversible Turbo Mode")
                                .size(20.0)
                                .strong()
                                .color(p.text),
                        );
                        small_chip_themed(
                            ui,
                            p,
                            if turbo { "Profile Armed" } else { "Standby" },
                            if turbo { p.green } else { p.text_muted },
                        );
                    });
                    ui.label(
                        RichText::new(self.turbo_profile.description())
                            .size(11.5)
                            .color(p.text_muted),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        for profile in TurboProfileKind::ALL {
                            if tab_button_themed(
                                ui,
                                p,
                                profile.label(),
                                self.turbo_profile == profile,
                            )
                            .clicked()
                            {
                                self.turbo_profile = profile;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let mut enabled = turbo;
                        if toggle_switch_themed(ui, p, &mut enabled).changed() {
                            self.set_turbo(enabled);
                        }
                        ui.label(
                            RichText::new(if turbo {
                                "Remember Turbo profile preference"
                            } else {
                                "Arm profile for quick boost"
                            })
                            .size(11.0)
                            .color(p.text_muted),
                        );
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if accent_button_themed(ui, p, "Apply Turbo", Vec2::new(136.0, 38.0)).clicked()
                    {
                        self.pending = Some(PendingAction::ApplyTurboProfile(self.turbo_profile));
                    }
                    if ghost_button_themed(ui, p, "Restore", Vec2::new(92.0, 38.0)).clicked() {
                        self.restore_turbo_profile_action();
                    }
                });
            });
        });

        ui.add_space(14.0);
        let mut chosen = None;
        stat_grid(ui, 2, 4, 152.0, |ui, index| {
            let (title, description, action, color) = match index {
                0 => (
                    "RAM Clean",
                    "Trim working sets of safe user processes. Protected OS processes are never touched.",
                    ActionKind::CleanRam,
                    p.accent,
                ),
                1 => (
                    "Disk Optimization",
                    "Inspect mounted volumes, run SSD TRIM or HDD defragmentation safely when permitted.",
                    ActionKind::OptimizeDisk,
                    p.green,
                ),
                2 => (
                    "Internet Boost",
                    "Inspect and apply safe local TCP/sysctl tuning with automatic rollback support.",
                    ActionKind::InternetBoost,
                    p.accent2,
                ),
                _ => (
                    "DNS Flush",
                    "Clear the local resolver cache through the host OS service.",
                    ActionKind::DnsFlush,
                    p.warn,
                ),
            };
            let activated = action_card(ui, p, title, description, color, |ui| {
                accent_button_themed(ui, p, "Run", Vec2::new(82.0, 32.0)).clicked()
            });
            if activated {
                chosen = Some(action);
            }
        });
        if let Some(action) = chosen {
            self.request_action(action);
        }

        // Volumes / TRIM / SMART Status + DNS Benchmark side-by-side
        ui.add_space(14.0);
        let disks = self.monitor_snapshot.disks.clone();
        let dns_results = self.dns_benchmark.clone();
        let mut run_dns_bench = false;

        stat_grid(ui, 2, 2, 196.0, |ui, idx| {
            if idx == 0 {
                glass_card_themed(ui, p, |ui| {
                    section_title_themed(ui, p, "Storage Volumes, TRIM & SMART");
                    ui.add_space(6.0);
                    if disks.is_empty() {
                        empty_line_themed(ui, p, "No mounted volumes detected.");
                    } else {
                        for d in disks.iter().take(4) {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!("{} ({})", d.drive, d.mount_point))
                                        .size(11.5)
                                        .strong()
                                        .color(p.text),
                                );
                                small_chip_themed(
                                    ui,
                                    p,
                                    if d.is_ssd { "SSD" } else { "HDD" },
                                    p.accent,
                                );
                                if d.trim_supported {
                                    small_chip_themed(ui, p, "TRIM Ready", p.green);
                                }
                                small_chip_themed(ui, p, &d.smart_status, p.green);
                            });
                            ui.label(
                                RichText::new(format!(
                                    "{} free of {} ({:.0}% used)",
                                    human_size(d.free_bytes),
                                    human_size(d.total_bytes),
                                    d.used_percent()
                                ))
                                .size(10.0)
                                .color(p.text_muted),
                            );
                            ui.add_space(4.0);
                        }
                    }
                });
            } else {
                glass_card_themed(ui, p, |ui| {
                    ui.horizontal(|ui| {
                        section_title_themed(ui, p, "DNS Latency Benchmark");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ghost_button_themed(ui, p, "Run benchmark", Vec2::new(116.0, 26.0))
                                .clicked()
                            {
                                run_dns_bench = true;
                            }
                        });
                    });
                    ui.add_space(6.0);
                    if dns_results.is_empty() {
                        empty_line_themed(
                            ui,
                            p,
                            "Measure round-trip latency to well-known public resolvers.",
                        );
                    } else {
                        for entry in &dns_results {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{} ({})", entry.name, entry.server))
                                        .size(11.5)
                                        .color(p.text),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if let Some(ms) = entry.latency_ms {
                                        let tone = if ms < 20.0 {
                                            p.green
                                        } else if ms < 50.0 {
                                            p.accent
                                        } else {
                                            p.warn
                                        };
                                        small_chip_themed(ui, p, &format!("{ms:.1} ms"), tone);
                                    } else {
                                        small_chip_themed(ui, p, "Unreachable", p.red);
                                    }
                                });
                            });
                            ui.add_space(3.0);
                        }
                    }
                });
            }
        });
        if run_dns_bench {
            self.run_dns_benchmark();
        }

        // Startup Manager
        ui.add_space(14.0);
        glass_card_themed(ui, p, |ui| {
            ui.horizontal(|ui| {
                section_title_themed(ui, p, "Startup manager");
                ui.label(
                    RichText::new(format!("{} item(s)", self.startup.len()))
                        .size(11.0)
                        .color(p.text_muted),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost_button_themed(ui, p, "Refresh", Vec2::new(88.0, 28.0)).clicked() {
                        self.refresh_startup();
                    }
                });
            });
            ui.add_space(4.0);
            if self.startup.is_empty() {
                empty_line_themed(ui, p, "No startup entry was found on this platform.");
            } else {
                let items = self.startup.clone();
                let mut toggle = None;
                for item in &items {
                    if startup_row(ui, p, item) {
                        toggle = Some((item.id.clone(), !item.enabled));
                    }
                }
                if let Some((id, enabled)) = toggle {
                    self.set_startup(&id, enabled);
                }
            }
        });
    }
}

fn startup_row(ui: &mut Ui, p: &ThemePalette, item: &StartupItemView) -> bool {
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 44.0), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        Rounding::same(9.0),
        if response.hovered() {
            p.glass_hover
        } else {
            egui::Color32::TRANSPARENT
        },
    );
    painter.text(
        egui::pos2(rect.left() + 8.0, rect.center().y - 9.0),
        Align2::LEFT_TOP,
        truncate(&item.name, 48),
        FontId::proportional(12.0),
        p.text,
    );
    painter.text(
        egui::pos2(rect.left() + 8.0, rect.center().y + 5.0),
        Align2::LEFT_TOP,
        truncate(&format!("{} | {}", item.location, item.command), 80),
        FontId::proportional(9.5),
        p.text_muted,
    );
    let toggle_rect = egui::Rect::from_center_size(
        egui::pos2(rect.right() - 26.0, rect.center().y),
        Vec2::new(44.0, 24.0),
    );
    let toggle = ui.interact(toggle_rect, response.id.with("toggle"), Sense::click());
    let t = ui
        .ctx()
        .animate_bool_with_time(toggle.id, item.enabled, 0.14);
    painter.rect_filled(
        toggle_rect,
        Rounding::same(12.0),
        if item.enabled {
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
    response.clicked() || toggle.clicked()
}
