//! About page — adaptive animated Aegis Shield logo, product metadata,
//! and full component architecture table.

use egui::{RichText, Ui};

use crate::app::AscApp;
use crate::theme::{
    self, glass_card_themed, logo_themed, page_header_themed, section_title_themed,
    small_chip_themed, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_about(&mut self, ui: &mut Ui, p: &ThemePalette) {
        page_header_themed(
            ui,
            p,
            "About",
            "AegisCare is an original, open-source system-care suite.",
        );
        let shimmer = self.animation_time as f32;
        glass_card_themed(ui, p, |ui| {
            ui.horizontal_top(|ui| {
                logo_themed(ui, 94.0, p, shimmer);
                ui.add_space(16.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!("{} {}", theme::APP_NAME, theme::VERSION))
                            .size(30.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.label(RichText::new(theme::TAGLINE).size(15.0).color(p.accent));
                    ui.label(
                        RichText::new(theme::DESCRIPTOR)
                            .size(12.0)
                            .color(p.text_muted),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        small_chip_themed(ui, p, "MIT licence", p.green);
                        small_chip_themed(ui, p, "Looking-Glass Dark + Light", p.accent);
                        small_chip_themed(ui, p, "Open source", p.accent2);
                        small_chip_themed(ui, p, "No telemetry", p.warn);
                    });
                });
            });
            ui.add_space(12.0);
            ui.label(
                RichText::new(
                    "AegisCare is a clean-room, open-source system-care suite built in pure Rust. It ships zero third-party marketing copy, requires no account or licence key, and keeps all scans, vaults, and optimization actions transparent and reversible.",
                )
                .size(12.0)
                .color(p.text_muted),
            );
        });

        ui.add_space(12.0);
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "Components");
            ui.add_space(4.0);
            let engine = env!("CARGO_PKG_VERSION");
            let components = [
                (
                    "asc-gui",
                    theme::VERSION,
                    "Looking-Glass dual-theme desktop shell (12 pages)",
                ),
                (
                    "asc-app",
                    engine,
                    "Unified composition root, RescueManager & SafetyPolicy",
                ),
                (
                    "asc-core",
                    engine,
                    "Model, paths, config, INI, IPC & localization",
                ),
                (
                    "asc-scan",
                    engine,
                    "Concurrent security, privacy & health scanners",
                ),
                (
                    "asc-clean",
                    engine,
                    "Junk, developer/package caches & Custom Clean",
                ),
                (
                    "asc-process",
                    engine,
                    "Process Smart Manager, tree & protected denylists",
                ),
                (
                    "asc-monitor",
                    engine,
                    "Per-core CPU, thermals, SMART & NIC telemetry",
                ),
                (
                    "asc-optimize",
                    engine,
                    "Cross-platform RAM, disk/TRIM, DNS & Turbo profiles",
                ),
                (
                    "asc-vault",
                    engine,
                    "Encrypted Safe Folder & Quarantine Vault",
                ),
                (
                    "asc-updater",
                    engine,
                    "OS, library & driver/firmware update providers",
                ),
                (
                    "asc-surfing",
                    engine,
                    "Local reversible hosts-based surfing protection",
                ),
                (
                    "asc-startup",
                    engine,
                    "Cross-platform startup inventory & manager",
                ),
                ("asc-privacy", engine, "Browser traces & privacy sweep"),
                (
                    "asc-tray",
                    engine,
                    "Cross-platform notification-area companion",
                ),
            ];
            for (name, version, role) in components {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{name:<16}"))
                            .size(11.5)
                            .monospace()
                            .color(p.text),
                    );
                    ui.label(
                        RichText::new(format!("{version:<8}"))
                            .size(10.5)
                            .monospace()
                            .color(p.accent),
                    );
                    ui.label(RichText::new(role).size(10.5).color(p.text_muted));
                });
            }
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "Licence: MIT. Distribution: source and self-built packages. No telemetry and no analytics.",
                )
                .size(10.5)
                .color(p.text_muted),
            );
        });
    }
}
