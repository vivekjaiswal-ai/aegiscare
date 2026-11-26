//! Settings page — Looking-Glass theme selector (Dark / Normal Light / System),
//! language, automation (`AutoCleanTime` minutes), scan/backup options, and
//! working exclusions editor.

use egui::{Align, Layout, RichText, Ui, Vec2};

use crate::app::AscApp;
use crate::theme::{
    accent_button_themed, danger_button_themed, empty_line_themed, ghost_button_themed,
    glass_card_themed, page_header_themed, section_title_themed, setting_switch_themed,
    tab_button_themed, ThemeMode, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_settings(&mut self, ui: &mut Ui, p: &ThemePalette) {
        page_header_themed(
            ui,
            p,
            "Settings",
            "Appearance, preferences, automation and exclusion rules.",
        );

        // Appearance / Dual-Theme Looking-Glass Selector
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "Appearance | Theme Engine");
            ui.add_space(6.0);
            ui.label(
                RichText::new("Switch instantaneously between Dark Looking-Glass, Normal/Light Looking-Glass, or follow your OS theme.")
                    .size(11.0)
                    .color(p.text_muted),
            );
            ui.add_space(8.0);
            let current_mode = self.theme_mode();
            let mut next_mode = None;
            ui.horizontal_wrapped(|ui| {
                for mode in ThemeMode::ALL {
                    if tab_button_themed(ui, p, mode.full_label(), current_mode == mode).clicked() {
                        next_mode = Some(mode);
                    }
                }
            });
            if let Some(mode) = next_mode {
                let sys_light = crate::theme::detect_system_is_light(ui.ctx());
                self.set_theme_mode(mode, sys_light);
            }
        });

        ui.add_space(12.0);
        let languages = ["English", "German", "French", "Spanish", "Japanese"];
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "General");
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Language").size(12.0).color(p.text_muted));
                let current = self.config.language.clone();
                egui::ComboBox::from_id_salt("language")
                    .selected_text(current)
                    .show_ui(ui, |ui| {
                        for language in languages {
                            ui.selectable_value(
                                &mut self.config.language,
                                language.to_string(),
                                language,
                            );
                        }
                    });
            });
            setting_switch_themed(
                ui,
                p,
                "Start minimized",
                "Open the window minimized instead of in front.",
                &mut self.start_minimized,
            );
            setting_switch_themed(
                ui,
                p,
                "Minimize to tray when available",
                "Use the desktop tray helper's preference when a tray session is running.",
                &mut self.config.minimize_to_tray,
            );
            setting_switch_themed(
                ui,
                p,
                "Notifications",
                "Show local completion toasts inside the app.",
                &mut self.config.notify,
            );
        });

        ui.add_space(12.0);
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "Auto-care");
            ui.add_space(4.0);
            setting_switch_themed(
                ui,
                p,
                "Auto-care sweep",
                "Let a local service run a quiet sweep using the options below.",
                &mut self.config.auto_care,
            );
            setting_switch_themed(
                ui,
                p,
                "Scheduled sweep",
                "Run cleanup on a fixed interval while the service is active.",
                &mut self.config.auto_sweep,
            );
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("AutoCleanTime interval")
                        .size(12.0)
                        .color(p.text_muted),
                );
                let mut minutes = self.config.auto_clean_time.clamp(1, 1440);
                if ui
                    .add(egui::Slider::new(&mut minutes, 1..=1440).suffix(" min"))
                    .changed()
                {
                    self.config.auto_clean_time = minutes;
                }
            });
        });

        ui.add_space(12.0);
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "Scan and fix");
            ui.add_space(4.0);
            let mut deep = self.config.deep_scan;
            if setting_switch_themed(
                ui,
                p,
                "Deep scan",
                "Inspect more locations and include deeper checks.",
                &mut deep,
            ) {
                self.config.deep_scan = deep;
                self.deep_scan = deep;
            }
            let mut backup = self.config.backup_before_fix;
            if setting_switch_themed(
                ui,
                p,
                "Backup before fix",
                "Mirror changed files into the Rescue Center before removal.",
                &mut backup,
            ) {
                self.config.backup_before_fix = backup;
            }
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
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "Excluded paths");
            ui.add_space(4.0);
            let mut remove = None;
            if self.exclusions.is_empty() {
                empty_line_themed(
                    ui,
                    p,
                    "No excluded path. Findings under an excluded path are skipped by scans and fixes.",
                );
            } else {
                for (index, path) in self.exclusions.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(path).size(11.0).monospace().color(p.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if danger_button_themed(ui, p, "Remove", Vec2::new(78.0, 26.0))
                                .clicked()
                            {
                                remove = Some(index);
                            }
                        });
                    });
                }
            }
            if let Some(index) = remove {
                self.remove_exclusion(index);
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.exclusion_draft)
                        .hint_text("/path/to/exclude")
                        .desired_width(360.0),
                );
                let submitted =
                    response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
                if (ghost_button_themed(ui, p, "Add", Vec2::new(68.0, 28.0)).clicked() || submitted)
                    && self.add_exclusion(&self.exclusion_draft.clone())
                {
                    self.exclusion_draft.clear();
                }
            });
        });

        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            if accent_button_themed(ui, p, "Save settings", Vec2::new(156.0, 40.0)).clicked() {
                if let Err(error) = self.save_settings() {
                    self.notify_tone(error, p.red);
                }
            }
            if ghost_button_themed(ui, p, "Reset defaults", Vec2::new(136.0, 40.0)).clicked() {
                self.request_reset_settings();
            }
            if let Some((ok, message)) = &self.settings_status {
                ui.label(RichText::new(message).size(11.5).color(if *ok {
                    p.green
                } else {
                    p.red
                }));
            }
        });
    }
}
