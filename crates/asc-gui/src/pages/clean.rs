//! Clean page — Junk (with developer/package/server categories), Leftovers,
//! Browser traces, Large files, Duplicates, and interactive Custom Clean folder
//! picker + min-size/age sliders.

use std::path::PathBuf;

use asc_core::model::ModuleId;
use egui::{Align, Layout, RichText, Ui, Vec2};

use crate::app::{AscApp, CleanTab};
use crate::backend::{human_size, KeepPolicy};
use crate::pages::{file_row, module_summary_row};
use crate::theme::{
    accent_button_themed, danger_button_themed, empty_line_themed, ghost_button_themed,
    glass_card_themed, indeterminate_progress_bar, page_header_themed, section_title_themed,
    small_chip_themed, tab_button_themed, toggle_switch_themed, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_clean(&mut self, ui: &mut Ui, p: &ThemePalette) {
        page_header_themed(
            ui,
            p,
            "Clean",
            "Junk, developer/package caches, leftovers, browser traces, large files and duplicates.",
        );
        let mut tab = None;
        ui.horizontal_wrapped(|ui| {
            for clean_tab in CleanTab::ALL {
                let (items, _) = self.clean_tab_counts(clean_tab);
                let label = if items > 0 {
                    format!("{} {items}", clean_tab.label())
                } else {
                    clean_tab.label().to_string()
                };
                if tab_button_themed(ui, p, &label, self.clean_tab == clean_tab).clicked() {
                    tab = Some(clean_tab);
                }
            }
        });
        if let Some(tab) = tab {
            self.set_clean_tab(tab);
        }
        ui.add_space(10.0);

        let (items, bytes) = self.clean_tab_counts(self.clean_tab);
        let custom_bytes = self
            .custom_plan_for_tab(self.clean_tab)
            .map(|plan| plan.total_reclaimable)
            .unwrap_or(0);
        let reclaimable = if matches!(self.clean_tab, CleanTab::Large | CleanTab::Duplicates) {
            custom_bytes
        } else {
            bytes
        };

        glass_card_themed(ui, p, |ui| {
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Reclaimable").size(11.0).color(p.text_muted));
                    ui.label(
                        RichText::new(human_size(reclaimable))
                            .size(30.0)
                            .strong()
                            .color(p.accent),
                    );
                    ui.label(
                        RichText::new(
                            if matches!(self.clean_tab, CleanTab::Large | CleanTab::Duplicates) {
                                "From the read-only Custom Clean plan".to_string()
                            } else {
                                format!("{items} item(s) reported by the last scan")
                            },
                        )
                        .size(11.0)
                        .color(p.text_muted),
                    );
                });
                ui.add_space(20.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    match self.clean_tab {
                        CleanTab::Large | CleanTab::Duplicates => {
                            if self.custom_scanning {
                                ui.label(RichText::new("Scanning...").size(12.0).color(p.accent));
                            } else {
                                if accent_button_themed(
                                    ui,
                                    p,
                                    "Scan folders",
                                    Vec2::new(140.0, 38.0),
                                )
                                .clicked()
                                {
                                    self.start_custom_scan();
                                }
                                if self.custom_plan.is_some()
                                    && ghost_button_themed(
                                        ui,
                                        p,
                                        "Clean plan",
                                        Vec2::new(118.0, 38.0),
                                    )
                                    .clicked()
                                {
                                    self.request_apply_custom();
                                }
                            }
                        }
                        _ => {
                            if (items > 0 || bytes > 0 || self.clean_tab == CleanTab::Junk)
                                && accent_button_themed(ui, p, "Clean now", Vec2::new(136.0, 38.0))
                                    .clicked()
                            {
                                if self.clean_tab == CleanTab::Junk {
                                    self.request_clean_junk();
                                } else {
                                    self.request_clean_tab();
                                }
                            }
                            if ghost_button_themed(ui, p, "Scan this", Vec2::new(110.0, 38.0))
                                .clicked()
                            {
                                self.start_clean_scan();
                            }
                        }
                    }
                });
            });
            if self.custom_scanning {
                ui.add_space(8.0);
                indeterminate_progress_bar(
                    ui,
                    p,
                    6.0,
                    self.animation_time as f32,
                    Some("Walking selected folders safely (read-only)..."),
                );
            }
        });

        ui.add_space(12.0);
        match self.clean_tab {
            CleanTab::Junk => {
                glass_card_themed(ui, p, |ui| {
                    section_title_themed(ui, p, "Junk & Cache Categories");
                    ui.add_space(6.0);
                    let categories = self.junk_categories.clone();
                    for cat in &categories {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(&cat.label).size(12.5).strong().color(p.text),
                                );
                                ui.label(
                                    RichText::new(&cat.description)
                                        .size(10.5)
                                        .color(p.text_muted),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                small_chip_themed(
                                    ui,
                                    p,
                                    &human_size(cat.bytes),
                                    if cat.bytes > 0 {
                                        p.accent
                                    } else {
                                        p.text_muted
                                    },
                                );
                                ui.label(
                                    RichText::new(format!("{} item(s)", cat.items))
                                        .size(10.5)
                                        .color(p.text_muted),
                                );
                            });
                        });
                        ui.add_space(4.0);
                    }
                    ui.add_space(6.0);
                    module_summary_row(ui, p, ModuleId::JunkFilesClean, items, bytes);
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Backups are created before removal when enabled in Settings.",
                        )
                        .size(10.5)
                        .color(p.text_muted),
                    );
                });
            }
            CleanTab::Leftovers | CleanTab::Browser => {
                glass_card_themed(ui, p, |ui| {
                    section_title_themed(ui, p, self.clean_tab.label());
                    ui.add_space(4.0);
                    let modules: &[ModuleId] = match self.clean_tab {
                        CleanTab::Leftovers => &[
                            ModuleId::RegistryFix,
                            ModuleId::RegistryDefrag,
                            ModuleId::ShortcutFix,
                        ],
                        CleanTab::Browser => &[
                            ModuleId::PrivacySweep,
                            ModuleId::BrowserClean,
                            ModuleId::PluginClean,
                        ],
                        _ => &[],
                    };
                    for id in modules {
                        let (count, size) = self
                            .scan_summary
                            .as_ref()
                            .and_then(|summary| {
                                summary.results.iter().find(|result| result.module == *id)
                            })
                            .map(|result| (result.problems, result.bytes))
                            .unwrap_or((0, 0));
                        module_summary_row(ui, p, *id, count, size);
                    }
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(
                            "Backups are created before removal when enabled in Settings.",
                        )
                        .size(10.5)
                        .color(p.text_muted),
                    );
                });
            }
            CleanTab::Large => {
                glass_card_themed(ui, p, |ui| {
                    section_title_themed(ui, p, "Large files");
                    ui.label(
                        RichText::new(format!(
                            "Files at least {} (min age {} day(s)) in the selected folders.",
                            human_size(self.custom_options.min_large_bytes),
                            self.custom_options.min_age_days
                        ))
                        .size(11.5)
                        .color(p.text_muted),
                    );
                    ui.add_space(6.0);
                    if let Some(plan) = &self.custom_plan {
                        if plan.large.is_empty() {
                            empty_line_themed(ui, p, "No large file matched the threshold.");
                        } else {
                            for file in plan.large.iter().take(100) {
                                file_row(ui, p, &file.path.to_string_lossy(), file.size);
                            }
                        }
                    } else if !self.custom_scanning {
                        empty_line_themed(
                            ui,
                            p,
                            "Run a folder scan to list large files. Nothing is deleted until you confirm.",
                        );
                    }
                });
            }
            CleanTab::Duplicates => {
                glass_card_themed(ui, p, |ui| {
                    section_title_themed(ui, p, "Duplicate files");
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Keep:").size(12.0).color(p.text_muted));
                        for policy in [
                            KeepPolicy::KeepFirst,
                            KeepPolicy::KeepOldest,
                            KeepPolicy::KeepNewest,
                        ] {
                            if tab_button_themed(ui, p, policy.label(), self.keep_policy == policy)
                                .clicked()
                            {
                                self.keep_policy = policy;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    if let Some(plan) = &self.custom_plan {
                        if plan.duplicates.is_empty() {
                            empty_line_themed(
                                ui,
                                p,
                                "No duplicate group matched the minimum size.",
                            );
                        } else {
                            let wasted: u64 = plan
                                .duplicates
                                .iter()
                                .map(|group| {
                                    (group.files.len().saturating_sub(1) as u64)
                                        .saturating_mul(group.size)
                                })
                                .sum();
                            ui.label(
                                RichText::new(format!(
                                    "{} group(s), {} duplicate file(s), {} reclaimable.",
                                    plan.duplicates.len(),
                                    plan.duplicate_file_count(),
                                    human_size(wasted)
                                ))
                                .size(11.5)
                                .color(p.text_muted),
                            );
                            for group in plan.duplicates.iter().take(50) {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!(
                                        "{} | {} file(s) | {} each | keep {}",
                                        group.hash.chars().take(12).collect::<String>(),
                                        group.files.len(),
                                        human_size(group.size),
                                        self.keep_policy.label()
                                    ))
                                    .size(11.5)
                                    .color(p.text),
                                );
                                for file in group.files.iter().take(6) {
                                    ui.label(
                                        RichText::new(format!("   {}", file.path.display()))
                                            .size(10.5)
                                            .color(p.text_muted),
                                    );
                                }
                                if group.files.len() > 6 {
                                    ui.label(
                                        RichText::new(format!(
                                            "   ... {} more",
                                            group.files.len() - 6
                                        ))
                                        .size(10.5)
                                        .color(p.text_muted),
                                    );
                                }
                            }
                        }
                    } else if !self.custom_scanning {
                        empty_line_themed(
                            ui,
                            p,
                            "Run a folder scan to group identical files. The keep policy is applied only after confirmation.",
                        );
                    }
                });
            }
        }

        // Interactive Custom Clean folder picker + min-size / min-age sliders
        if matches!(self.clean_tab, CleanTab::Large | CleanTab::Duplicates) {
            ui.add_space(12.0);
            glass_card_themed(ui, p, |ui| {
                section_title_themed(ui, p, "Custom Clean Scope & Thresholds");
                ui.add_space(6.0);

                // Min-size slider (MB) & Min-age slider (days)
                ui.horizontal_wrapped(|ui| {
                    let mut min_large_mb = ((self.custom_options.min_large_bytes / (1024 * 1024))
                        as u32)
                        .clamp(1, 2048);
                    ui.label(
                        RichText::new("Min large file:")
                            .size(11.5)
                            .color(p.text_muted),
                    );
                    if ui
                        .add(egui::Slider::new(&mut min_large_mb, 1..=2048).suffix(" MB"))
                        .changed()
                    {
                        self.custom_options.min_large_bytes = u64::from(min_large_mb) * 1024 * 1024;
                    }
                    ui.add_space(12.0);
                    ui.label(RichText::new("Min age:").size(11.5).color(p.text_muted));
                    ui.add(
                        egui::Slider::new(&mut self.custom_options.min_age_days, 0..=365)
                            .suffix(" days"),
                    );
                    ui.add_space(12.0);
                    let mut hidden = self.custom_options.include_hidden;
                    if toggle_switch_themed(ui, p, &mut hidden).changed() {
                        self.custom_options.include_hidden = hidden;
                    }
                    ui.label(
                        RichText::new("Include hidden")
                            .size(11.5)
                            .color(p.text_muted),
                    );
                });

                ui.add_space(10.0);
                ui.label(
                    RichText::new("Folders to scan")
                        .size(12.0)
                        .strong()
                        .color(p.text),
                );
                ui.add_space(4.0);

                // Quick folder presets
                let home = self.paths.user_profile.clone();
                let temp = self.paths.temp_dir.clone();
                let downloads = home.join("Downloads");
                ui.horizontal_wrapped(|ui| {
                    for (label, path) in [
                        ("+ Home", home),
                        ("+ Downloads", downloads),
                        ("+ Temp", temp),
                    ] {
                        if ghost_button_themed(ui, p, label, Vec2::new(104.0, 26.0)).clicked()
                            && !self.custom_options.roots.contains(&path)
                        {
                            self.custom_options.roots.push(path);
                        }
                    }
                });

                ui.add_space(6.0);
                let mut remove_idx = None;
                for (idx, root) in self.custom_options.roots.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(root.display().to_string())
                                .size(11.0)
                                .monospace()
                                .color(p.text),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if danger_button_themed(ui, p, "Remove", Vec2::new(72.0, 24.0))
                                .clicked()
                            {
                                remove_idx = Some(idx);
                            }
                        });
                    });
                }
                if let Some(idx) = remove_idx {
                    self.custom_options.roots.remove(idx);
                }

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.custom_folder_draft)
                            .hint_text("/path/to/scan")
                            .desired_width(340.0),
                    );
                    let submitted =
                        resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if (ghost_button_themed(ui, p, "Add folder", Vec2::new(96.0, 28.0)).clicked()
                        || submitted)
                        && !self.custom_folder_draft.trim().is_empty()
                    {
                        let pb = PathBuf::from(self.custom_folder_draft.trim());
                        if !self.custom_options.roots.contains(&pb) {
                            self.custom_options.roots.push(pb);
                        }
                        self.custom_folder_draft.clear();
                    }
                });

                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Custom Clean skips symlinks, protected system trees and the AegisCare backup folder. The scan is read-only.",
                    )
                    .size(10.5)
                    .color(p.text_muted),
                );
            });
        }
    }
}
