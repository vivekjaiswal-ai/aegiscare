//! Process Manager page — tree/flat view toggle, search, class filter chips,
//! CPU/RAM/Disk/Ports columns, protected-PID badge, and confirmation-gated
//! Stop / Force Kill / Suspend / Resume / Priority actions.

use std::collections::{BTreeMap, BTreeSet};

use egui::{Align, Layout, RichText, Ui, Vec2};

use crate::app::{AscApp, PendingAction, ProcessFilterTab};
use crate::backend::{human_size, rate_text, ProcessActionKind, ProcessClassKind, ProcessRowView};
use crate::theme::{
    danger_button_themed, empty_line_themed, ghost_button_themed, glass_card_themed,
    page_header_themed, section_title_themed, small_chip_themed, tab_button_themed,
    toggle_switch_themed, truncate, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_process(&mut self, ui: &mut Ui, p: &ThemePalette) {
        if !self.processes_loaded {
            self.refresh_processes();
        }
        page_header_themed(
            ui,
            p,
            "Process Manager",
            "Inspect running processes, spot anomalies, and apply safe process controls.",
        );

        let all_procs = self.processes.clone();
        let anomalies = all_procs
            .iter()
            .filter(|pr| pr.class == ProcessClassKind::Anomaly)
            .count();
        let suspicious = all_procs
            .iter()
            .filter(|pr| pr.class == ProcessClassKind::Suspicious)
            .count();

        // Filter toolbar card
        glass_card_themed(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                for tab in ProcessFilterTab::ALL {
                    let count = count_for_filter(&all_procs, tab);
                    let label = format!("{} ({count})", tab.label());
                    if tab_button_themed(ui, p, &label, self.process_filter == tab).clicked() {
                        self.process_filter = tab;
                    }
                }
            });
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.process_search)
                        .hint_text("Search name, PID or executable...")
                        .desired_width(260.0),
                );
                ui.add_space(8.0);
                let mut tree = self.process_tree_view;
                if toggle_switch_themed(ui, p, &mut tree).changed() {
                    self.process_tree_view = tree;
                }
                ui.label(RichText::new("Tree view").size(12.0).color(p.text));
                ui.add_space(12.0);
                if anomalies > 0 {
                    small_chip_themed(ui, p, &format!("{anomalies} anomaly"), p.warn);
                }
                if suspicious > 0 {
                    small_chip_themed(ui, p, &format!("{suspicious} suspicious"), p.red);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost_button_themed(ui, p, "Refresh", Vec2::new(88.0, 28.0)).clicked() {
                        self.refresh_processes();
                    }
                });
            });
        });

        ui.add_space(12.0);

        let needle = self.process_search.trim().to_ascii_lowercase();
        let filtered: Vec<ProcessRowView> = all_procs
            .into_iter()
            .filter(|pr| matches_filter(pr, self.process_filter))
            .filter(|pr| {
                needle.is_empty()
                    || pr.name.to_ascii_lowercase().contains(&needle)
                    || pr.exe.to_ascii_lowercase().contains(&needle)
                    || pr.pid.to_string().contains(&needle)
            })
            .collect();

        let ordered = if self.process_tree_view {
            build_tree_order(&filtered)
        } else {
            let mut flat = filtered;
            flat.sort_by(|a, b| {
                b.cpu_percent
                    .partial_cmp(&a.cpu_percent)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            flat.into_iter().map(|pr| (pr, 0usize)).collect()
        };

        let mut requested_action: Option<(u32, String, ProcessActionKind)> = None;

        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, format!("Processes ({})", ordered.len()));
            ui.add_space(6.0);

            if ordered.is_empty() {
                empty_line_themed(ui, p, "No process matches the current filter.");
                return;
            }

            // Column headers
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("PID / Process")
                        .size(10.5)
                        .strong()
                        .color(p.text_muted),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new("Actions")
                            .size(10.5)
                            .strong()
                            .color(p.text_muted),
                    );
                    ui.add_space(150.0);
                    ui.label(
                        RichText::new("Disk I/O")
                            .size(10.5)
                            .strong()
                            .color(p.text_muted),
                    );
                    ui.add_space(28.0);
                    ui.label(RichText::new("RAM").size(10.5).strong().color(p.text_muted));
                    ui.add_space(26.0);
                    ui.label(RichText::new("CPU").size(10.5).strong().color(p.text_muted));
                });
            });
            ui.add_space(4.0);

            for (proc_row, depth) in ordered.iter().take(120) {
                let is_selected = self.selected_pid == Some(proc_row.pid);
                let frame_fill = if is_selected {
                    p.pill_fill(p.accent)
                } else {
                    p.control_fill.gamma_multiply(0.45)
                };
                egui::Frame::none()
                    .fill(frame_fill)
                    .stroke(egui::Stroke::new(
                        1.0_f32,
                        if is_selected {
                            p.glass_border_hover
                        } else {
                            p.glass_border.gamma_multiply(0.5)
                        },
                    ))
                    .rounding(egui::Rounding::same(10.0))
                    .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if *depth > 0 {
                                ui.add_space((*depth as f32 * 16.0).min(64.0));
                                ui.label(RichText::new("|--").size(11.0).color(p.text_muted));
                            }
                            ui.vertical(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    let name_resp = ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "{}  (#{})",
                                                truncate(&proc_row.name, 26),
                                                proc_row.pid
                                            ))
                                            .size(12.0)
                                            .strong()
                                            .color(p.text),
                                        )
                                        .sense(egui::Sense::click()),
                                    );
                                    if name_resp.clicked() {
                                        self.selected_pid = Some(proc_row.pid);
                                    }
                                    let class_color = class_tone(p, proc_row.class);
                                    small_chip_themed(ui, p, proc_row.class.label(), class_color);
                                    if proc_row.protected {
                                        small_chip_themed(ui, p, "PROTECTED", p.green);
                                    }
                                    if !proc_row.listening_ports.is_empty() {
                                        let ports: Vec<String> = proc_row
                                            .listening_ports
                                            .iter()
                                            .take(3)
                                            .map(|port| format!(":{port}"))
                                            .collect();
                                        small_chip_themed(ui, p, &ports.join(" "), p.accent2);
                                    }
                                });
                                let subtitle = proc_row
                                    .suspicious_reason
                                    .as_deref()
                                    .unwrap_or(&proc_row.exe);
                                ui.label(RichText::new(truncate(subtitle, 62)).size(10.0).color(
                                    if proc_row.suspicious_reason.is_some() {
                                        p.warn
                                    } else {
                                        p.text_muted
                                    },
                                ));
                            });

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if proc_row.protected {
                                    ui.label(
                                        RichText::new("Locked").size(10.5).color(p.text_muted),
                                    );
                                } else {
                                    if danger_button_themed(ui, p, "Kill", Vec2::new(46.0, 24.0))
                                        .clicked()
                                    {
                                        requested_action = Some((
                                            proc_row.pid,
                                            proc_row.name.clone(),
                                            ProcessActionKind::ForceKill,
                                        ));
                                    }
                                    if ghost_button_themed(ui, p, "Stop", Vec2::new(48.0, 24.0))
                                        .clicked()
                                    {
                                        requested_action = Some((
                                            proc_row.pid,
                                            proc_row.name.clone(),
                                            ProcessActionKind::Stop,
                                        ));
                                    }
                                    let is_suspended =
                                        proc_row.status.eq_ignore_ascii_case("suspended");
                                    let (lbl, act) = if is_suspended {
                                        ("Resume", ProcessActionKind::Resume)
                                    } else {
                                        ("Pause", ProcessActionKind::Suspend)
                                    };
                                    if ghost_button_themed(ui, p, lbl, Vec2::new(56.0, 24.0))
                                        .clicked()
                                    {
                                        requested_action =
                                            Some((proc_row.pid, proc_row.name.clone(), act));
                                    }
                                    if ghost_button_themed(ui, p, "Nice", Vec2::new(46.0, 24.0))
                                        .clicked()
                                    {
                                        requested_action = Some((
                                            proc_row.pid,
                                            proc_row.name.clone(),
                                            ProcessActionKind::SetPriority(10),
                                        ));
                                    }
                                }

                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(rate_text(
                                        proc_row
                                            .disk_read_bps
                                            .saturating_add(proc_row.disk_write_bps),
                                    ))
                                    .size(10.5)
                                    .monospace()
                                    .color(p.text_muted),
                                );
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(human_size(proc_row.mem_bytes))
                                        .size(10.5)
                                        .monospace()
                                        .color(p.accent2),
                                );
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(format!("{:.1}%", proc_row.cpu_percent))
                                        .size(11.0)
                                        .strong()
                                        .monospace()
                                        .color(if proc_row.cpu_percent >= 70.0 {
                                            p.red
                                        } else if proc_row.cpu_percent >= 25.0 {
                                            p.warn
                                        } else {
                                            p.accent
                                        }),
                                );
                            });
                        });
                    });
                ui.add_space(4.0);
            }
        });

        if let Some((pid, name, action)) = requested_action {
            self.pending = Some(PendingAction::ProcessAction { pid, name, action });
        }
    }
}

fn class_tone(p: &ThemePalette, class: ProcessClassKind) -> egui::Color32 {
    match class {
        ProcessClassKind::App => p.accent,
        ProcessClassKind::Background => p.accent2,
        ProcessClassKind::Anomaly => p.warn,
        ProcessClassKind::Suspicious => p.red,
        ProcessClassKind::System => p.text_muted,
    }
}

fn matches_filter(pr: &ProcessRowView, filter: ProcessFilterTab) -> bool {
    match filter {
        ProcessFilterTab::All => true,
        ProcessFilterTab::Apps => pr.class == ProcessClassKind::App,
        ProcessFilterTab::Background => pr.class == ProcessClassKind::Background,
        ProcessFilterTab::Anomalies => pr.class == ProcessClassKind::Anomaly,
        ProcessFilterTab::Suspicious => pr.class == ProcessClassKind::Suspicious,
        ProcessFilterTab::System => pr.class == ProcessClassKind::System,
    }
}

fn count_for_filter(all: &[ProcessRowView], filter: ProcessFilterTab) -> usize {
    all.iter().filter(|pr| matches_filter(pr, filter)).count()
}

fn build_tree_order(rows: &[ProcessRowView]) -> Vec<(ProcessRowView, usize)> {
    let by_pid: BTreeMap<u32, &ProcessRowView> = rows.iter().map(|r| (r.pid, r)).collect();
    let mut children: BTreeMap<u32, Vec<&ProcessRowView>> = BTreeMap::new();
    let mut roots: Vec<&ProcessRowView> = Vec::new();
    for row in rows {
        if row.ppid != 0 && row.ppid != row.pid && by_pid.contains_key(&row.ppid) {
            children.entry(row.ppid).or_default().push(row);
        } else {
            roots.push(row);
        }
    }
    fn walk(
        node: &ProcessRowView,
        depth: usize,
        children: &BTreeMap<u32, Vec<&ProcessRowView>>,
        visited: &mut BTreeSet<u32>,
        out: &mut Vec<(ProcessRowView, usize)>,
    ) {
        if !visited.insert(node.pid) {
            return;
        }
        out.push((node.clone(), depth));
        if let Some(kids) = children.get(&node.pid) {
            for kid in kids {
                walk(kid, depth + 1, children, visited, out);
            }
        }
    }
    let mut visited = BTreeSet::new();
    let mut out = Vec::with_capacity(rows.len());
    for root in roots {
        walk(root, 0, &children, &mut visited, &mut out);
    }
    // Emit any remaining nodes belonging to cyclic parent-child chains so
    // no process is ever silently dropped.
    for row in rows {
        if !visited.contains(&row.pid) {
            walk(row, 0, &children, &mut visited, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_row(pid: u32, ppid: u32) -> ProcessRowView {
        ProcessRowView {
            pid,
            ppid,
            name: format!("p{pid}"),
            exe: String::new(),
            class: ProcessClassKind::Background,
            cpu_percent: 0.0,
            mem_bytes: 0,
            disk_read_bps: 0,
            disk_write_bps: 0,
            listening_ports: Vec::new(),
            status: "Running".into(),
            protected: false,
            suspicious_reason: None,
        }
    }

    #[test]
    fn tree_order_preserves_cycles_and_deep_descendants() {
        let mut rows = vec![proc_row(100, 101), proc_row(101, 100)];
        // Chain of depth 9 (pids 1..=9)
        rows.push(proc_row(1, 0));
        for pid in 2..=9 {
            rows.push(proc_row(pid, pid - 1));
        }
        let ordered = build_tree_order(&rows);
        assert_eq!(ordered.len(), rows.len());
        assert!(ordered.iter().any(|(r, _)| r.pid == 100));
        assert!(ordered.iter().any(|(r, _)| r.pid == 101));
        assert!(ordered.iter().any(|(r, d)| r.pid == 9 && *d == 8));
    }
}
