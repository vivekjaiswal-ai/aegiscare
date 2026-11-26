//! System Monitor page — live spline area charts, per-core CPU bar grid,
//! swap & load averages, CPU/GPU/Disk temperatures, mounted volumes & SMART
//! health, per-NIC RX/TX + errors, and Top-N processes.

use egui::{Align, Layout, RichText, Ui, Vec2};

use crate::app::{AscApp, Page};
use crate::backend::{human_size, rate_text};
use crate::pages::stat_grid;
use crate::theme::{
    core_bar_grid, dual_spline_chart, empty_line_themed, ghost_button_themed, glass_card_themed,
    page_header_themed, section_title_themed, shimmer_progress_bar, small_chip_themed,
    spline_area_chart, ThemePalette,
};

impl AscApp {
    pub(crate) fn draw_monitor(&mut self, ui: &mut Ui, p: &ThemePalette) {
        if !self.monitor_loaded {
            self.refresh_monitor_snapshot();
        }
        page_header_themed(
            ui,
            p,
            "System Monitor",
            "Real-time CPU, memory, thermal, storage SMART, network and Top-N process telemetry.",
        );

        let snap = self.monitor_snapshot.clone();
        let cpu_vals = self.cpu_history.values();
        let mem_vals = self.mem_history.values();
        let disk_r = self.disk_read_history.values();
        let disk_w = self.disk_write_history.values();
        let net_rx = self.net_rx_history.values();
        let net_tx = self.net_tx_history.values();
        let mem_pct = if snap.mem_total > 0 {
            snap.mem_used as f32 * 100.0 / snap.mem_total as f32
        } else {
            self.stats.mem_percent
        };
        let swap_pct = if snap.swap_total > 0 {
            snap.swap_used as f32 * 100.0 / snap.swap_total as f32
        } else {
            0.0
        };

        // Top summary telemetry strip: temperatures + load averages + swap
        glass_card_themed(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                section_title_themed(ui, p, "Sensors & Load");
                ui.add_space(12.0);
                small_chip_themed(
                    ui,
                    p,
                    &format!(
                        "Load {:.2} / {:.2} / {:.2}",
                        snap.load_avg.0, snap.load_avg.1, snap.load_avg.2
                    ),
                    p.accent,
                );
                small_chip_themed(
                    ui,
                    p,
                    &format!(
                        "Swap {:.0}% ({} / {})",
                        swap_pct,
                        human_size(snap.swap_used),
                        human_size(snap.swap_total)
                    ),
                    p.accent2,
                );
                if let Some(t) = snap.cpu_temp_c {
                    small_chip_themed(
                        ui,
                        p,
                        &format!("CPU {:.0} C", t),
                        if t >= 82.0 {
                            p.red
                        } else if t >= 68.0 {
                            p.warn
                        } else {
                            p.green
                        },
                    );
                }
                if let Some(t) = snap.gpu_temp_c {
                    small_chip_themed(
                        ui,
                        p,
                        &format!("GPU {:.0} C", t),
                        if t >= 82.0 { p.red } else { p.accent },
                    );
                }
                if let Some(t) = snap.disk_temp_c {
                    small_chip_themed(
                        ui,
                        p,
                        &format!("Disk {:.0} C", t),
                        if t >= 55.0 { p.warn } else { p.green },
                    );
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ghost_button_themed(ui, p, "Sample now", Vec2::new(98.0, 28.0)).clicked() {
                        self.refresh_monitor_snapshot();
                    }
                });
            });
        });

        ui.add_space(12.0);

        // Live 2x2 Spline Area Charts
        stat_grid(ui, 2, 4, 152.0, |ui, idx| {
            glass_card_themed(ui, p, |ui| match idx {
                0 => spline_area_chart(
                    ui,
                    p,
                    "CPU Utilization",
                    &format!("{:.1}%", snap.cpu_percent),
                    &cpu_vals,
                    100.0,
                    p.accent,
                    82.0,
                ),
                1 => spline_area_chart(
                    ui,
                    p,
                    "Memory Pressure",
                    &format!(
                        "{:.0}% ({} / {})",
                        mem_pct,
                        human_size(snap.mem_used),
                        human_size(snap.mem_total)
                    ),
                    &mem_vals,
                    100.0,
                    p.accent2,
                    82.0,
                ),
                2 => dual_spline_chart(
                    ui,
                    p,
                    "Disk I/O",
                    &disk_r,
                    &format!("R {}", rate_text(snap.disk_read_bps)),
                    p.green,
                    &disk_w,
                    &format!("W {}", rate_text(snap.disk_write_bps)),
                    p.warn,
                    82.0,
                ),
                _ => dual_spline_chart(
                    ui,
                    p,
                    "Network Throughput",
                    &net_rx,
                    &format!("Down {}", rate_text(snap.net_rx_bps)),
                    p.accent,
                    &net_tx,
                    &format!("Up {}", rate_text(snap.net_tx_bps)),
                    p.accent2,
                    82.0,
                ),
            });
        });

        // Per-core CPU bar grid
        if !snap.per_core_cpu.is_empty() {
            ui.add_space(12.0);
            glass_card_themed(ui, p, |ui| {
                section_title_themed(
                    ui,
                    p,
                    format!("Per-Core CPU ({} logical cores)", snap.per_core_cpu.len()),
                );
                ui.add_space(8.0);
                core_bar_grid(ui, p, &snap.per_core_cpu);
            });
        }

        // Mounted Volumes & SMART Health
        ui.add_space(12.0);
        glass_card_themed(ui, p, |ui| {
            section_title_themed(ui, p, "Mounted Volumes & SMART Health");
            ui.add_space(6.0);
            if snap.disks.is_empty() {
                empty_line_themed(ui, p, "No mounted volumes reported.");
            } else {
                for disk in &snap.disks {
                    let used_pct = disk.used_percent();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("{} ({})", disk.drive, disk.mount_point))
                                .size(12.5)
                                .strong()
                                .color(p.text),
                        );
                        small_chip_themed(ui, p, if disk.is_ssd { "SSD" } else { "HDD" }, p.accent);
                        if disk.trim_supported {
                            small_chip_themed(ui, p, "TRIM", p.green);
                        }
                        small_chip_themed(ui, p, &disk.smart_status, p.green);
                        if let Some(temp) = disk.temp_c {
                            small_chip_themed(ui, p, &format!("{:.0} C", temp), p.accent2);
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} free / {}",
                                    human_size(disk.free_bytes),
                                    human_size(disk.total_bytes)
                                ))
                                .size(11.0)
                                .monospace()
                                .color(p.text_muted),
                            );
                        });
                    });
                    ui.add_space(3.0);
                    shimmer_progress_bar(
                        ui,
                        p,
                        used_pct / 100.0,
                        4.0,
                        self.animation_time as f32,
                        false,
                        None,
                    );
                    ui.add_space(8.0);
                }
            }
        });

        // Per-NIC stats + Top-N processes
        ui.add_space(12.0);
        stat_grid(ui, 2, 2, 180.0, |ui, idx| {
            if idx == 0 {
                glass_card_themed(ui, p, |ui| {
                    section_title_themed(ui, p, "Network Interfaces");
                    ui.add_space(6.0);
                    if snap.nics.is_empty() {
                        empty_line_themed(ui, p, "No active network interface counters reported.");
                    } else {
                        for nic in &snap.nics {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(&nic.name)
                                        .size(12.0)
                                        .strong()
                                        .monospace()
                                        .color(p.text),
                                );
                                small_chip_themed(
                                    ui,
                                    p,
                                    if nic.up { "UP" } else { "DOWN" },
                                    if nic.up { p.green } else { p.text_muted },
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let errs = nic.rx_errors + nic.tx_errors;
                                    ui.label(
                                        RichText::new(format!(
                                            "Down {}  Up {}  err:{errs}",
                                            rate_text(nic.rx_bps),
                                            rate_text(nic.tx_bps)
                                        ))
                                        .size(10.5)
                                        .monospace()
                                        .color(if errs > 0 { p.warn } else { p.text_muted }),
                                    );
                                });
                            });
                            ui.add_space(4.0);
                        }
                    }
                });
            } else {
                glass_card_themed(ui, p, |ui| {
                    ui.horizontal(|ui| {
                        section_title_themed(ui, p, "Top Processes");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ghost_button_themed(ui, p, "Manage", Vec2::new(76.0, 24.0)).clicked()
                            {
                                self.navigate(Page::Process);
                            }
                        });
                    });
                    ui.add_space(6.0);
                    if snap.top_processes.is_empty() {
                        empty_line_themed(ui, p, "Process telemetry idle.");
                    } else {
                        for proc_row in snap.top_processes.iter().take(6) {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{} (#{})", proc_row.name, proc_row.pid))
                                        .size(11.5)
                                        .color(p.text),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(human_size(proc_row.mem_bytes))
                                            .size(10.5)
                                            .monospace()
                                            .color(p.accent2),
                                    );
                                    ui.add_space(8.0);
                                    ui.label(
                                        RichText::new(format!("{:.1}%", proc_row.cpu_percent))
                                            .size(10.5)
                                            .strong()
                                            .monospace()
                                            .color(p.accent),
                                    );
                                });
                            });
                            ui.add_space(3.0);
                        }
                    }
                });
            }
        });
    }
}
