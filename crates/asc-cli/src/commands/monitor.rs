//! `aegis monitor`: live system samples and the derived health level.

use std::time::Duration;

use asc_core::util::human_size;
use asc_monitor::MonitorSample;
use serde_json::json;

use crate::cli::MonitorArgs;
use crate::commands::{AppContext, CommandResult};

pub fn run(app: &AppContext, args: &MonitorArgs) -> anyhow::Result<CommandResult> {
    let interval = Duration::from_secs(args.interval);
    let mut monitor = app.monitor(args.interval);
    let started = chrono::Utc::now();
    let mut samples = Vec::with_capacity(args.count as usize);
    for index in 0..args.count {
        samples.push(monitor.sample());
        if index + 1 < args.count {
            std::thread::sleep(interval);
        }
    }
    let finished = chrono::Utc::now();
    let average = monitor.average();
    let latest = samples.last().cloned();

    let human = render(app, args, &samples, average.as_ref());
    let summary = json!({
        "command": "monitor",
        "status": "ok",
        "count": samples.len(),
        "interval_secs": args.interval,
        "started_at": started.to_rfc3339(),
        "finished_at": finished.to_rfc3339(),
        "average": average,
        "latest": latest,
    });
    let json = json!({
        "summary": summary,
        "samples": samples,
    });
    Ok(CommandResult::ok(human, json))
}

fn render(
    app: &AppContext,
    args: &MonitorArgs,
    samples: &[MonitorSample],
    average: Option<&MonitorSample>,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} - monitor",
        asc_core::APP_NAME,
        asc_core::APP_VERSION
    );
    let _ = writeln!(out, "{}", asc_core::APP_TAGLINE);
    let _ = writeln!(
        out,
        "Open source · offline  Language: {}  interval: {}s  samples: {}",
        app.config.language,
        args.interval,
        samples.len()
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<10} {:>6} {:>6} {:>12} {:>12} {:>12} {:>7} {:>7}",
        "time", "cpu%", "mem%", "disk read/s", "disk write/s", "net rx/tx", "temp", "health"
    );
    for sample in samples {
        let temp = sample
            .disk_temp_c
            .map(|value| format!("{value:.1}C"))
            .unwrap_or_else(|| "-".into());
        let _ = writeln!(
            out,
            "{:<10} {:>6.1} {:>6.1} {:>12} {:>12} {:>12} {:>7} {:>7}",
            sample.timestamp.format("%H:%M:%S"),
            sample.cpu_percent,
            sample.mem_percent,
            format!("{}/s", human_size(sample.disk_read_bps)),
            format!("{}/s", human_size(sample.disk_write_bps)),
            format!(
                "{}/{}",
                human_size(sample.net_rx_bps),
                human_size(sample.net_tx_bps)
            ),
            temp,
            sample.health
        );
    }
    if let Some(avg) = average {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Average: cpu {:.1}%  mem {:.1}% ({} of {})  health {}",
            avg.cpu_percent,
            avg.mem_percent,
            human_size(avg.mem_used),
            human_size(avg.mem_total),
            avg.health
        );
    }
    out
}
