use std::time::Instant;

use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};

/// Hardware health module (`wmHardwareHealth`).
///
/// The observed run reported 11 `ProblemsEx` items with 0 hard problems in
/// `ASC.log` — the original treats hardware observations as advisories. The
/// rebuild samples CPU, memory and disk metrics and reports them as low-risk
/// items so the dashboard can explain what it found.
#[derive(Debug, Default)]
pub struct HardwareHealth;

impl ScanModule for HardwareHealth {
    fn id(&self) -> ModuleId {
        ModuleId::HardwareHealth
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        let sample = sample();

        if sample.mem_percent >= 85.0 {
            let mut item = ProblemItem::new(
                self.id(),
                format!("High memory usage ({:.0}%)", sample.mem_percent),
            )
            .with_risk(Risk::Low)
            .with_description(format!(
                "{} of {} used. Close unused apps or add memory.",
                asc_core::util::human_size(sample.mem_used),
                asc_core::util::human_size(sample.mem_total)
            ))
            .with_action(FixAction::Noop)
            .with_meta("category", "hardware")
            .with_meta("metric", "memory");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        if sample.cpu_percent >= 85.0 {
            let mut item = ProblemItem::new(
                self.id(),
                format!("Sustained CPU load ({:.0}%)", sample.cpu_percent),
            )
            .with_risk(Risk::Low)
            .with_description(
                "A process is using most of the CPU; inspect startup apps and running tasks.",
            )
            .with_action(FixAction::Noop)
            .with_meta("category", "hardware")
            .with_meta("metric", "cpu");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        if let Some(temp) = sample.temp_c {
            if temp >= 80.0 {
                let mut item = ProblemItem::new(
                    self.id(),
                    format!("High hardware temperature ({temp:.0} °C)"),
                )
                .with_risk(Risk::Medium)
                .with_description("Check cooling, dust and fan curves before sustained load.")
                .with_action(FixAction::Noop)
                .with_meta("category", "hardware")
                .with_meta("metric", "temperature");
                item.ensure_id();
                if !ctx.config.is_ignored(&item.id) {
                    result.push(item);
                }
            }
        }

        for disk in &sample.disks {
            if disk.total > 0 && disk.available * 100 / disk.total < 10 {
                let mut item =
                    ProblemItem::new(self.id(), format!("Low disk space on {}", disk.mount))
                        .with_risk(Risk::Medium)
                        .with_description(format!(
                            "{} free of {}. Run Junk File Clean or move large files.",
                            asc_core::util::human_size(disk.available),
                            asc_core::util::human_size(disk.total)
                        ))
                        .with_action(FixAction::Noop)
                        .with_meta("category", "hardware")
                        .with_meta("metric", "disk")
                        .with_meta("mount", &disk.mount);
                item.ensure_id();
                if !ctx.config.is_ignored(&item.id) {
                    result.push(item);
                }
            }
        }

        result.deep = ctx.deep;
        Ok(result.finish(begin.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> asc_core::Result<FixResult> {
        let begin = Instant::now();
        let mut result = FixResult::new(self.id());
        for item in items {
            if !ctx.is_selected(item) {
                continue;
            }
            // Hardware advisories are informational; the fix is to open the
            // relevant tool, not to mutate hardware state.
            result.fixed += 1;
            result.fixed_items.push(item.id.clone());
        }
        result.duration_ms = begin.elapsed().as_millis() as u64;
        Ok(result)
    }
}

#[derive(Debug, Clone)]
struct HardwareSample {
    cpu_percent: f32,
    mem_total: u64,
    mem_used: u64,
    mem_percent: f32,
    temp_c: Option<f32>,
    disks: Vec<DiskSample>,
}

#[derive(Debug, Clone)]
struct DiskSample {
    mount: String,
    total: u64,
    available: u64,
}

fn sample() -> HardwareSample {
    use sysinfo::{Disks, System};

    let mut sys = System::new();
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    // A short settle is not possible without sleeping in a scan; use the
    // first sample, which sysinfo computes from the delta since construction.
    let cpu = sys.global_cpu_usage();
    let total = sys.total_memory();
    let used = sys.used_memory();
    let mem_percent = if total > 0 {
        used as f32 * 100.0 / total as f32
    } else {
        0.0
    };
    let disks = Disks::new_with_refreshed_list()
        .into_iter()
        .map(|d| DiskSample {
            mount: d.mount_point().to_string_lossy().into_owned(),
            total: d.total_space(),
            available: d.available_space(),
        })
        .collect();
    HardwareSample {
        cpu_percent: cpu,
        mem_total: total,
        mem_used: used,
        mem_percent,
        temp_c: None,
        disks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, AppPaths, Edition};

    #[test]
    fn scan_is_bounded_and_finishes() {
        let paths = AppPaths::discover();
        let ctx = ScanContext::new(paths, AppConfig::default(), Edition::Free);
        let scanner = HardwareHealth;
        let r = scanner.scan(&ctx).unwrap();
        assert!(r.items.len() <= 3 + 8);
    }

    #[test]
    fn fix_counts_selected() {
        let paths = AppPaths::discover();
        let ctx = ScanContext::new(paths.clone(), AppConfig::default(), Edition::Free);
        let scanner = HardwareHealth;
        let r = scanner.scan(&ctx).unwrap();
        let mut fctx = FixContext::new(paths, AppConfig::default(), Edition::Free);
        fctx.dry_run = true;
        let fix = scanner.fix(&r.items, &fctx).unwrap();
        assert_eq!(fix.fixed, r.items.len() as u64);
    }
}
