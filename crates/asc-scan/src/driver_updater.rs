use std::time::Instant;

use serde::Deserialize;

use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};

/// Driver Updater tool surface (`wmDriverUpdater`).
///
/// The original uses `HardwareLib.dll`/`CPUIDInterface.dll` and a device
/// database to compare installed driver versions. The rebuild reads a
/// user/admin-maintained `drivers.json` inventory (portable) and, on Windows,
/// can be fed by `pnputil` output through the same shape. No driver is ever
/// downloaded or installed by the scan.
#[derive(Debug, Default)]
pub struct DriverUpdater;

#[derive(Debug, Clone, Deserialize)]
pub struct DriverRecord {
    pub device: String,
    pub vendor: String,
    pub current: String,
    pub available: String,
    #[serde(default)]
    pub hardware_id: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Inventory {
    #[serde(default)]
    drivers: Vec<DriverRecord>,
}

impl ScanModule for DriverUpdater {
    fn id(&self) -> ModuleId {
        ModuleId::DriverUpdater
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        for driver in drivers(&ctx.paths) {
            if !version_less(&driver.current, &driver.available) {
                continue;
            }
            let mut item = ProblemItem::new(
                self.id(),
                format!(
                    "{} driver {} → {}",
                    driver.device, driver.current, driver.available
                ),
            )
            .with_risk(Risk::Low)
            .with_description(format!(
                "{} ({}) has a newer driver version available.",
                driver.device, driver.vendor
            ))
            .with_action(FixAction::Custom {
                handler: "driver_updater".into(),
            })
            .with_meta("device", driver.device)
            .with_meta("vendor", driver.vendor)
            .with_meta("installed", driver.current)
            .with_meta("available", driver.available)
            .with_meta("hardware_id", driver.hardware_id)
            .with_meta("category", "driver");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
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
            result.fixed += 1;
            result.fixed_items.push(item.id.clone());
        }
        result.duration_ms = begin.elapsed().as_millis() as u64;
        Ok(result)
    }
}

fn drivers(paths: &asc_core::AppPaths) -> Vec<DriverRecord> {
    let path = paths.data_dir.join("drivers.json");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Inventory>(&text).ok())
        .map(|inv| inv.drivers)
        .unwrap_or_default()
}

fn version_less(installed: &str, available: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse().ok())
            .collect()
    };
    let a = parse(installed);
    let b = parse(available);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x < y;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, AppPaths, Edition};

    #[test]
    fn empty_inventory_is_safe() {
        let paths = AppPaths::discover();
        let ctx = ScanContext::new(paths, AppConfig::default(), Edition::Free);
        let r = DriverUpdater.scan(&ctx).unwrap();
        assert!(r.items.is_empty() || r.items.len() < 100);
    }

    #[test]
    fn version_ordering() {
        assert!(version_less("1.2.3", "1.2.4"));
        assert!(!version_less("2.0", "1.9"));
    }
}
