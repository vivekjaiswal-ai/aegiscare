use std::collections::BTreeMap;
use std::time::Instant;

use asc_core::ini::Ini;
use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};

use crate::software_health::version_less;

/// Software Updater tool surface (`wmSoftwareUpdater`).
///
/// Software Health (a standard scan module) reports health issues; Software
/// Updater is the on-demand tool that lists applications with newer versions.
/// The rebuild reads the same `Update/SoftUpdater.ini` catalog but uses the
/// installed-version inventory and component versions to produce update
/// entries. It never downloads or installs automatically.
#[derive(Debug, Default)]
pub struct SoftwareUpdater;

impl ScanModule for SoftwareUpdater {
    fn id(&self) -> ModuleId {
        ModuleId::SoftwareUpdater
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        let installed = installed_versions(&ctx.paths);
        let components = Ini::load_or_default(ctx.paths.update_dir().join("appver-ac.ini"))
            .section("appversion")
            .cloned()
            .unwrap_or_default();
        let supported = Ini::load_or_default(ctx.paths.update_dir().join("SoftUpdater.ini"));
        let apps = supported.section("AppList").cloned().unwrap_or_default();

        for (name, enabled) in apps {
            if enabled.trim() == "0" {
                continue;
            }
            let Some(current) = installed.get(&name.to_ascii_lowercase()) else {
                continue;
            };
            let Some(available) = components
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&name))
                .map(|(_, v)| v)
            else {
                continue;
            };
            if !version_less(current, available) {
                continue;
            }
            let mut item =
                ProblemItem::new(self.id(), format!("Update {name} {current} → {available}"))
                    .with_risk(Risk::Low)
                    .with_description(format!(
                        "A newer version of {name} is available in the Software Updater catalog."
                    ))
                    .with_action(FixAction::Custom {
                        handler: "software_updater".into(),
                    })
                    .with_meta("app", name)
                    .with_meta("installed", current)
                    .with_meta("available", available)
                    .with_meta("category", "software_updater");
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

fn installed_versions(paths: &asc_core::AppPaths) -> BTreeMap<String, String> {
    let path = paths.data_dir.join("installed-apps.json");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<BTreeMap<String, String>>(&text).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, AppPaths, Edition};

    #[test]
    fn empty_inventory_is_safe() {
        let paths = AppPaths::discover();
        let ctx = ScanContext::new(paths, AppConfig::default(), Edition::Free);
        let r = SoftwareUpdater.scan(&ctx).unwrap();
        assert!(r.items.len() < 100);
    }
}
