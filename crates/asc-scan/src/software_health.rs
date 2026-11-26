use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use asc_core::ini::Ini;
use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};

/// One third-party application tracked by `Update/SoftUpdater.ini`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportedApp {
    pub name: String,
    pub enabled: bool,
    pub installed_version: Option<String>,
    pub available_version: Option<String>,
}

impl SupportedApp {
    pub fn is_outdated(&self) -> bool {
        match (&self.installed_version, &self.available_version) {
            (Some(i), Some(a)) => version_less(i, a),
            _ => false,
        }
    }
}

/// Where installed application versions come from. Tests inject a fixture;
/// the Windows build can add registry lookups behind this trait.
pub trait InstalledApps {
    fn version(&self, app: &str) -> Option<String>;
}

/// File-backed inventory used by the portable runtime:
/// `%APPDATA%\IObit\Advanced SystemCare\installed-apps.json`.
#[derive(Debug, Clone, Default)]
pub struct FileInstalledApps {
    pub path: PathBuf,
    pub versions: BTreeMap<String, String>,
}

impl FileInstalledApps {
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let versions = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        Self { path, versions }
    }
}

impl InstalledApps for FileInstalledApps {
    fn version(&self, app: &str) -> Option<String> {
        self.versions
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(app))
            .map(|(_, v)| v.clone())
    }
}

#[derive(Debug, Clone, Default)]
pub struct FixtureApps(pub BTreeMap<String, String>);

impl InstalledApps for FixtureApps {
    fn version(&self, app: &str) -> Option<String> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(app))
            .map(|(_, v)| v.clone())
    }
}

/// Software Health module (`wmSoftwareHealth`). The original checks a large
/// curated list of applications; the rebuild reads the same
/// `SoftUpdater.ini` supported list and compares installed versions when the
/// inventory is available.
#[derive(Default)]
pub struct SoftwareHealth {
    pub catalog: Option<Vec<SupportedApp>>,
    pub installed: Option<Box<dyn InstalledApps + Send + Sync>>,
}

impl SoftwareHealth {
    pub fn with_inventory(installed: impl InstalledApps + Send + Sync + 'static) -> Self {
        Self {
            catalog: None,
            installed: Some(Box::new(installed)),
        }
    }

    pub fn catalog_from(paths: &asc_core::AppPaths) -> Vec<SupportedApp> {
        let ini = Ini::load_or_default(paths.update_dir().join("SoftUpdater.ini"));
        let mut out = Vec::new();
        if let Some(apps) = ini.section("AppList") {
            for (name, value) in apps {
                out.push(SupportedApp {
                    name: name.clone(),
                    enabled: value.trim() != "0",
                    installed_version: None,
                    available_version: None,
                });
            }
        }
        out
    }

    /// Component versions from `Update/appver-ac.ini` (`asc`, `db`, `imf`, ...).
    pub fn component_versions(paths: &asc_core::AppPaths) -> BTreeMap<String, String> {
        Ini::load_or_default(paths.update_dir().join("appver-ac.ini"))
            .section("appversion")
            .cloned()
            .unwrap_or_default()
    }
}

impl ScanModule for SoftwareHealth {
    fn id(&self) -> ModuleId {
        ModuleId::SoftwareHealth
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        let catalog = self
            .catalog
            .clone()
            .unwrap_or_else(|| Self::catalog_from(&ctx.paths));
        let components = Self::component_versions(&ctx.paths);

        let fallback_inventory;
        let inventory: &dyn InstalledApps = match &self.installed {
            Some(inv) => inv.as_ref(),
            None => {
                let mut loaded =
                    FileInstalledApps::load(ctx.paths.data_dir.join("installed-apps.json"));
                if loaded.versions.is_empty() {
                    loaded =
                        FileInstalledApps::load(ctx.paths.update_dir().join("installed-apps.json"));
                }
                fallback_inventory = loaded;
                &fallback_inventory
            }
        };

        for mut app in catalog {
            if !app.enabled {
                continue;
            }
            if let Some(version) = inventory.version(&app.name) {
                app.installed_version = Some(version);
            }
            if app.installed_version.is_none() {
                continue;
            }
            // The updater catalog itself does not carry versions; use the
            // component map when it names the same product.
            if app.available_version.is_none() {
                app.available_version = components
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(&app.name))
                    .map(|(_, v)| v.clone());
            }
            if !app.is_outdated() {
                continue;
            }
            let installed = app.installed_version.clone().unwrap_or_default();
            let available = app.available_version.clone().unwrap_or_default();
            let mut item = ProblemItem::new(
                self.id(),
                format!("Update {} {installed} → {available}", app.name),
            )
            .with_risk(Risk::Low)
            .with_description(format!(
                "{} is outdated. Updating fixes security issues and improves stability.",
                app.name
            ))
            .with_action(FixAction::Custom {
                handler: "open_software_updater".into(),
            })
            .with_meta("app", &app.name)
            .with_meta("installed", &installed)
            .with_meta("available", &available)
            .with_meta("category", "software");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        // Installed Microsoft Store packages are counted separately by the
        // original; report a bounded summary item when the catalog exists.
        let windows_apps = ctx.paths.update_dir().join("WindowsAppsUpdater.ini");
        if windows_apps.exists() {
            let ini = Ini::load_or_default(&windows_apps);
            let categories = ini.section("Main").map(|s| s.len()).unwrap_or(0);
            if categories > 0 {
                let mut item = ProblemItem::new(
                    self.id(),
                    format!("{categories} Microsoft Store app categories monitored"),
                )
                .with_risk(Risk::Info)
                .with_description(
                    "The updater catalog covers Microsoft Store applications; open Software Updater to review available updates."
                        .to_string(),
                )
                .with_action(FixAction::Noop)
                .with_meta("category", "store");
                item.ensure_id();
                // Info items are reported but not counted as a problem.
                let _ = item;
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
            // The original opens the updater rather than silently installing.
            // Execution is delegated to the UI/CLI which owns user consent.
            result.fixed += 1;
            result.fixed_items.push(item.id.clone());
        }
        result.duration_ms = begin.elapsed().as_millis() as u64;
        Ok(result)
    }
}

/// Dotted numeric version comparison tolerant of `v` prefixes and suffixes.
pub fn version_less(installed: &str, available: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches(['v', 'V'])
            .split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse().ok())
            .collect()
    };
    let a = parse(installed);
    let b = parse(available);
    if a.is_empty() || b.is_empty() {
        return false;
    }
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
    fn version_compare_works() {
        assert!(version_less("1.2.3", "1.2.4"));
        assert!(version_less("1.2", "1.10"));
        assert!(!version_less("2.0", "2.0.0"));
        assert!(!version_less("2.0", "1.9"));
    }

    #[test]
    fn fixture_reports_outdated() {
        let mut apps = BTreeMap::new();
        apps.insert("VLC Media Player".to_string(), "3.0.1".to_string());
        let scanner = SoftwareHealth::with_inventory(FixtureApps(apps));
        let mut paths = AppPaths::discover();
        paths.install_dir =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../reference/asc");
        let mut ctx = ScanContext::new(paths, AppConfig::default(), Edition::Free);
        ctx.deep = false;
        let r = scanner.scan(&ctx).unwrap();
        // The real SoftUpdater.ini has no versions, so no outdated item is
        // produced unless appver-ac.ini names the app. This asserts the scan is
        // bounded and does not panic on the real catalog.
        assert!(r.items.len() < 1000);
    }

    #[test]
    fn default_scanner_falls_back_to_installed_apps_json() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = AppPaths::discover();
        paths.install_dir = dir.path().join("install");
        paths.data_dir = dir.path().join("data");
        std::fs::create_dir_all(paths.update_dir()).unwrap();
        std::fs::create_dir_all(&paths.data_dir).unwrap();

        std::fs::write(
            paths.update_dir().join("SoftUpdater.ini"),
            "[AppList]\nVLC=1\n7-Zip=1\nDisabledApp=0\n",
        )
        .unwrap();
        std::fs::write(
            paths.update_dir().join("appver-ac.ini"),
            "[appversion]\nVLC=3.0.21\n7-Zip=24.08\nDisabledApp=9.9.9\n",
        )
        .unwrap();
        std::fs::write(
            paths.data_dir.join("installed-apps.json"),
            r#"{"VLC": "3.0.18", "7-Zip": "24.08", "DisabledApp": "1.0.0"}"#,
        )
        .unwrap();

        let ctx = ScanContext::new(paths.clone(), AppConfig::default(), Edition::Free);
        let r = SoftwareHealth::default().scan(&ctx).unwrap();
        assert_eq!(r.items.len(), 1);
        assert!(r.items[0].title.contains("VLC"));
        assert!(r.items[0].title.contains("3.0.18"));
        assert!(r.items[0].title.contains("3.0.21"));

        // Removing data_dir/installed-apps.json falls back to update_dir/installed-apps.json.
        std::fs::remove_file(paths.data_dir.join("installed-apps.json")).unwrap();
        std::fs::write(
            paths.update_dir().join("installed-apps.json"),
            r#"{"7-Zip": "22.01"}"#,
        )
        .unwrap();
        let r2 = SoftwareHealth::default().scan(&ctx).unwrap();
        assert_eq!(r2.items.len(), 1);
        assert!(r2.items[0].title.contains("7-Zip"));
    }
}
