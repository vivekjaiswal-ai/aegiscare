//! Registry defragmentation estimator for `wmRegistryDefrag`.
//!
//! `Registry fragements.log` shows the original measuring hive files
//! (`SYSTEM32\config\SOFTWARE`, `DEFAULT`, `SECURITY`, `SAM`, `DRIVERS`) by
//! size and saving them with `SaveKey`. A real defrag requires an offline hive
//! rewrite, so this rebuild reports a conservative slack estimate and performs
//! a safe, logged no-op fix; it never rewrites a live hive.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use asc_core::logging::AscLogger;
use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};
use asc_core::util::human_size;
use asc_core::{AppPaths, Result};

use crate::backend::RegistryBackend;
use crate::key::{RegistryHive, RegistryKey, RegistryValue, RegistryView};

/// One hive's size and estimated reclaimable slack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiveStats {
    pub name: String,
    pub path: PathBuf,
    /// Current hive file size (Windows) or simulated hive size.
    pub size: u64,
    pub keys: u64,
    pub values: u64,
    pub values_bytes: u64,
    pub estimated_slack: u64,
}

/// Aggregate defrag estimate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefragEstimate {
    pub hives: Vec<HiveStats>,
    pub total_size: u64,
    pub estimated_slack: u64,
    pub keys: u64,
    pub values: u64,
    /// True when the estimate came from the simulated backend rather than
    /// actual Windows hive files.
    pub simulated: bool,
}

impl DefragEstimate {
    pub fn is_empty(&self) -> bool {
        self.hives.is_empty()
    }
}

/// Registry defragmentation module.
#[derive(Clone)]
pub struct RegistryDefrag {
    backend: Arc<dyn RegistryBackend>,
    min_slack: u64,
}

impl std::fmt::Debug for RegistryDefrag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryDefrag")
            .field("backend", &self.backend.name())
            .field("min_slack", &self.min_slack)
            .finish()
    }
}

impl Default for RegistryDefrag {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryDefrag {
    pub fn new() -> Self {
        Self::with_backend(crate::platform_backend_or_simulated())
    }

    pub fn with_backend(backend: Arc<dyn RegistryBackend>) -> Self {
        Self {
            backend,
            min_slack: 4096,
        }
    }

    pub fn from_paths(paths: &AppPaths) -> Result<Self> {
        Ok(Self::with_backend(crate::platform_backend_for(paths)?))
    }

    /// Do not report hives with less than this many bytes of estimated slack.
    pub fn with_min_slack(mut self, min_slack: u64) -> Self {
        self.min_slack = min_slack;
        self
    }

    pub fn backend(&self) -> &Arc<dyn RegistryBackend> {
        &self.backend
    }

    /// Estimate hive slack without changing anything.
    pub fn estimate(&self, ctx: &ScanContext) -> Result<DefragEstimate> {
        if self.backend.name() != "simulated" {
            let hives = self.hive_file_stats(&ctx.paths);
            if !hives.is_empty() {
                return Ok(aggregate(hives, false));
            }
        }
        let hives = self.simulated_hive_stats()?;
        Ok(aggregate(hives, true))
    }

    /// Real Windows hive files plus the per-user hives, as listed in
    /// `Registry fragements.log`.
    fn hive_file_stats(&self, paths: &AppPaths) -> Vec<HiveStats> {
        #[cfg(windows)]
        {
            let config = paths.windows_dir.join("System32").join("config");
            let mut files = vec![
                ("SOFTWARE", config.join("SOFTWARE")),
                ("SYSTEM", config.join("SYSTEM")),
                ("DEFAULT", config.join("DEFAULT")),
                ("SECURITY", config.join("SECURITY")),
                ("SAM", config.join("SAM")),
                ("DRIVERS", config.join("DRIVERS")),
                ("NTUSER.DAT", paths.user_profile.join("NTUSER.DAT")),
            ];
            if let Some(local_app_data) = local_app_data_dir(paths) {
                files.push((
                    "UsrClass.dat",
                    local_app_data
                        .join("Microsoft")
                        .join("Windows")
                        .join("UsrClass.dat"),
                ));
            }
            let mut hives = Vec::new();
            for (name, path) in files {
                let Ok(metadata) = std::fs::metadata(&path) else {
                    continue;
                };
                let size = metadata.len();
                if size == 0 {
                    continue;
                }
                // Hive bins keep free cells after deletions. 8% is the
                // conservative middle of the 5-15% range seen on long-lived
                // Windows installs; cap the per-hive claim at 64 MiB.
                let estimated_slack = (size / 100 * 8).min(64 * 1024 * 1024);
                hives.push(HiveStats {
                    name: name.to_string(),
                    path,
                    size,
                    keys: 0,
                    values: 0,
                    values_bytes: 0,
                    estimated_slack,
                });
            }
            hives
        }
        #[cfg(not(windows))]
        {
            let _ = paths;
            Vec::new()
        }
    }

    /// Simulated hives are derived from real entry counts in the simulated
    /// backend. Each key/value carries a fixed overhead plus its data size.
    fn simulated_hive_stats(&self) -> Result<Vec<HiveStats>> {
        let mut hives = Vec::new();
        for hive in [
            RegistryHive::Hkcu,
            RegistryHive::Hklm,
            RegistryHive::Hkcr,
            RegistryHive::Hku,
        ] {
            let root = RegistryKey::root(hive);
            if !self.backend.key_exists(&root).unwrap_or(false) {
                continue;
            }
            let mut stats = WalkStats::default();
            self.walk(&root, &mut stats, 0);
            if stats.values == 0 && stats.keys <= 1 {
                continue;
            }
            let used = stats.keys * 96 + stats.values * 64 + stats.values_bytes;
            let slack = (used / 16).max(4096);
            let path = PathBuf::new();
            hives.push(HiveStats {
                name: hive.key().to_string(),
                path,
                size: used + slack,
                keys: stats.keys,
                values: stats.values,
                values_bytes: stats.values_bytes,
                estimated_slack: slack,
            });
        }
        Ok(hives)
    }

    fn walk(&self, key: &RegistryKey, stats: &mut WalkStats, depth: usize) {
        if depth > 32 || stats.keys > 200_000 {
            return;
        }
        stats.keys += 1;
        if let Ok(values) = self.backend.enum_values(key) {
            for name in values {
                if let Ok(Some(value)) = self.backend.read_value(key, &name) {
                    stats.values += 1;
                    stats.values_bytes += value.size_bytes();
                }
            }
        }
        if let Ok(children) = self.backend.enum_keys(key) {
            for child in children {
                self.walk(&key.child(&child), stats, depth + 1);
            }
        }
    }

    pub fn log_path(&self, backup_dir: &Path) -> PathBuf {
        backup_dir.join("RegistryDefrag.log")
    }
}

#[derive(Default)]
struct WalkStats {
    keys: u64,
    values: u64,
    values_bytes: u64,
}

fn aggregate(hives: Vec<HiveStats>, simulated: bool) -> DefragEstimate {
    DefragEstimate {
        total_size: hives.iter().map(|hive| hive.size).sum(),
        estimated_slack: hives.iter().map(|hive| hive.estimated_slack).sum(),
        keys: hives.iter().map(|hive| hive.keys).sum(),
        values: hives.iter().map(|hive| hive.values).sum(),
        hives,
        simulated,
    }
}

#[cfg(windows)]
fn local_app_data_dir(paths: &AppPaths) -> Option<PathBuf> {
    if paths.is_native() {
        if let Some(dir) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(dir));
        }
    }
    Some(paths.user_profile.join("AppData").join("Local"))
}

impl ScanModule for RegistryDefrag {
    fn id(&self) -> ModuleId {
        ModuleId::RegistryDefrag
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        let mut result = ScanResult::empty(self.id());
        result.deep = ctx.deep;
        if !ctx.wants(self.id()) {
            return Ok(result.finish(started.elapsed()));
        }
        ctx.report(self.id(), 0, 1, "Measuring registry hives");
        let estimate = self.estimate(ctx)?;
        for hive in &estimate.hives {
            if hive.estimated_slack < self.min_slack {
                continue;
            }
            let description = format!(
                "{} ({}) holds {}{} keys and {} values; about {} of free hive space can be compacted. Actual compaction runs during Windows maintenance.",
                hive.name,
                hive.path.display(),
                hive.keys,
                if estimate.simulated { " simulated" } else { "" },
                hive.values,
                human_size(hive.estimated_slack)
            );
            let mut item =
                ProblemItem::new(self.id(), format!("Registry hive slack: {}", hive.name))
                    .with_description(description)
                    .with_size(hive.estimated_slack)
                    .with_risk(Risk::Info)
                    .with_action(FixAction::Custom {
                        handler: "registry_defrag".to_string(),
                    })
                    .with_meta("category", "registry_defrag")
                    .with_meta("hive", hive.name.clone())
                    .with_meta("hive_path", hive.path.to_string_lossy())
                    .with_meta("estimated_slack", hive.estimated_slack.to_string())
                    .with_meta("simulated", estimate.simulated.to_string());
            item.fixable = true;
            result.push(item);
        }
        ctx.report(self.id(), 1, 1, "Registry hive measurement complete");
        Ok(result.finish(started.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let started = Instant::now();
        let mut result = FixResult::new(self.id());
        if ctx.dry_run {
            result.duration_ms = started.elapsed().as_millis() as u64;
            return Ok(result);
        }
        let selected: Vec<&ProblemItem> = items
            .iter()
            .filter(|item| item.module == self.id() && ctx.is_selected(item))
            .collect();
        if selected.is_empty() {
            result.duration_ms = started.elapsed().as_millis() as u64;
            return Ok(result);
        }

        // A live hive must not be rewritten in-process. Record the requested
        // compaction in the backup directory so the operation is auditable and
        // let Windows' own boot-time maintenance perform the rewrite.
        let log_path = self.log_path(&ctx.backup_dir);
        match AscLogger::open(&log_path) {
            Ok(logger) => {
                logger.line(format!(
                    "RegistryDefrag requested for {} hive(s); no live hive was modified",
                    selected.len()
                ));
                for item in &selected {
                    logger.line(format!(
                        "{} [{}]",
                        item.title,
                        item.metadata
                            .get("estimated_slack")
                            .cloned()
                            .unwrap_or_default()
                    ));
                }
            }
            Err(err) => result
                .errors
                .push(format!("could not write {}: {err}", log_path.display())),
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }
}

/// Read a DWORD value from a hive (small helper used by callers that want to
/// build their own estimate).
pub fn read_dword(backend: &dyn RegistryBackend, key: &RegistryKey, name: &str) -> Option<u32> {
    backend
        .read_value(key, name)
        .ok()
        .flatten()
        .and_then(|value| match value {
            RegistryValue::Dword(number) => Some(number),
            _ => None,
        })
}

/// Simulated view used by the estimator when the backend has no per-view
/// traversal configured.
pub fn default_view() -> RegistryView {
    RegistryView::Default
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn non_native_local_app_data_dir_stays_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let paths = AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata"),
            local_low_dir: root.join("locallow"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("user"),
        };
        assert!(!paths.is_native());
        let resolved = local_app_data_dir(&paths).unwrap();
        assert_eq!(resolved, paths.user_profile.join("AppData").join("Local"));
        assert!(resolved.starts_with(root));
    }
}
