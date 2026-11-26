//! Central composition root for the CLI.
//!
//! Every command gets an [`AppContext`] built from the global options. The
//! context owns `AppPaths`, `AppConfig`, the edition and the module catalog,
//! and it is the only place that knows which crates are wired in this build.
//!
//! Modules whose crate API is still a stub are registered with
//! [`GatedModule`], which returns a clear "not available in this build"
//! error instead of silently disappearing from a scan. This keeps the JSON
//! coverage honest and makes adding a real implementation a one-line change
//! in [`AppContext::make_module`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use asc_app::{AegisApp, SafetyPolicy};
use asc_clean::{BackupManifest, Cleaner};
use asc_core::model::{FixContext, FixResult, ModuleId, ScanContext, ScanSummary};
use asc_core::{AppConfig, AppPaths, Edition};
use asc_db::{database_path, Db, HistoryEntry};
use asc_monitor::{HealthLevel, Monitor};
use asc_scan::ScanEngine;
use serde::Serialize;

use crate::cli::Cli;
use crate::output::module_name;

/// Modules registered by `asc scan` when `--modules` is not supplied.
///
/// This is the observed 16-module product surface plus Startup Optimize and
/// RAM Clean. Modules with a stub provider are still registered; they report
/// `status: "unavailable"` and do not block the rest of the scan.
pub const DEFAULT_SCAN_MODULES: &[ModuleId] = &[
    ModuleId::MalwareRemoval,
    ModuleId::SoftwareHealth,
    ModuleId::RegistryFix,
    ModuleId::InternetBoost,
    ModuleId::JunkFilesClean,
    ModuleId::PrivacySweep,
    ModuleId::ShortcutFix,
    ModuleId::RegistryDefrag,
    ModuleId::SystemOptimization,
    ModuleId::DiskDefrag,
    ModuleId::DiskCheck,
    ModuleId::HardwareHealth,
    ModuleId::VulnerabilityFix,
    ModuleId::SystemSecurity,
    ModuleId::InternetSecurity,
    ModuleId::Reinforce,
];

/// Every [`ModuleId`], in the order the scan engine registers them.
pub const ALL_MODULES: &[ModuleId] = &[
    // Observed 16-slot pipeline (the first seven are the standard scan from
    // ASC.log; the rest are the extended tiles).
    ModuleId::MalwareRemoval,
    ModuleId::SoftwareHealth,
    ModuleId::RegistryFix,
    ModuleId::InternetBoost,
    ModuleId::JunkFilesClean,
    ModuleId::PrivacySweep,
    ModuleId::ShortcutFix,
    ModuleId::RegistryDefrag,
    ModuleId::SystemOptimization,
    ModuleId::DiskDefrag,
    ModuleId::DiskCheck,
    ModuleId::HardwareHealth,
    ModuleId::VulnerabilityFix,
    ModuleId::SystemSecurity,
    ModuleId::InternetSecurity,
    ModuleId::Reinforce,
    // Opt-in tool surfaces (not part of the default 16-slot scan).
    ModuleId::StartupOptimize,
    ModuleId::DriverUpdater,
    ModuleId::SoftwareUpdater,
    ModuleId::RamClean,
    ModuleId::BrowserClean,
    ModuleId::PluginClean,
];

/// Modules with a real scanner in this build.
pub const REAL_MODULES: &[ModuleId] = ALL_MODULES;

/// Notes for modules that are adapters rather than standalone scanners.
///
/// `wmBrowserClean` and `wmPluginClean` are `asc_scan::Remapped` wrappers
/// around `asc_privacy::PrivacyScanner`. The privacy crate discovers browser
/// traces (including extension/site-data locations) under `wmPrivacySweep`;
/// the remapper rewrites the module id and item ids so these tool surfaces
/// have their own stable selection while sharing one discovery engine.
pub const ADAPTER_NOTES: &[&str] = &[
    "wmBrowserClean aliases asc-privacy browser trace discovery",
    "wmPluginClean aliases asc-privacy browser extension/site-data discovery",
];

/// The clean command's default selection. Privacy has its own command but the
/// shipped "Clean" category also sweeps traces, so both run by default.
pub const DEFAULT_CLEAN_MODULES: &[ModuleId] = &[ModuleId::JunkFilesClean, ModuleId::PrivacySweep];

/// Resolved settings for one CLI invocation.
pub struct AppContext {
    pub paths: AppPaths,
    pub config: AppConfig,
    pub edition: Edition,
    pub verbose: bool,
    pub yes: bool,
    pub allow_reference: bool,
    pub json: bool,
}

impl AppContext {
    pub fn from_cli(cli: &Cli) -> anyhow::Result<Self> {
        // Production resolution uses the AegisCare-native layout while still
        // honouring the ASC_ROOT simulation used by tests and portable runs.
        let mut paths = AppPaths::native();

        if let Some(root) = &cli.root {
            apply_root(&mut paths, &absolutize(root));
        }
        if let Some(install_dir) = &cli.install_dir {
            paths.install_dir = absolutize(install_dir);
        }
        if let Some(data_dir) = &cli.data_dir {
            paths.data_dir = absolutize(data_dir);
        }

        let mut config = AppConfig::load(&paths);
        if let Some(language) = &cli.language {
            config.language = language.clone();
        }

        // The internal Edition value is retained for the shared model, but it
        // never gates CLI features: every AegisCare capability is available.
        let detected = Edition::detect(&paths);
        let edition = if detected == Edition::Free {
            config.edition.clone()
        } else {
            detected
        };
        config.edition = edition.clone();

        Ok(Self {
            paths,
            config,
            edition,
            verbose: cli.verbose,
            yes: cli.yes,
            allow_reference: cli.allow_reference,
            json: cli.json,
        })
    }

    /// Build a `ScanContext` for the current installation.
    pub fn scan_context(&self, deep: bool, dry_run: bool, modules: Vec<ModuleId>) -> ScanContext {
        let modules = if modules.is_empty() {
            DEFAULT_SCAN_MODULES.to_vec()
        } else {
            modules
        };
        let mut ctx = ScanContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.edition.clone(),
        );
        ctx.deep = deep;
        ctx.dry_run = dry_run;
        ctx.modules = modules;
        if self.verbose {
            ctx.progress = Some(Arc::new(|module, current, total, message| {
                eprintln!("[{}] {current}/{total} {message}", module.key());
            }));
        }
        ctx
    }

    /// Build a `FixContext` with the CLI safety policy applied.
    pub fn fix_context(&self, dry_run: bool, backup: bool) -> FixContext {
        let mut ctx = FixContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.edition.clone(),
        );
        ctx.dry_run = dry_run;
        ctx.backup = backup;
        ctx.backup_dir = self.paths.backup_dir();
        ctx
    }

    /// Build the authoritative 22-module [`ScanEngine`] via [`AegisApp`].
    pub fn build_engine(&self, ctx: ScanContext) -> ScanEngine {
        let policy = SafetyPolicy::from_config(&self.config).with_dry_run(!self.yes);
        let app = AegisApp::new(self.paths.clone(), self.config.clone(), policy);
        app.build_scan_engine(ctx, self.yes)
    }

    pub fn module_catalog(&self) -> Vec<ModuleInfo> {
        ALL_MODULES
            .iter()
            .copied()
            .map(|id| {
                let available = REAL_MODULES.contains(&id);
                let provider = provider(id);
                ModuleInfo {
                    id: id.key().to_string(),
                    variant: format!("{id:?}"),
                    name: module_name(id).to_string(),
                    category: id.category().key().to_string(),
                    label_key: id.label_key().to_string(),
                    available,
                    provider: provider.to_string(),
                    reason: if available {
                        None
                    } else {
                        Some(gated_reason(id).to_string())
                    },
                    notes: adapter_note(id).map(str::to_string),
                }
            })
            .collect()
    }

    pub fn module_info(&self, id: ModuleId) -> ModuleInfo {
        self.module_catalog()
            .into_iter()
            .find(|info| info.id == id.key())
            .expect("every ModuleId is in the catalog")
    }

    pub fn available_modules(&self) -> Vec<ModuleId> {
        REAL_MODULES.to_vec()
    }

    /// A read-only health sample. Does not create the monitor's history file.
    pub fn monitor(&self, interval_secs: u64) -> Monitor {
        Monitor::new(std::time::Duration::from_secs(interval_secs))
    }

    pub fn health(&self) -> HealthLevel {
        HealthLevel::load_at(&self.paths)
    }

    pub fn languages(&self) -> Vec<String> {
        asc_core::Localizer::available_languages(self.paths.language_dir())
    }

    pub fn backups(&self) -> Vec<BackupManifest> {
        Cleaner::list_backups(&self.paths.backup_dir()).unwrap_or_default()
    }

    /// Best-effort scan history. A missing or read-only database never makes a
    /// scan fail; the caller gets `None` and may log the reason.
    pub fn record_scan(&self, summary: &ScanSummary) -> Option<i64> {
        match Db::open(&self.paths) {
            Ok(db) => match db.record_scan(summary) {
                Ok(id) => Some(id),
                Err(error) => {
                    if self.verbose {
                        eprintln!("warning: scan history not recorded: {error}");
                    }
                    None
                }
            },
            Err(error) => {
                if self.verbose {
                    eprintln!("warning: database not available: {error}");
                }
                None
            }
        }
    }

    pub fn record_fix(&self, result: &FixResult) {
        match Db::open(&self.paths) {
            Ok(db) => {
                if let Err(error) = db.record_fix(result) {
                    if self.verbose {
                        eprintln!("warning: fix history not recorded: {error}");
                    }
                }
            }
            Err(error) => {
                if self.verbose {
                    eprintln!("warning: database not available: {error}");
                }
            }
        }
    }

    /// Read history without creating or migrating the database.
    pub fn history(&self, limit: usize) -> Vec<HistoryEntry> {
        let path = database_path(&self.paths);
        if !path.is_file() {
            return Vec::new();
        }
        match Db::open_read_only(&path).and_then(|db| db.history(limit)) {
            Ok(history) => history,
            Err(error) => {
                if self.verbose {
                    eprintln!("warning: history unavailable: {error}");
                }
                Vec::new()
            }
        }
    }

    pub fn database_status(&self) -> DatabaseStatus {
        let path = database_path(&self.paths);
        if !path.is_file() {
            return DatabaseStatus {
                path: path.to_string_lossy().into_owned(),
                exists: false,
                schema_version: None,
                detail: "not initialised (run a scan to create it)".into(),
            };
        }
        match Db::open_read_only(&path).and_then(|db| db.schema_version()) {
            Ok(version) => DatabaseStatus {
                path: path.to_string_lossy().into_owned(),
                exists: true,
                schema_version: Some(version),
                detail: "ok".into(),
            },
            Err(error) => DatabaseStatus {
                path: path.to_string_lossy().into_owned(),
                exists: true,
                schema_version: None,
                detail: error.to_string(),
            },
        }
    }

    /// True when the active layout points at the read-only evidence tree.
    pub fn uses_reference(&self) -> bool {
        [
            &self.paths.install_dir,
            &self.paths.data_dir,
            &self.paths.backup_dir(),
        ]
        .into_iter()
        .any(|path| is_reference_path(path))
    }

    /// Human note included in read-only scan/report output.
    pub fn reference_note(&self) -> Option<String> {
        if !self.uses_reference() {
            return None;
        }
        Some(if self.allow_reference {
            "install/data path is inside reference/ (read-only evidence; acknowledged \
             with --allow-reference; mutations remain refused)"
                .to_string()
        } else {
            "install/data path is inside reference/ (read-only evidence; pass \
             --allow-reference to acknowledge; mutations are refused)"
                .to_string()
        })
    }

    /// Refuse to let a mutating command write inside the read-only
    /// `reference/` evidence tree, even when the caller pointed `--install-dir`
    /// at it and passed `--allow-reference` (that flag is read-only only).
    pub fn guard_mutation(&self) -> anyhow::Result<()> {
        for path in [
            &self.paths.install_dir,
            &self.paths.data_dir,
            &self.paths.backup_dir(),
        ] {
            if is_reference_path(path) {
                anyhow::bail!(
                    "refusing to modify {}: reference/ is read-only evidence \
                     (--allow-reference only permits read-only commands)",
                    path.display()
                );
            }
        }
        Ok(())
    }

    pub fn prepare_mutation(&self) -> anyhow::Result<()> {
        self.guard_mutation()?;
        self.paths
            .ensure_dirs()
            .map_err(|error| anyhow::anyhow!("cannot create writable directories: {error}"))?;
        Ok(())
    }

    pub fn backup_status(&self) -> BackupStatus {
        let path = self.paths.backup_dir();
        if is_reference_path(&path) {
            return BackupStatus {
                path: path.to_string_lossy().into_owned(),
                exists: path.exists(),
                writable: false,
                detail: "refusing to probe reference/ (read-only evidence)".into(),
            };
        }
        if path.exists() {
            let readonly = std::fs::metadata(&path)
                .map(|meta| meta.permissions().readonly())
                .unwrap_or(false);
            if readonly {
                return BackupStatus {
                    path: path.to_string_lossy().into_owned(),
                    exists: true,
                    writable: false,
                    detail: "directory permissions are read-only".into(),
                };
            }
            let probe = path.join(format!(".asc-write-probe-{}", std::process::id()));
            let result = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe);
            match result {
                Ok(file) => {
                    drop(file);
                    let _ = std::fs::remove_file(&probe);
                    BackupStatus {
                        path: path.to_string_lossy().into_owned(),
                        exists: true,
                        writable: true,
                        detail: "write probe succeeded".into(),
                    }
                }
                Err(error) => BackupStatus {
                    path: path.to_string_lossy().into_owned(),
                    exists: true,
                    writable: false,
                    detail: format!("write probe failed: {error}"),
                },
            }
        } else {
            let parent = path.parent().unwrap_or(&path);
            let (writable, detail) = match std::fs::metadata(parent) {
                Ok(meta) if meta.permissions().readonly() => (
                    false,
                    "install directory permissions are read-only".to_string(),
                ),
                Ok(_) => (
                    true,
                    "not created yet; install directory is writable".to_string(),
                ),
                Err(error) => (false, format!("install directory unavailable: {error}")),
            };
            BackupStatus {
                path: path.to_string_lossy().into_owned(),
                exists: false,
                writable,
                detail,
            }
        }
    }

    pub fn paths_json(&self) -> serde_json::Value {
        serde_json::json!({
            "install_dir": self.paths.install_dir.to_string_lossy(),
            "data_dir": self.paths.data_dir.to_string_lossy(),
            "local_low_dir": self.paths.local_low_dir.to_string_lossy(),
            "temp_dir": self.paths.temp_dir.to_string_lossy(),
            "backup_dir": self.paths.backup_dir().to_string_lossy(),
            "config_file": self.paths.main_ini().to_string_lossy(),
            "language_dir": self.paths.language_dir().to_string_lossy(),
            "database": database_path(&self.paths).to_string_lossy(),
            "install_exists": self.paths.install_dir.exists(),
            "data_exists": self.paths.data_dir.exists(),
            "reference_read_only": self.uses_reference(),
            "allow_reference": self.allow_reference,
        })
    }

    pub fn config_json(&self) -> serde_json::Value {
        serde_json::json!({
            "language": self.config.language.clone(),
            "skin": self.config.skin.clone(),
            "licensing": "Open source · offline",
            "open_source": true,
            "auto_care": self.config.auto_care,
            "auto_sweep": self.config.auto_sweep,
            "auto_clean_time": self.config.auto_clean_time,
            "deep_scan": self.config.deep_scan,
            "backup_before_fix": self.config.backup_before_fix,
            "ignored_ids": self.config.ignored_ids.len(),
            "scan_modules": self.config.scan_modules.iter().map(|m| m.key()).collect::<Vec<_>>(),
            "last_scan": self.config.last_scan.map(|t| t.to_rfc3339()),
            "first_install": self.config.first_install.map(|t| t.to_rfc3339()),
        })
    }
}

/// Description of one module and its provider in this build.
#[derive(Debug, Clone, Serialize)]
pub struct ModuleInfo {
    pub id: String,
    pub variant: String,
    pub name: String,
    pub category: String,
    pub label_key: String,
    pub available: bool,
    pub provider: String,
    pub reason: Option<String>,
    /// Adapter/alias explanation (for example BrowserClean uses the privacy
    /// scanner under a remapped module id).
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupStatus {
    pub path: String,
    pub exists: bool,
    pub writable: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DatabaseStatus {
    pub path: String,
    pub exists: bool,
    pub schema_version: Option<i64>,
    pub detail: String,
}

/// Why a module is gated rather than silently absent.
pub fn gated_reason(id: ModuleId) -> &'static str {
    match id {
        ModuleId::BrowserClean => {
            "browser traces are reported by wmPrivacySweep; no separate scanner"
        }
        ModuleId::PluginClean => "no plugin inventory scanner in this build",
        ModuleId::DriverUpdater => "asc-updater provides driver metadata, not a scan module",
        ModuleId::SoftwareUpdater => {
            "asc-updater provides app metadata, not a separate scan module"
        }
        _ => "provider module is not available in this build",
    }
}

/// Explanation for modules implemented as aliases/adapters.
pub fn adapter_note(id: ModuleId) -> Option<&'static str> {
    match id {
        ModuleId::BrowserClean => Some(ADAPTER_NOTES[0]),
        ModuleId::PluginClean => Some(ADAPTER_NOTES[1]),
        _ => None,
    }
}

/// Crate that provides (or will provide) a module.
pub fn provider(id: ModuleId) -> &'static str {
    match id {
        ModuleId::JunkFilesClean => "asc-clean",
        ModuleId::RegistryFix | ModuleId::RegistryDefrag => "asc-registry",
        ModuleId::PrivacySweep => "asc-privacy",
        ModuleId::BrowserClean | ModuleId::PluginClean => "asc-scan + asc-privacy",
        ModuleId::MalwareRemoval
        | ModuleId::SoftwareHealth
        | ModuleId::VulnerabilityFix
        | ModuleId::SystemSecurity
        | ModuleId::InternetSecurity
        | ModuleId::Reinforce
        | ModuleId::ShortcutFix
        | ModuleId::HardwareHealth
        | ModuleId::DriverUpdater
        | ModuleId::SoftwareUpdater => "asc-scan",
        ModuleId::StartupOptimize => "asc-startup",
        ModuleId::InternetBoost
        | ModuleId::SystemOptimization
        | ModuleId::DiskDefrag
        | ModuleId::DiskCheck
        | ModuleId::RamClean => "asc-optimize",
    }
}

/// Parse `--modules` tokens. Empty means the caller's default; `all` selects
/// every module; keys (`wmJunkFilesClean`), Rust variant names and friendly
/// aliases are accepted case-insensitively.
pub fn parse_module_selection(
    values: &[String],
    default: &[ModuleId],
) -> anyhow::Result<Vec<ModuleId>> {
    if values.is_empty() {
        return Ok(default.to_vec());
    }
    let mut out = Vec::new();
    for value in values {
        for token in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if token.eq_ignore_ascii_case("all") {
                for id in ALL_MODULES {
                    push_unique(&mut out, *id);
                }
                continue;
            }
            let Some(id) = module_from_token(token) else {
                anyhow::bail!(
                    "unknown module '{token}' (accepted ids: {}; aliases: junk, registry, \
                     registry-defrag, privacy, malware, software-health, vulnerability, \
                     system-security, internet-security, reinforce, startup, ram, internet, \
                     disk, system, disk-check, hardware, shortcut)",
                    ALL_MODULES
                        .iter()
                        .map(|id| id.key())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            };
            push_unique(&mut out, id);
        }
    }
    Ok(out)
}

fn module_from_token(token: &str) -> Option<ModuleId> {
    let lower = token.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    for id in ALL_MODULES {
        if id.key().eq_ignore_ascii_case(&lower) || format!("{id:?}").eq_ignore_ascii_case(&lower) {
            return Some(*id);
        }
    }
    let normalized = lower.replace('_', "-").replace(' ', "-");
    let id = match normalized.as_str() {
        "junk" | "junk-file" | "junk-files" | "junkfiles" | "junk-file-clean" => {
            ModuleId::JunkFilesClean
        }
        "registry" | "registry-clean" | "regfix" | "reg-fix" => ModuleId::RegistryFix,
        "registry-defrag" | "regdefrag" | "reg-defrag" => ModuleId::RegistryDefrag,
        "malware" | "malware-removal" | "spyware" | "spyware-removal" => ModuleId::MalwareRemoval,
        "privacy" | "privacy-sweep" | "traces" => ModuleId::PrivacySweep,
        "shortcut" | "shortcut-fix" | "shortcuts" => ModuleId::ShortcutFix,
        "software-health" | "software" | "softhealth" => ModuleId::SoftwareHealth,
        "internet" | "internet-boost" | "boost" => ModuleId::InternetBoost,
        "system" | "system-optimization" | "sysopt" => ModuleId::SystemOptimization,
        "disk" | "disk-defrag" | "defrag" | "optimize-disk" => ModuleId::DiskDefrag,
        "disk-check" | "checkdisk" | "chkdsk" => ModuleId::DiskCheck,
        "hardware" | "hardware-health" => ModuleId::HardwareHealth,
        "vulnerability" | "vuln" | "vulnerability-fix" | "windows-update" => {
            ModuleId::VulnerabilityFix
        }
        "system-security" | "antivirus" | "syssec" => ModuleId::SystemSecurity,
        "internet-security" | "firewall" | "intersec" => ModuleId::InternetSecurity,
        "reinforce" | "security-reinforce" => ModuleId::Reinforce,
        "startup" | "startup-optimize" => ModuleId::StartupOptimize,
        "driver" | "driver-updater" => ModuleId::DriverUpdater,
        "software-updater" => ModuleId::SoftwareUpdater,
        "ram" | "ram-clean" | "memory" => ModuleId::RamClean,
        "browser" | "browser-clean" => ModuleId::BrowserClean,
        "plugin" | "plugin-clean" => ModuleId::PluginClean,
        _ => return None,
    };
    Some(id)
}

fn push_unique(out: &mut Vec<ModuleId>, id: ModuleId) {
    if !out.contains(&id) {
        out.push(id);
    }
}

fn apply_root(paths: &mut AppPaths, root: &Path) {
    paths.install_dir = root.join("install");
    paths.data_dir = root.join("appdata").join("AegisCare");
    paths.local_low_dir = root.join("locallow").join("AegisCare");
    paths.common_app_data = root.join("programdata");
    paths.program_files = root.join("program-files");
    paths.program_files_x86 = root.join("program-files-x86");
    paths.windows_dir = root.join("windows");
    paths.temp_dir = root.join("temp");
    paths.user_profile = root.join("user");
}

fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// True when any component of `path` (or its canonical form) is named
/// `reference`. Used to keep every mutating command away from the read-only
/// evidence tree.
pub fn is_reference_path(path: &Path) -> bool {
    fn has_reference(path: &Path) -> bool {
        path.components().any(|component| {
            component
                .as_os_str()
                .to_str()
                .is_some_and(|part| part.eq_ignore_ascii_case("reference"))
        })
    }
    if has_reference(path) {
        return true;
    }
    std::fs::canonicalize(path)
        .map(|canonical| has_reference(&canonical))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_resolve_to_module_ids() {
        assert_eq!(module_from_token("junk"), Some(ModuleId::JunkFilesClean));
        assert_eq!(
            module_from_token("wmRegistryFix"),
            Some(ModuleId::RegistryFix)
        );
        assert_eq!(module_from_token("RAM"), Some(ModuleId::RamClean));
        assert_eq!(module_from_token("nope"), None);
    }

    #[test]
    fn selection_is_deduplicated_and_defaultable() {
        let values = vec!["junk,registry".to_string(), "junk".to_string()];
        let selection = parse_module_selection(&values, DEFAULT_SCAN_MODULES).unwrap();
        assert_eq!(
            selection,
            vec![ModuleId::JunkFilesClean, ModuleId::RegistryFix]
        );

        let default = parse_module_selection(&[], DEFAULT_CLEAN_MODULES).unwrap();
        assert_eq!(default, DEFAULT_CLEAN_MODULES);
    }

    #[test]
    fn root_layout_is_isolated() {
        let mut paths = AppPaths::discover();
        apply_root(&mut paths, Path::new("/tmp/asc-root"));
        assert_eq!(paths.install_dir, PathBuf::from("/tmp/asc-root/install"));
        assert_eq!(paths.temp_dir, PathBuf::from("/tmp/asc-root/temp"));
        assert_eq!(
            paths.data_dir,
            PathBuf::from("/tmp/asc-root/appdata/AegisCare")
        );
    }

    #[test]
    fn reference_detection_is_component_based() {
        assert!(is_reference_path(Path::new("/repo/reference/asc")));
        assert!(!is_reference_path(Path::new("/repo/resources")));
        assert!(!is_reference_path(Path::new("/repo/references")));
    }
}
