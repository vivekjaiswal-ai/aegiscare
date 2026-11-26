//! `asc-app` — unified application composition root, safety policy, and Rescue
//! Manager shared across GUI, CLI, background service, and automation hosts.

pub mod policy;
pub mod rescue;

use std::path::{Path, PathBuf};
use std::time::Duration;

use asc_clean::JunkScanner;
use asc_core::model::{ModuleId, ProblemItem, ScanContext, ScanModule, ScanResult, ScanSummary};
use asc_core::{AppConfig, AppPaths, FixContext, FixResult, Result};
use asc_db::Db;
use asc_monitor::Monitor;
use asc_optimize::{
    DiskCheck, DiskDefrag, InternetBoost, OptimizeOptions, RamCleaner, SystemOptimizer,
};
use asc_privacy::{BrowserExtensionScanner, PrivacyScanner};
use asc_registry::{RegistryDefrag, RegistryScanner, RegistryView};
use asc_scan::security::SystemProbe;
use asc_scan::{
    DriverUpdater, HardwareHealth, InternetSecurity, MalwareScanner, Reinforce, Remapped,
    ScanEngine, ShortcutScanner, SoftwareHealth, SoftwareUpdater, SystemSecurity,
    VulnerabilityScanner,
};
use asc_startup::StartupScanner;
use asc_surfing::{AdblockEngine, UrlClassifier};
use asc_updater::{UpdateCheck, UpdateManager, UpdaterError};

pub use asc_db::{AuditEntry, PolicyRunRecord, QuarantineRecord};
pub use asc_process::ProcessManager;
pub use asc_updater::providers as update_providers;
pub use asc_vault::{
    QuarantineEntry, QuarantineVault, SafeFolderVault, VaultIntegrityReport, VaultItem,
};
pub use policy::SafetyPolicy;
pub use rescue::{BackupKind, RescueManager, RescueRestoreReport, UnifiedBackupEntry};

/// Standard 16-slot scan pipeline order.
pub const STANDARD_MODULES: &[ModuleId] = &ModuleId::ALL;

/// Every [`ModuleId`] registered by [`AegisApp::build_scan_engine`], in canonical order.
pub const ALL_MODULES: &[ModuleId] = &[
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
    ModuleId::StartupOptimize,
    ModuleId::DriverUpdater,
    ModuleId::SoftwareUpdater,
    ModuleId::RamClean,
    ModuleId::BrowserClean,
    ModuleId::PluginClean,
];

/// Wraps [`PrivacyScanner`] for the `BrowserClean` and `PluginClean` remapped
/// aliases so selecting an alias alone still invokes privacy discovery without
/// requiring or duplicating `wmPrivacySweep`.
#[derive(Default)]
struct PrivacyAliasModule {
    inner: PrivacyScanner,
}

impl ScanModule for PrivacyAliasModule {
    fn id(&self) -> ModuleId {
        ModuleId::PrivacySweep
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let mut inner_ctx = ctx.clone();
        inner_ctx.modules = vec![ModuleId::PrivacySweep];
        self.inner.scan(&inner_ctx)
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        self.inner.fix(items, ctx)
    }
}

/// Unified application context holding resolved paths, configuration, and safety policy.
#[derive(Debug, Clone)]
pub struct AegisApp {
    pub paths: AppPaths,
    pub config: AppConfig,
    pub policy: SafetyPolicy,
}

impl AegisApp {
    pub fn new(paths: AppPaths, config: AppConfig, policy: SafetyPolicy) -> Self {
        Self {
            paths,
            config,
            policy,
        }
    }

    /// Construct an [`AegisApp`] using the native host layout (or `ASC_ROOT` simulation).
    pub fn native() -> Self {
        let paths = AppPaths::native();
        Self::from_paths(paths)
    }

    /// Construct an [`AegisApp`] from explicit [`AppPaths`], loading `Main.ini` and `Ignore.ini`.
    pub fn from_paths(paths: AppPaths) -> Self {
        let config = AppConfig::load(&paths);
        let policy = SafetyPolicy::from_config(&config);
        Self {
            paths,
            config,
            policy,
        }
    }

    pub fn with_policy(mut self, policy: SafetyPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_exclusions(mut self, exclusions: Vec<PathBuf>) -> Self {
        self.policy.set_exclusions(exclusions);
        self
    }

    pub fn set_exclusions(&mut self, exclusions: Vec<PathBuf>) {
        self.policy.set_exclusions(exclusions);
    }

    /// Single authoritative composition root registering all 22 [`ModuleId`]s cleanly:
    ///
    /// - `RegistryScanner::from_paths` configured with all [`RegistryView::ALL`] (Default, 32-bit, 64-bit)
    /// - `SoftwareHealth::default()`
    /// - `PrivacyScanner::default()` plus `Remapped` `BrowserClean` and real `BrowserExtensionScanner` for `PluginClean`
    /// - ONE shared [`SystemProbe`] cloned across `SystemSecurity`, `InternetSecurity`,
    ///   `VulnerabilityScanner`, and `Reinforce` so OS security probes run at most once
    /// - `JunkScanner`, `MalwareScanner`, `ShortcutScanner`, `HardwareHealth`,
    ///   `StartupScanner`, `RegistryDefrag`, `InternetBoost`, `SystemOptimizer`,
    ///   `DiskDefrag`, `DiskCheck`, `RamCleaner`, `DriverUpdater`, and `SoftwareUpdater`
    pub fn build_scan_engine(
        &self,
        ctx: ScanContext,
        allow_disk_check_consent: bool,
    ) -> ScanEngine {
        let shared_probe = SystemProbe::new(self.paths.clone());

        let mut engine = ScanEngine::new(ctx);
        for &id in ALL_MODULES {
            let module: Box<dyn ScanModule> = match id {
                ModuleId::MalwareRemoval => Box::new(MalwareScanner::default()),
                ModuleId::SoftwareHealth => Box::new(SoftwareHealth::default()),
                ModuleId::RegistryFix => Box::new(
                    RegistryScanner::from_paths(&self.paths)
                        .unwrap_or_else(|_| RegistryScanner::new())
                        .with_views(RegistryView::ALL.to_vec()),
                ),
                ModuleId::InternetBoost => Box::new(InternetBoost::new()),
                ModuleId::JunkFilesClean => {
                    Box::new(JunkScanner::new(self.paths.clone(), self.config.clone()))
                }
                ModuleId::PrivacySweep => Box::new(PrivacyScanner::default()),
                ModuleId::ShortcutFix => Box::new(ShortcutScanner::with_limit(0)),
                ModuleId::RegistryDefrag => Box::new(
                    RegistryDefrag::from_paths(&self.paths)
                        .unwrap_or_else(|_| RegistryDefrag::new()),
                ),
                ModuleId::SystemOptimization => Box::new(SystemOptimizer::new()),
                ModuleId::DiskDefrag => Box::new(DiskDefrag::new()),
                ModuleId::DiskCheck => {
                    Box::new(DiskCheck::new().with_consent(allow_disk_check_consent))
                }
                ModuleId::HardwareHealth => Box::new(HardwareHealth),
                ModuleId::VulnerabilityFix => {
                    Box::new(VulnerabilityScanner::with_probe(shared_probe.clone()))
                }
                ModuleId::SystemSecurity => {
                    Box::new(SystemSecurity::with_probe(shared_probe.clone()))
                }
                ModuleId::InternetSecurity => {
                    Box::new(InternetSecurity::with_probe(shared_probe.clone()))
                }
                ModuleId::Reinforce => Box::new(Reinforce::with_probe(shared_probe.clone())),
                ModuleId::StartupOptimize => Box::new(StartupScanner::new()),
                ModuleId::DriverUpdater => Box::new(DriverUpdater),
                ModuleId::SoftwareUpdater => Box::new(SoftwareUpdater),
                ModuleId::RamClean => Box::new(RamCleaner::with_options(
                    OptimizeOptions::default().with_server_safe(self.policy.profile.is_server()),
                )),
                ModuleId::BrowserClean => Box::new(Remapped::new(
                    ModuleId::BrowserClean,
                    Box::new(PrivacyAliasModule::default()),
                )),
                ModuleId::PluginClean => Box::new(BrowserExtensionScanner::default()),
            };
            engine.register(module);
        }
        engine
    }

    /// Filter out excluded paths from a [`ScanSummary`] and recompute module and total counts.
    pub fn filter_excluded(&self, summary: &mut ScanSummary) {
        if self.policy.exclusions.is_empty() {
            return;
        }
        for result in &mut summary.results {
            result
                .items
                .retain(|item| !self.policy.is_item_excluded(item));
            result.problems = result.items.iter().map(|item| item.weight.max(1)).sum();
            result.bytes = result.items.iter().map(|item| item.size).sum();
        }
        summary.total_problems = summary.results.iter().map(|r| r.problems).sum();
        summary.total_bytes = summary.results.iter().map(|r| r.bytes).sum();
    }

    /// Return a copy of `items` omitting any item matching [`SafetyPolicy::is_excluded`].
    pub fn filter_excluded_items(&self, items: &[ProblemItem]) -> Vec<ProblemItem> {
        items
            .iter()
            .filter(|item| !self.policy.is_item_excluded(item))
            .cloned()
            .collect()
    }

    /// Create a [`RescueManager`] bound to this application's paths.
    pub fn rescue(&self) -> RescueManager {
        RescueManager::new(self.paths.clone())
    }

    /// Open the local SQLite history and settings database.
    pub fn open_db(&self) -> Result<Db> {
        Db::open(&self.paths)
    }

    /// Create a [`ProcessManager`] initialized with this application's safety
    /// policy (`profile` and `dry_run` default).
    pub fn process_manager(&self) -> ProcessManager {
        ProcessManager::new(self.policy.profile).with_dry_run(self.policy.dry_run)
    }

    /// Default directory for the encrypted Safe Folder Vault.
    pub fn default_vault_dir(&self) -> PathBuf {
        self.paths.data_dir.join("safe_vault")
    }

    /// Initialize a new encrypted [`SafeFolderVault`] at `dir` and return
    /// `(unlocked_vault, recovery_key)`.
    pub fn init_vault(
        &self,
        dir: impl Into<PathBuf>,
        passphrase: &str,
    ) -> Result<(SafeFolderVault, String)> {
        SafeFolderVault::init(dir, passphrase)
    }

    /// Open an existing encrypted [`SafeFolderVault`] at `dir` (in locked state).
    pub fn vault(&self, dir: impl Into<PathBuf>) -> Result<SafeFolderVault> {
        SafeFolderVault::open(dir)
    }

    /// Return the encrypted [`QuarantineVault`] stored under
    /// `paths.backup_dir().join("quarantine_vault")`.
    pub fn quarantine_vault(&self) -> QuarantineVault {
        QuarantineVault::for_paths(&self.paths)
    }

    /// Append a structured [`AuditEntry`] to the SQLite v2 `audit_log` table.
    pub fn record_audit(&self, entry: &AuditEntry) -> Result<i64> {
        let db = self.open_db()?;
        db.record_audit(entry)
    }

    /// Construct and persist an [`AuditEntry`] tagged with the current policy's
    /// `dry_run` flag.
    pub fn log_audit(
        &self,
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        outcome: impl Into<String>,
        backup_id: Option<&str>,
        details_json: Option<&str>,
    ) -> Result<i64> {
        let mut entry = AuditEntry::new(actor, action, target, self.policy.dry_run, outcome);
        if let Some(backup_id) = backup_id {
            entry = entry.with_backup_id(backup_id);
        }
        if let Some(details) = details_json {
            entry = entry.with_details_json(details);
        }
        self.record_audit(&entry)
    }

    /// Read the most recent `limit` entries from the `audit_log` table.
    pub fn recent_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let db = self.open_db()?;
        db.audit_log(limit)
    }

    /// Read the most recent `limit` `audit_log` entries for a specific actor.
    pub fn audit_by_actor(&self, actor: &str, limit: usize) -> Result<Vec<AuditEntry>> {
        let db = self.open_db()?;
        db.audit_log_by_actor(actor, limit)
    }

    /// Encrypt and quarantine `src` into [`QuarantineVault`], persisting the
    /// quarantine record and an [`AuditEntry`] in `asc-db`.
    pub fn quarantine_file_audited(
        &self,
        actor: &str,
        src: impl AsRef<Path>,
        threat_name: &str,
    ) -> Result<QuarantineEntry> {
        let src = src.as_ref();
        let entry = self.quarantine_vault().quarantine_file(src, threat_name)?;
        if let Ok(db) = self.open_db() {
            let db_record = QuarantineRecord {
                id: entry.id.clone(),
                created_at: entry.created_at,
                original_path: entry.original_path.to_string_lossy().into_owned(),
                threat_name: entry.threat_name.clone(),
                sha256: entry.sha256.clone(),
                size: entry.size,
                vault_file: entry.vault_file.clone(),
                restored: entry.restored,
            };
            let _ = db.record_quarantine(&db_record);
            let details = serde_json::json!({
                "threat_name": entry.threat_name,
                "sha256": entry.sha256,
                "size": entry.size,
                "vault_file": entry.vault_file,
            })
            .to_string();
            let audit = AuditEntry::new(
                actor,
                "quarantine_file",
                entry.original_path.to_string_lossy().into_owned(),
                false,
                "ok",
            )
            .with_backup_id(format!("quarantine_vault/{}", entry.id))
            .with_details_json(details);
            let _ = db.record_audit(&audit);
        }
        Ok(entry)
    }

    /// Decrypt and restore a quarantined item from [`QuarantineVault`], updating
    /// `quarantine_records` and recording an [`AuditEntry`] in `asc-db`.
    pub fn restore_quarantined_audited(&self, actor: &str, id: &str) -> Result<PathBuf> {
        let raw_id = id.strip_prefix("quarantine_vault/").unwrap_or(id);
        let restored_path = self.quarantine_vault().restore_file(raw_id)?;
        if let Ok(db) = self.open_db() {
            let _ = db.mark_quarantine_restored(raw_id);
            let audit = AuditEntry::new(
                actor,
                "restore_quarantine",
                restored_path.to_string_lossy().into_owned(),
                false,
                "ok",
            )
            .with_backup_id(format!("quarantine_vault/{raw_id}"));
            let _ = db.record_audit(&audit);
        }
        Ok(restored_path)
    }

    /// Create a performance [`Monitor`] with the requested sampling cadence.
    pub fn monitor(&self, interval: Duration) -> Monitor {
        Monitor::new(interval)
    }

    /// Check the local update manifest against the current application version.
    pub fn check_update(&self) -> std::result::Result<UpdateCheck, UpdaterError> {
        asc_updater::check_for_update(&self.paths, asc_core::APP_VERSION)
    }

    /// Create an [`UpdateManager`] pre-loaded with native OS/app/library/driver providers.
    pub fn update_manager(&self) -> UpdateManager {
        UpdateManager::with_native_providers()
    }

    /// Load the Surfing Protection URL classifier from the installed rule directories.
    pub fn url_classifier(&self) -> Result<UrlClassifier> {
        let adblock_dir = self.paths.surfing_dir().join("Adblock").join("db");
        let adblock = if adblock_dir.is_dir() {
            AdblockEngine::load(&adblock_dir)?
        } else {
            AdblockEngine::default()
        };
        Ok(UrlClassifier::with_engine(adblock))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::Edition;
    use std::collections::BTreeSet;

    fn test_app(root: &std::path::Path) -> AegisApp {
        let paths = AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata").join("AegisCare"),
            local_low_dir: root.join("locallow").join("AegisCare"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("user"),
        };
        paths.ensure_dirs().unwrap();
        std::fs::create_dir_all(&paths.temp_dir).unwrap();
        AegisApp::from_paths(paths)
    }

    #[test]
    fn build_scan_engine_registers_all_22_unique_modules() {
        let dir = tempfile::tempdir().unwrap();
        let app = test_app(dir.path());
        let ctx = ScanContext::new(app.paths.clone(), app.config.clone(), Edition::Pro);
        let engine = app.build_scan_engine(ctx, false);

        let ids = engine.module_ids();
        assert_eq!(ids.len(), 22);
        let unique: BTreeSet<ModuleId> = ids.iter().copied().collect();
        assert_eq!(unique.len(), 22);
        for &expected in ALL_MODULES {
            assert!(unique.contains(&expected), "missing {}", expected.key());
        }
    }

    #[test]
    fn alias_only_selection_runs_browser_clean_without_duplicating_privacy() {
        let dir = tempfile::tempdir().unwrap();
        let app = test_app(dir.path());
        let mut ctx = ScanContext::new(app.paths.clone(), app.config.clone(), Edition::Pro);
        ctx.modules = vec![ModuleId::BrowserClean];
        let mut engine = app.build_scan_engine(ctx, false);
        let summary = engine.scan_all();

        assert_eq!(summary.results.len(), 1);
        assert_eq!(summary.results[0].module, ModuleId::BrowserClean);
    }

    #[test]
    fn filter_excluded_removes_excluded_paths_and_recomputes_totals() {
        let dir = tempfile::tempdir().unwrap();
        let excluded_dir = dir.path().join("temp").join("keep");
        let app = test_app(dir.path()).with_exclusions(vec![excluded_dir.clone()]);

        let mut res = ScanResult::empty(ModuleId::JunkFilesClean);
        let mut kept_item = ProblemItem::new(ModuleId::JunkFilesClean, "delete.tmp")
            .with_path(dir.path().join("temp").join("delete.tmp"))
            .with_size(256);
        kept_item.ensure_id();
        let mut excl_item = ProblemItem::new(ModuleId::JunkFilesClean, "safe.tmp")
            .with_path(excluded_dir.join("safe.tmp"))
            .with_size(1024);
        excl_item.ensure_id();
        res.push(kept_item.clone());
        res.push(excl_item.clone());

        let mut summary = ScanSummary::from_results(vec![res], chrono::Utc::now(), false);
        assert_eq!(summary.total_problems, 2);
        assert_eq!(summary.total_bytes, 1280);

        app.filter_excluded(&mut summary);
        assert_eq!(summary.total_problems, 1);
        assert_eq!(summary.total_bytes, 256);
        assert_eq!(summary.results[0].items.len(), 1);
        assert_eq!(summary.results[0].items[0].title, "delete.tmp");

        let filtered = app.filter_excluded_items(&[kept_item, excl_item]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].title, "delete.tmp");
    }

    #[test]
    fn facade_helpers_open_db_monitor_and_classifier() {
        let dir = tempfile::tempdir().unwrap();
        let app = test_app(dir.path());
        let db = app.open_db().unwrap();
        assert!(db.schema_version().unwrap() >= 2);
        let mut monitor = app.monitor(Duration::from_secs(1));
        assert!(monitor.sample().health <= 100);
        let classifier = app.url_classifier().unwrap();
        assert!(!classifier.classify("https://example.invalid").blocked);
    }

    #[test]
    fn process_manager_vault_quarantine_and_audit_log_integration() {
        let dir = tempfile::tempdir().unwrap();
        let app = test_app(dir.path());

        // 1. ProcessManager honors SafetyPolicy profile and dry_run default.
        let mut pm = app.process_manager();
        assert!(pm.dry_run());
        assert_eq!(pm.profile(), app.policy.profile);
        let snap = pm.snapshot();
        assert!(snap.by_pid(std::process::id()).is_some());

        // 2. SafeFolderVault init -> add -> lock -> open via app.vault -> unlock -> extract -> remove.
        let vault_dir = app.default_vault_dir();
        assert!(!SafeFolderVault::is_initialized(&vault_dir));
        let (mut vault, _recovery) = app.init_vault(&vault_dir, "vault-pass-42").unwrap();
        assert!(SafeFolderVault::is_initialized(&vault_dir));
        let secret = app.paths.temp_dir.join("keys.txt");
        std::fs::write(&secret, b"top-secret-material").unwrap();
        let item = vault.add_file(&secret).unwrap();
        assert!(!secret.exists());
        vault.lock();

        let mut reopened = app.vault(&vault_dir).unwrap();
        assert!(!reopened.is_unlocked());
        reopened.unlock("vault-pass-42").unwrap();
        let out = app.paths.temp_dir.join("keys-restored.txt");
        reopened.extract_file(&item.id, &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"top-secret-material");
        reopened.remove_item(&item.id).unwrap();
        assert!(reopened.list_items().unwrap().is_empty());

        // 3. Audited QuarantineVault + RescueManager visibility + asc-db v2 persistence.
        let threat = app.paths.temp_dir.join("malicious.bin");
        std::fs::write(&threat, b"evil-test-payload").unwrap();
        let q_entry = app
            .quarantine_file_audited("gui", &threat, "Trojan.Test.Audited")
            .unwrap();
        assert!(!threat.exists());

        let rescue = app.rescue();
        let backups = rescue.list_backups();
        assert!(
            backups
                .iter()
                .any(|b| b.id == format!("quarantine_vault/{}", q_entry.id)),
            "RescueManager must list encrypted quarantine vault entries"
        );

        let restored = app.restore_quarantined_audited("gui", &q_entry.id).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), b"evil-test-payload");

        let db = app.open_db().unwrap();
        let q_rec = db
            .quarantine_record(&q_entry.id)
            .unwrap()
            .expect("quarantine record persisted in asc-db");
        assert!(q_rec.restored);

        // 4. Direct audit logging helper.
        let row_id = app
            .log_audit(
                "cli",
                "process_terminate",
                "pid:1234",
                "dry_run_planned",
                None,
                Some(r#"{"force":false}"#),
            )
            .unwrap();
        assert!(row_id > 0);
        let audit_rows = app.recent_audit(10).unwrap();
        assert!(audit_rows.len() >= 3);
        let gui_rows = app.audit_by_actor("gui", 10).unwrap();
        assert_eq!(gui_rows.len(), 2);
    }
}
