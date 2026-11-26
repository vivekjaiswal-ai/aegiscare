use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::paths::AppPaths;

/// The scan/fix modules that appear in `ASC.log`, `ASC.exe` strings and the
/// VCL UI. The exact identifiers are preserved in [`ModuleId::key`] so logs and
/// IPC messages remain wire-compatible with the original naming.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModuleId {
    JunkFilesClean,
    RegistryFix,
    RegistryDefrag,
    MalwareRemoval,
    PrivacySweep,
    ShortcutFix,
    SoftwareHealth,
    InternetBoost,
    SystemOptimization,
    DiskDefrag,
    DiskCheck,
    HardwareHealth,
    VulnerabilityFix,
    SystemSecurity,
    InternetSecurity,
    Reinforce,
    StartupOptimize,
    DriverUpdater,
    SoftwareUpdater,
    RamClean,
    BrowserClean,
    PluginClean,
}

impl ModuleId {
    pub const ALL: [ModuleId; 16] = [
        Self::JunkFilesClean,
        Self::RegistryFix,
        Self::RegistryDefrag,
        Self::MalwareRemoval,
        Self::PrivacySweep,
        Self::ShortcutFix,
        Self::SoftwareHealth,
        Self::InternetBoost,
        Self::SystemOptimization,
        Self::DiskDefrag,
        Self::DiskCheck,
        Self::HardwareHealth,
        Self::VulnerabilityFix,
        Self::SystemSecurity,
        Self::InternetSecurity,
        Self::Reinforce,
    ];

    /// Original identifier used in logs (`FModuleInfo[wmJunkFilesClean]`) and
    /// by the IPC protocol.
    pub fn key(self) -> &'static str {
        match self {
            Self::JunkFilesClean => "wmJunkFilesClean",
            Self::RegistryFix => "wmRegistryFix",
            Self::RegistryDefrag => "wmRegistryDefrag",
            Self::MalwareRemoval => "wmMalwareRemoval",
            Self::PrivacySweep => "wmPrivacySweep",
            Self::ShortcutFix => "wmShortcutFix",
            Self::SoftwareHealth => "wmSoftwareHealth",
            Self::InternetBoost => "wmInternetBoost",
            Self::SystemOptimization => "wmSystemOptimization",
            Self::DiskDefrag => "wmDiskDefrag",
            Self::DiskCheck => "wmDiskCheck",
            Self::HardwareHealth => "wmHardwareHealth",
            Self::VulnerabilityFix => "wmVulnerabilityFix",
            Self::SystemSecurity => "wmSystemSecurity",
            Self::InternetSecurity => "wmInternetSecurity",
            Self::Reinforce => "wmReinforce",
            Self::StartupOptimize => "wmStartupOptimize",
            Self::DriverUpdater => "wmDriverUpdater",
            Self::SoftwareUpdater => "wmSoftwareUpdater",
            Self::RamClean => "wmRamClean",
            Self::BrowserClean => "wmBrowserClean",
            Self::PluginClean => "wmPluginClean",
        }
    }

    /// Localization key prefix used by `Language/*.lng`.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::JunkFilesClean => "M_JunkFiles",
            Self::RegistryFix => "M_RegistryFix",
            Self::RegistryDefrag => "M_RegistryDefrag",
            Self::MalwareRemoval => "M_MalwareRemoval",
            Self::PrivacySweep => "M_PrivacySweep",
            Self::ShortcutFix => "M_ShortcutFix",
            Self::SoftwareHealth => "M_SoftwareHealth",
            Self::InternetBoost => "M_InternetBoost",
            Self::SystemOptimization => "M_SystemOptimization",
            Self::DiskDefrag => "M_DiskDefrag",
            Self::DiskCheck => "M_DiskCheck",
            Self::HardwareHealth => "M_HardwareHealth",
            Self::VulnerabilityFix => "M_VulnerabilityFix",
            Self::SystemSecurity => "M_SystemSecurity",
            Self::InternetSecurity => "M_InternetSecurity",
            Self::Reinforce => "M_Reinforce",
            Self::StartupOptimize => "M_StartupOptimize",
            Self::DriverUpdater => "M_DriverUpdater",
            Self::SoftwareUpdater => "M_SoftwareUpdater",
            Self::RamClean => "M_RamClean",
            Self::BrowserClean => "M_BrowserClean",
            Self::PluginClean => "M_PluginClean",
        }
    }

    pub fn category(self) -> Category {
        match self {
            Self::JunkFilesClean | Self::PrivacySweep | Self::ShortcutFix => Category::Clean,
            Self::RegistryFix
            | Self::RegistryDefrag
            | Self::InternetBoost
            | Self::SystemOptimization
            | Self::DiskDefrag
            | Self::DiskCheck
            | Self::HardwareHealth => Category::Optimize,
            Self::MalwareRemoval
            | Self::SoftwareHealth
            | Self::VulnerabilityFix
            | Self::SystemSecurity
            | Self::InternetSecurity
            | Self::Reinforce => Category::Security,
            Self::StartupOptimize => Category::Optimize,
            Self::DriverUpdater | Self::SoftwareUpdater => Category::Toolbox,
            Self::RamClean | Self::BrowserClean | Self::PluginClean => Category::Clean,
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .chain([
                Self::StartupOptimize,
                Self::DriverUpdater,
                Self::SoftwareUpdater,
                Self::RamClean,
                Self::BrowserClean,
                Self::PluginClean,
            ])
            .find(|m| m.key() == key)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Category {
    Clean,
    Optimize,
    Security,
    Toolbox,
}

impl Category {
    pub fn key(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Optimize => "Optimize",
            Self::Security => "Security",
            Self::Toolbox => "Toolbox",
        }
    }
}

/// Risk / severity used by both scanning and the UI colour scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Risk {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

pub type Severity = Risk;

/// How the fixer should dispose of an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FixAction {
    DeleteFile,
    DeleteDirectory,
    EmptyRecycleBin,
    DeleteRegistryKey,
    DeleteRegistryValue,
    SetRegistryValue { name: String, value: String },
    DisableStartupItem,
    EnableStartupItem,
    StopService,
    DisableService,
    RepairShortcut { target: PathBuf },
    RunCommand { program: String, args: Vec<String> },
    Custom { handler: String },
    Noop,
}

fn one() -> u64 {
    1
}

/// A single problem discovered by a module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProblemItem {
    pub id: String,
    pub module: ModuleId,
    pub title: String,
    pub description: String,
    pub path: Option<PathBuf>,
    pub size: u64,
    /// Number of individual traces/files this grouped item represents.
    /// Most findings are one unit; privacy and cache groups can stand for
    /// thousands of files or database rows.
    #[serde(default = "one")]
    pub weight: u64,
    pub risk: Risk,
    pub fixable: bool,
    pub action: FixAction,
    pub metadata: BTreeMap<String, String>,
}

impl ProblemItem {
    pub fn new(module: ModuleId, title: impl Into<String>) -> Self {
        Self {
            id: String::new(),
            module,
            title: title.into(),
            description: String::new(),
            path: None,
            size: 0,
            weight: 1,
            risk: Risk::Low,
            fixable: true,
            action: FixAction::Noop,
            metadata: BTreeMap::new(),
        }
    }

    pub fn with_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_size(mut self, size: u64) -> Self {
        self.size = size;
        self
    }

    pub fn with_weight(mut self, weight: u64) -> Self {
        self.weight = weight.max(1);
        self
    }

    pub fn with_risk(mut self, risk: Risk) -> Self {
        self.risk = risk;
        self
    }

    pub fn with_action(mut self, action: FixAction) -> Self {
        self.action = action;
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Stable identity derived from module+location, used for ignore lists and
    /// for restoring backups.
    pub fn ensure_id(&mut self) {
        if self.id.is_empty() {
            let basis = format!(
                "{}\u{1f}{}\u{1f}{}",
                self.module.key(),
                self.title,
                self.path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_lowercase())
                    .unwrap_or_default()
            );
            self.id = crate::util::stable_id(&basis);
        }
    }
}

/// Progress callback invoked by scanners: `(module, current, total, message)`.
pub type ScanProgressFn = dyn Fn(ModuleId, u64, u64, &str) + Send + Sync;

/// Context passed to scanners.
#[derive(Clone)]
pub struct ScanContext {
    pub paths: AppPaths,
    pub config: AppConfig,
    pub edition: crate::Edition,
    /// When true no persistent state is changed; scanners may still read.
    pub dry_run: bool,
    /// The VCL UI's "Deep scan" toggle.
    pub deep: bool,
    /// Selected fixed drives, e.g. `["C:"]`.
    pub drives: Vec<String>,
    /// Only run these modules when non-empty.
    pub modules: Vec<ModuleId>,
    /// Optional progress callback: `(module, current, total, message)`.
    pub progress: Option<std::sync::Arc<ScanProgressFn>>,
    /// Cooperative cancellation flag checked by `ScanEngine` and scanners.
    pub cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for ScanContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanContext")
            .field("paths", &self.paths)
            .field("edition", &self.edition)
            .field("dry_run", &self.dry_run)
            .field("deep", &self.deep)
            .field("drives", &self.drives)
            .field("modules", &self.modules)
            .finish_non_exhaustive()
    }
}

impl ScanContext {
    pub fn new(paths: AppPaths, config: AppConfig, edition: crate::Edition) -> Self {
        let drives = paths.fixed_drives();
        Self {
            paths,
            config,
            edition,
            dry_run: false,
            deep: false,
            drives,
            modules: Vec::new(),
            progress: None,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn wants(&self, module: ModuleId) -> bool {
        self.modules.is_empty() || self.modules.contains(&module)
    }

    pub fn report(&self, module: ModuleId, current: u64, total: u64, message: &str) {
        if let Some(cb) = &self.progress {
            cb(module, current, total, message);
        }
    }
}

/// Context passed to fixers.
#[derive(Debug, Clone)]
pub struct FixContext {
    pub paths: AppPaths,
    pub config: AppConfig,
    pub edition: crate::Edition,
    pub dry_run: bool,
    /// Mirrors the original "Backup before fix" option.
    pub backup: bool,
    pub backup_dir: PathBuf,
    /// Set when the caller selected only some items.
    pub selected: Option<Vec<String>>,
}

impl FixContext {
    pub fn new(paths: AppPaths, config: AppConfig, edition: crate::Edition) -> Self {
        let backup_dir = paths.backup_dir();
        Self {
            paths,
            config,
            edition,
            dry_run: false,
            backup: true,
            backup_dir,
            selected: None,
        }
    }

    pub fn is_selected(&self, item: &ProblemItem) -> bool {
        match &self.selected {
            None => true,
            Some(ids) => ids.iter().any(|id| id == &item.id),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub module: ModuleId,
    pub items: Vec<ProblemItem>,
    pub problems: u64,
    pub bytes: u64,
    pub duration_ms: u64,
    pub deep: bool,
    pub error: Option<String>,
}

impl ScanResult {
    pub fn empty(module: ModuleId) -> Self {
        Self {
            module,
            items: Vec::new(),
            problems: 0,
            bytes: 0,
            duration_ms: 0,
            deep: false,
            error: None,
        }
    }

    pub fn finish(mut self, elapsed: Duration) -> Self {
        self.recount();
        self.duration_ms = elapsed.as_millis() as u64;
        self
    }

    /// The original UI counts "problems" separately from bytes; a grouped
    /// privacy/cache finding can stand for many individual traces.
    pub fn push(&mut self, mut item: ProblemItem) {
        item.ensure_id();
        self.items.push(item);
        self.recount();
    }

    fn recount(&mut self) {
        self.problems = self.items.iter().map(|item| item.weight.max(1)).sum();
        self.bytes = self.items.iter().map(|item| item.size).sum();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixResult {
    pub module: ModuleId,
    pub fixed: u64,
    pub failed: u64,
    pub bytes_freed: u64,
    pub backup_id: Option<String>,
    pub fixed_items: Vec<String>,
    pub errors: Vec<String>,
    pub duration_ms: u64,
}

impl FixResult {
    pub fn new(module: ModuleId) -> Self {
        Self {
            module,
            fixed: 0,
            failed: 0,
            bytes_freed: 0,
            backup_id: None,
            fixed_items: Vec::new(),
            errors: Vec::new(),
            duration_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub results: Vec<ScanResult>,
    pub total_problems: u64,
    pub total_bytes: u64,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub finished_at: chrono::DateTime<chrono::Utc>,
    pub deep: bool,
}

impl ScanSummary {
    pub fn from_results(
        results: Vec<ScanResult>,
        started_at: chrono::DateTime<chrono::Utc>,
        deep: bool,
    ) -> Self {
        let total_problems = results.iter().map(|r| r.problems).sum();
        let total_bytes = results.iter().map(|r| r.bytes).sum();
        Self {
            results,
            total_problems,
            total_bytes,
            started_at,
            finished_at: chrono::Utc::now(),
            deep,
        }
    }

    pub fn counts(&self) -> (u64, u64, u64) {
        let mut cleaned = 0u64;
        let mut optimized = 0u64;
        let mut security = 0u64;
        for r in &self.results {
            match r.module.category() {
                Category::Clean => cleaned += r.problems,
                Category::Optimize => optimized += r.problems,
                Category::Security => security += r.problems,
                Category::Toolbox => {}
            }
        }
        (cleaned, optimized, security)
    }

    /// Mirrors `GetCleanedCount`, `GetOptimizedCount`, `GetSecurityCount` in
    /// `ASC.log`.
    pub fn log_line(&self) -> String {
        let (c, o, s) = self.counts();
        format!("CleanedCount({c}) OptimizedCount({o}) SecurityCount({s})")
    }
}

/// A scan/fix module.
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub trait ScanModule: Send + Sync {
    fn id(&self) -> ModuleId;
    fn scan(&self, ctx: &ScanContext) -> crate::Result<ScanResult>;
    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> crate::Result<FixResult> {
        let _ = (items, ctx);
        Err(crate::AscError::Unsupported(format!(
            "fix not implemented for {}",
            self.id().key()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weighted_items_contribute_to_problem_total() {
        let mut result = ScanResult::empty(ModuleId::PrivacySweep);
        let mut grouped = ProblemItem::new(ModuleId::PrivacySweep, "cache group");
        grouped.weight = 9_192;
        result.push(grouped);
        result.push(ProblemItem::new(ModuleId::PrivacySweep, "single trace"));
        assert_eq!(result.problems, 9_193);
        assert_eq!(result.problems, 9_193);
    }

    #[test]
    fn counts_match_observed_dashboard_split() {
        let mut results = Vec::new();
        for (module, n) in [
            (ModuleId::JunkFilesClean, 2),
            (ModuleId::PrivacySweep, 3),
            (ModuleId::ShortcutFix, 1),
            (ModuleId::RegistryFix, 4),
            (ModuleId::InternetBoost, 5),
            (ModuleId::MalwareRemoval, 6),
            (ModuleId::SoftwareHealth, 7),
        ] {
            let mut r = ScanResult::empty(module);
            for i in 0..n {
                r.push(ProblemItem::new(module, format!("item {i}")));
            }
            results.push(r);
        }
        let now = chrono::Utc::now();
        let summary = ScanSummary::from_results(results, now, false);
        // Observed ASC.log: CleanedCount = Junk + Privacy + Shortcut,
        // OptimizedCount = RegistryFix + InternetBoost,
        // SecurityCount = Malware + SoftwareHealth.
        assert_eq!(summary.counts(), (6, 9, 13));
        assert_eq!(summary.total_problems, 28);
    }

    #[test]
    fn registry_fix_is_optimize_category() {
        assert_eq!(ModuleId::RegistryFix.category(), Category::Optimize);
        assert_eq!(ModuleId::InternetBoost.category(), Category::Optimize);
        assert_eq!(ModuleId::MalwareRemoval.category(), Category::Security);
    }
}
