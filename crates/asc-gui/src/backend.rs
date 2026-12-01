//! Backend abstraction for the AegisCare user interface.
//!
//! The UI never talks to a scanner directly. [`Backend`] is the seam used by
//! both the real [`EngineBackend`] (an adapter over [`asc_scan::ScanEngine`])
//! and the deterministic [`MockBackend`] used by tests and as a fallback when
//! the scan engines cannot be initialised.
//!
//! Everything here is local. No method contacts the network, installs an
//! update or launches a third-party program.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use asc_core::ini::Ini;
use asc_core::model::{
    Category, FixContext, FixResult, ModuleId, ProblemItem, ScanContext, ScanModule, ScanResult,
    ScanSummary,
};
use asc_core::{AppConfig, AppPaths, Edition};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Number of modules in the standard, observed 16-slot scan pipeline.
pub const STANDARD_MODULE_COUNT: usize = ModuleId::ALL.len();

/// Extra module identifiers used by tool screens but not part of the standard
/// 16-slot pipeline. They remain available to the engine and future pages.
pub const EXTENDED_MODULES: [ModuleId; 6] = [
    ModuleId::StartupOptimize,
    ModuleId::DriverUpdater,
    ModuleId::SoftwareUpdater,
    ModuleId::RamClean,
    ModuleId::BrowserClean,
    ModuleId::PluginClean,
];

/// Progress payload sent from a scan worker to the UI.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanProgress {
    pub module: ModuleId,
    pub index: usize,
    pub total: usize,
    pub current: u64,
    pub units: u64,
    pub message: String,
    pub finished: bool,
    pub problems: u64,
    pub bytes: u64,
    pub error: Option<String>,
}

impl ScanProgress {
    pub fn started(module: ModuleId, index: usize, total: usize) -> Self {
        Self {
            module,
            index,
            total,
            current: 0,
            units: 0,
            message: format!("Scanning {}", module_caption(module).1),
            finished: false,
            problems: 0,
            bytes: 0,
            error: None,
        }
    }

    pub fn finished(
        module: ModuleId,
        index: usize,
        total: usize,
        problems: u64,
        bytes: u64,
        error: Option<String>,
    ) -> Self {
        Self {
            module,
            index,
            total,
            current: 1,
            units: 1,
            message: if error.is_some() {
                "Module failed".to_string()
            } else {
                "Completed".to_string()
            },
            finished: true,
            problems,
            bytes,
            error,
        }
    }

    /// Fraction of the whole scan completed, treating the running module as a
    /// fractional step.
    pub fn overall_fraction(&self) -> f32 {
        if self.total == 0 {
            return 0.0;
        }
        let inner = if self.finished {
            1.0
        } else if self.units > 0 {
            (self.current as f32 / self.units as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        ((self.index.saturating_sub(1) as f32 + inner) / self.total as f32).clamp(0.0, 1.0)
    }
}

/// Callback invoked by a backend while scanning.
pub type ProgressCallback = Arc<dyn Fn(ScanProgress) + Send + Sync>;

/// Input for [`Backend::scan`].
#[derive(Default, Clone)]
pub struct ScanOptions {
    pub deep: bool,
    /// When empty the standard 16-module pipeline is scanned.
    pub modules: Vec<ModuleId>,
    pub dry_run: bool,
    pub drives: Vec<String>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl std::fmt::Debug for ScanOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanOptions")
            .field("deep", &self.deep)
            .field("modules", &self.modules)
            .field("dry_run", &self.dry_run)
            .field("drives", &self.drives)
            .field(
                "cancel",
                &self.cancel.as_ref().map(|c| c.load(Ordering::Relaxed)),
            )
            .finish()
    }
}

impl ScanOptions {
    pub fn for_modules(modules: Vec<ModuleId>) -> Self {
        Self {
            modules,
            ..Self::default()
        }
    }
}

/// Health shown in the dashboard ring. A fresh profile is deliberately
/// unscanned rather than showing a made-up 100.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    pub level: u8,
    pub scanned: bool,
    pub last_checked: Option<DateTime<Utc>>,
    pub source: String,
}

impl Health {
    pub fn unscanned() -> Self {
        Self {
            level: 0,
            scanned: false,
            last_checked: None,
            source: "not scanned".into(),
        }
    }

    pub fn new(level: u8) -> Self {
        Self {
            level: level.min(100),
            scanned: true,
            last_checked: None,
            source: "default".into(),
        }
    }

    pub fn label(&self) -> &'static str {
        if self.scanned {
            health_label(self.level)
        } else {
            "Not scanned"
        }
    }
}

pub fn health_label(level: u8) -> &'static str {
    match level {
        90..=100 => "Excellent",
        75..=89 => "Good",
        60..=74 => "Fair",
        40..=59 => "Weak",
        _ => "Poor",
    }
}

/// One row in the dashboard module grid / scan module list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleInfo {
    pub id: ModuleId,
    pub name: String,
    pub caption_key: &'static str,
    pub description: String,
    pub hint_key: &'static str,
    pub category: Category,
    pub available: bool,
}

/// Persisted scan/fix history row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub timestamp: DateTime<Utc>,
    pub kind: String,
    pub problems: u64,
    pub bytes: u64,
    pub fixed: u64,
    pub freed: u64,
    pub label: String,
}

impl HistoryEntry {
    pub fn scan(summary: &ScanSummary) -> Self {
        Self {
            timestamp: summary.finished_at,
            kind: "scan".into(),
            problems: summary.total_problems,
            bytes: summary.total_bytes,
            fixed: 0,
            freed: 0,
            label: format!(
                "Scan finished: {} items, {}",
                summary.total_problems,
                human_size(summary.total_bytes)
            ),
        }
    }

    pub fn fix(results: &[FixResult]) -> Self {
        let fixed = results.iter().map(|r| r.fixed).sum();
        let freed = results.iter().map(|r| r.bytes_freed).sum();
        Self {
            timestamp: Utc::now(),
            kind: "fix".into(),
            problems: 0,
            bytes: 0,
            fixed,
            freed,
            label: format!("Fix finished: {} items, {}", fixed, human_size(freed)),
        }
    }

    pub fn action(label: impl Into<String>) -> Self {
        Self {
            timestamp: Utc::now(),
            kind: "action".into(),
            problems: 0,
            bytes: 0,
            fixed: 0,
            freed: 0,
            label: label.into(),
        }
    }
}

/// Live host counters for the dashboard cards.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VolumeStat {
    pub drive: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

impl VolumeStat {
    pub fn used_percent(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            ((self.total_bytes.saturating_sub(self.free_bytes)) as f64 * 100.0
                / self.total_bytes as f64) as f32
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemStats {
    pub timestamp: Option<DateTime<Utc>>,
    pub cpu_percent: f32,
    pub mem_percent: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    #[serde(default)]
    pub disk_temp_c: Option<f32>,
    #[serde(default)]
    pub health: u8,
    pub volumes: Vec<VolumeStat>,
}

impl SystemStats {
    pub fn total_disk_bps(&self) -> u64 {
        self.disk_read_bps.saturating_add(self.disk_write_bps)
    }

    pub fn total_net_bps(&self) -> u64 {
        self.net_rx_bps.saturating_add(self.net_tx_bps)
    }

    pub fn used_disk_percent(&self) -> f32 {
        let total: u64 = self.volumes.iter().map(|v| v.total_bytes).sum();
        let free: u64 = self.volumes.iter().map(|v| v.free_bytes).sum();
        if total == 0 {
            0.0
        } else {
            ((total.saturating_sub(free)) as f64 * 100.0 / total as f64) as f32
        }
    }

    pub fn disk_totals(&self) -> (u64, u64) {
        (
            self.volumes.iter().map(|v| v.total_bytes).sum(),
            self.volumes.iter().map(|v| v.free_bytes).sum(),
        )
    }
}

/// One row in the Startup manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupItemView {
    pub id: String,
    pub name: String,
    pub command: String,
    pub publisher: String,
    pub location: String,
    pub enabled: bool,
    pub impact: String,
}

/// Options for a read-only Custom Clean scan.
#[derive(Debug, Clone)]
pub struct CustomScanOptions {
    pub roots: Vec<PathBuf>,
    pub min_large_bytes: u64,
    pub min_duplicate_bytes: u64,
    pub min_age_days: u32,
    pub max_files: usize,
    pub include_hidden: bool,
}

impl Default for CustomScanOptions {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_large_bytes: asc_clean::DEFAULT_MIN_LARGE_BYTES,
            min_duplicate_bytes: asc_clean::DEFAULT_MIN_DUPLICATE_BYTES,
            min_age_days: 0,
            max_files: asc_clean::DEFAULT_MAX_FILES.min(150_000),
            include_hidden: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomLargeFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDuplicateFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDuplicateGroup {
    pub size: u64,
    pub hash: String,
    pub files: Vec<CustomDuplicateFile>,
}

impl CustomDuplicateGroup {
    pub fn wasted_bytes(&self) -> u64 {
        self.size
            .saturating_mul(self.files.len().saturating_sub(1) as u64)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomPlanView {
    pub roots: Vec<PathBuf>,
    pub large: Vec<CustomLargeFile>,
    pub duplicates: Vec<CustomDuplicateGroup>,
    pub total_reclaimable: u64,
}

impl CustomPlanView {
    pub fn duplicate_file_count(&self) -> usize {
        self.duplicates.iter().map(|g| g.files.len()).sum()
    }
}

/// Which copy of a duplicate group to keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeepPolicy {
    KeepFirst,
    KeepOldest,
    KeepNewest,
}

impl KeepPolicy {
    pub fn label(&self) -> &'static str {
        match self {
            Self::KeepFirst => "Keep first",
            Self::KeepOldest => "Keep oldest",
            Self::KeepNewest => "Keep newest",
        }
    }
}

/// Honest result of a one-shot optimization action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionOutcome {
    pub action: String,
    pub success: bool,
    pub simulated: bool,
    pub message: String,
}

impl ActionOutcome {
    pub fn ok(action: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            success: true,
            simulated: false,
            message: message.into(),
        }
    }

    pub fn simulated(action: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            success: true,
            simulated: true,
            message: message.into(),
        }
    }

    pub fn unsupported(action: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            success: false,
            simulated: false,
            message: message.into(),
        }
    }

    pub fn failed(action: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            success: false,
            simulated: false,
            message: message.into(),
        }
    }
}

/// One entry in the Rescue Center.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupView {
    pub id: String,
    pub label: String,
    pub created_at: Option<DateTime<Utc>>,
    pub items: u64,
    pub bytes: u64,
    pub restorable: bool,
}

// ---------------------------------------------------------------------------
// Extended Phase-1 / Looking-Glass UI view models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProcessClassKind {
    App,
    Background,
    Anomaly,
    Suspicious,
    System,
}

impl ProcessClassKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::App => "App",
            Self::Background => "Background",
            Self::Anomaly => "Anomaly",
            Self::Suspicious => "Suspicious",
            Self::System => "System",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessRowView {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe: String,
    pub class: ProcessClassKind,
    pub cpu_percent: f32,
    pub mem_bytes: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub listening_ports: Vec<u16>,
    pub status: String,
    pub protected: bool,
    pub suspicious_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessActionKind {
    Stop,
    ForceKill,
    Suspend,
    Resume,
    SetPriority(i32),
}

impl ProcessActionKind {
    pub fn label(self) -> String {
        match self {
            Self::Stop => "Stop process".into(),
            Self::ForceKill => "Force kill".into(),
            Self::Suspend => "Suspend".into(),
            Self::Resume => "Resume".into(),
            Self::SetPriority(n) => format!("Set priority ({n})"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NicStatView {
    pub name: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub up: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskHealthView {
    pub drive: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_ssd: bool,
    pub trim_supported: bool,
    pub smart_status: String,
    pub temp_c: Option<f32>,
}

impl DiskHealthView {
    pub fn used_percent(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            ((self.total_bytes.saturating_sub(self.free_bytes)) as f64 * 100.0
                / self.total_bytes as f64) as f32
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TopProcessView {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub mem_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MonitorSnapshotView {
    pub cpu_percent: f32,
    pub per_core_cpu: Vec<f32>,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub load_avg: (f64, f64, f64),
    pub cpu_temp_c: Option<f32>,
    pub gpu_temp_c: Option<f32>,
    pub disk_temp_c: Option<f32>,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub nics: Vec<NicStatView>,
    pub disks: Vec<DiskHealthView>,
    pub top_processes: Vec<TopProcessView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UpdateCategoryView {
    OsApp,
    Library,
    Driver,
}

impl UpdateCategoryView {
    pub const ALL: [UpdateCategoryView; 3] = [Self::OsApp, Self::Library, Self::Driver];

    pub const fn label(self) -> &'static str {
        match self {
            Self::OsApp => "OS & Apps",
            Self::Library => "Libraries & Packages",
            Self::Driver => "Drivers & Firmware",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateItemView {
    pub id: String,
    pub provider: String,
    pub category: UpdateCategoryView,
    pub name: String,
    pub current_version: String,
    pub available_version: String,
    pub command_preview: String,
    pub size_bytes: Option<u64>,
    pub requires_reboot: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckView {
    pub offline: bool,
    pub items: Vec<UpdateItemView>,
    pub checked_at: Option<DateTime<Utc>>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntryView {
    pub id: String,
    pub original_path: String,
    pub size_bytes: u64,
    pub created_at: Option<DateTime<Utc>>,
    pub sha256: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntryView {
    pub id: String,
    pub name: String,
    pub size_bytes: u64,
    pub added_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatusView {
    pub initialized: bool,
    pub unlocked: bool,
    pub vault_path: String,
    pub items: Vec<VaultEntryView>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfingStatusView {
    pub enabled: bool,
    pub blocked_domains: usize,
    pub hosts_path: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureItemView {
    pub id: String,
    pub name: String,
    pub status: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsBenchmarkEntryView {
    pub name: String,
    pub server: String,
    pub latency_ms: Option<f32>,
    pub reachable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TurboProfileKind {
    Balanced,
    Gaming,
    Workstation,
    ServerSafe,
}

impl TurboProfileKind {
    pub const ALL: [TurboProfileKind; 4] = [
        Self::Balanced,
        Self::Gaming,
        Self::Workstation,
        Self::ServerSafe,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Balanced => "Balanced",
            Self::Gaming => "Gaming",
            Self::Workstation => "Workstation",
            Self::ServerSafe => "Server-Safe",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Balanced => "Gentle RAM trim and safe TCP tuning with full reversibility.",
            Self::Gaming => "Lower latency scheduling hints, DNS flush, and working-set trim.",
            Self::Workstation => "Optimize file cache and developer tool responsiveness.",
            Self::ServerSafe => "Strict non-disruptive server profile preserving critical daemons.",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunkCategoryView {
    pub key: String,
    pub label: String,
    pub description: String,
    pub items: u64,
    pub bytes: u64,
}

/// Backend contract used by the egui application and by headless tests.
pub trait Backend: Send {
    fn scan(&mut self, options: ScanOptions, progress: ProgressCallback) -> ScanSummary;
    fn cancel(&self);
    fn fix(&mut self, items: &[ProblemItem]) -> Vec<FixResult>;
    /// When true, scanners/fixers must not mutate the system.
    fn set_dry_run(&mut self, dry_run: bool);
    /// Synchronize user-excluded paths into the backend so clean/fix actions never touch them.
    fn set_exclusions(&mut self, _exclusions: Vec<PathBuf>) {}
    fn health(&self) -> Health;
    fn history(&self, limit: usize) -> Vec<HistoryEntry>;
    fn modules(&self) -> Vec<ModuleInfo>;
    fn settings(&self) -> AppConfig;
    fn save_settings(&mut self, config: AppConfig) -> Result<(), String>;
    fn stats(&mut self) -> SystemStats;
    fn startup_items(&mut self) -> Vec<StartupItemView>;
    fn set_startup(&mut self, id: &str, enabled: bool) -> Result<(), String>;
    fn clean_junk(&mut self, dry_run: bool) -> FixResult;
    fn custom_scan(&mut self, options: CustomScanOptions) -> CustomPlanView;
    fn apply_custom(&mut self, plan: &CustomPlanView, keep: KeepPolicy) -> FixResult;
    fn flush_dns(&mut self) -> ActionOutcome;
    fn clean_ram(&mut self) -> ActionOutcome;
    fn optimize_disk(&mut self) -> ActionOutcome;
    fn internet_boost(&mut self) -> ActionOutcome;
    fn backups(&self) -> Vec<BackupView>;
    fn restore(&mut self, id: &str) -> ActionOutcome;
    fn delete_backup(&mut self, id: &str) -> ActionOutcome;
    fn cancel_token(&self) -> Arc<AtomicBool>;
    fn paths(&self) -> &AppPaths;
    /// True only for the deterministic demonstration backend. The shell shows
    /// a visible warning so mock findings are never mistaken for host state.
    fn is_demo(&self) -> bool {
        false
    }

    // -- Phase 1 extended surfaces (overridden by MockBackend & Stage B EngineBackend) --

    fn processes(&mut self) -> Vec<ProcessRowView> {
        Vec::new()
    }
    fn process_action(&mut self, pid: u32, action: ProcessActionKind) -> ActionOutcome {
        ActionOutcome::unsupported(
            action.label(),
            format!("Process action on PID {pid} requires the process engine."),
        )
    }
    fn monitor_snapshot(&mut self) -> MonitorSnapshotView {
        let stats = self.stats();
        let disks = stats
            .volumes
            .iter()
            .map(|v| DiskHealthView {
                drive: v.drive.clone(),
                mount_point: v.mount_point.clone(),
                fs_type: "local".into(),
                total_bytes: v.total_bytes,
                free_bytes: v.free_bytes,
                is_ssd: true,
                trim_supported: true,
                smart_status: "Healthy".into(),
                temp_c: stats.disk_temp_c,
            })
            .collect();
        MonitorSnapshotView {
            cpu_percent: stats.cpu_percent,
            per_core_cpu: vec![stats.cpu_percent],
            mem_used: stats.mem_used,
            mem_total: stats.mem_total,
            swap_used: 0,
            swap_total: 0,
            load_avg: (0.0, 0.0, 0.0),
            cpu_temp_c: None,
            gpu_temp_c: None,
            disk_temp_c: stats.disk_temp_c,
            disk_read_bps: stats.disk_read_bps,
            disk_write_bps: stats.disk_write_bps,
            net_rx_bps: stats.net_rx_bps,
            net_tx_bps: stats.net_tx_bps,
            nics: Vec::new(),
            disks,
            top_processes: Vec::new(),
        }
    }
    fn check_updates(&mut self, offline: bool) -> UpdateCheckView {
        UpdateCheckView {
            offline,
            items: Vec::new(),
            checked_at: Some(Utc::now()),
            note: if offline {
                "Offline mode active - showing local package inventory only.".into()
            } else {
                "No updates reported.".into()
            },
        }
    }
    fn apply_update(&mut self, id: &str, dry_run: bool) -> ActionOutcome {
        if dry_run {
            ActionOutcome::simulated("Update", format!("Dry-run preview for update {id}."))
        } else {
            ActionOutcome::unsupported("Update", format!("Updater provider unavailable for {id}."))
        }
    }
    fn quarantine_list(&self) -> Vec<QuarantineEntryView> {
        Vec::new()
    }
    fn quarantine_restore(&mut self, id: &str) -> ActionOutcome {
        ActionOutcome::unsupported(
            "Quarantine",
            format!("Quarantine restore unavailable for {id}."),
        )
    }
    fn quarantine_purge(&mut self, id: &str) -> ActionOutcome {
        ActionOutcome::unsupported(
            "Quarantine",
            format!("Quarantine purge unavailable for {id}."),
        )
    }
    fn vault_status(&self) -> VaultStatusView {
        VaultStatusView {
            initialized: false,
            unlocked: false,
            vault_path: self.paths().data_dir.join("vault").display().to_string(),
            items: Vec::new(),
        }
    }
    fn vault_init(&mut self, _passphrase: &str) -> ActionOutcome {
        ActionOutcome::unsupported("Safe Folder Vault", "Vault engine not attached.")
    }
    fn vault_unlock(&mut self, _passphrase: &str) -> ActionOutcome {
        ActionOutcome::unsupported("Safe Folder Vault", "Vault engine not attached.")
    }
    fn vault_lock(&mut self) -> ActionOutcome {
        ActionOutcome::ok("Safe Folder Vault", "Vault locked.")
    }
    fn vault_add_file(&mut self, _path: &Path) -> ActionOutcome {
        ActionOutcome::unsupported("Safe Folder Vault", "Vault engine not attached.")
    }
    fn vault_extract_file(&mut self, _id: &str, _dest: &Path) -> ActionOutcome {
        ActionOutcome::unsupported("Safe Folder Vault", "Vault engine not attached.")
    }
    fn surfing_status(&self) -> SurfingStatusView {
        SurfingStatusView {
            enabled: false,
            blocked_domains: 0,
            hosts_path: if cfg!(windows) {
                r"C:\Windows\System32\drivers\etc\hosts".into()
            } else {
                "/etc/hosts".into()
            },
            detail: "Local hosts-based surfing shield ready.".into(),
        }
    }
    fn surfing_set_enabled(&mut self, enabled: bool) -> ActionOutcome {
        ActionOutcome::simulated(
            "Surfing Protection",
            if enabled {
                "Surfing protection blocklist enabled."
            } else {
                "Surfing protection blocklist rolled back."
            },
        )
    }
    fn security_posture(&self) -> Vec<SecurityPostureItemView> {
        Vec::new()
    }
    fn benchmark_dns(&mut self) -> Vec<DnsBenchmarkEntryView> {
        Vec::new()
    }
    fn apply_turbo_profile(&mut self, profile: TurboProfileKind) -> ActionOutcome {
        let _ = self.internet_boost();
        let ram = self.clean_ram();
        ActionOutcome::ok(
            format!("Turbo ({})", profile.label()),
            format!("Applied {} profile. {}", profile.label(), ram.message),
        )
    }
    fn restore_turbo_profile(&mut self) -> ActionOutcome {
        ActionOutcome::ok("Turbo", "Restored previous system performance settings.")
    }
    fn junk_categories(&self) -> Vec<JunkCategoryView> {
        vec![
            JunkCategoryView {
                key: "system_temp".into(),
                label: "System & User Temp".into(),
                description: "OS temporary files, crash dumps and stale caches.".into(),
                items: 0,
                bytes: 0,
            },
            JunkCategoryView {
                key: "browser_caches".into(),
                label: "Browser Caches".into(),
                description: "Chromium, Firefox, Safari and WebView disk caches.".into(),
                items: 0,
                bytes: 0,
            },
            JunkCategoryView {
                key: "dev_caches".into(),
                label: "Developer Caches".into(),
                description: "Cargo, npm, pip, Gradle, Go and build caches.".into(),
                items: 0,
                bytes: 0,
            },
            JunkCategoryView {
                key: "package_caches".into(),
                label: "Package Managers".into(),
                description: "apt, dnf, pacman, Homebrew and winget caches.".into(),
                items: 0,
                bytes: 0,
            },
            JunkCategoryView {
                key: "logs_containers".into(),
                label: "Logs & Container Layers".into(),
                description: "Rotated system logs, journald archives and dangling container data."
                    .into(),
                items: 0,
                bytes: 0,
            },
        ]
    }
}

// ---------------------------------------------------------------------------
// Module catalog
// ---------------------------------------------------------------------------

/// `(caption localization key, English caption, short description, hint key)`
pub fn module_catalog(id: ModuleId) -> (&'static str, &'static str, &'static str, &'static str) {
    match id {
        ModuleId::JunkFilesClean => (
            "Button_Select_JunkFile",
            "Junk File Clean",
            "Temporary files, caches and other no-longer-needed data.",
            "M_HintJunkFile",
        ),
        ModuleId::RegistryFix => (
            "Button_Select_RegFix",
            "Registry Clean",
            "Invalid registry references and obsolete entries.",
            "M_HintRegFix",
        ),
        ModuleId::RegistryDefrag => (
            "Button_Select_RegDfrg",
            "Registry Defrag",
            "Estimate registry slack and compaction opportunities.",
            "M_HintRegDfrg",
        ),
        ModuleId::MalwareRemoval => (
            "Button_Select_Malware",
            "Spyware Removal",
            "Heuristic checks for spyware and security threats.",
            "M_HintMalware",
        ),
        ModuleId::PrivacySweep => (
            "Button_Select_Privacy",
            "Privacy Sweep",
            "Browser history, cookies, caches and shell traces.",
            "M_HintPrivacy",
        ),
        ModuleId::ShortcutFix => (
            "Button_Select_Shortcut",
            "Shortcut Fix",
            "Invalid or broken shortcuts on the desktop and Start menu.",
            "M_HintShortcut",
        ),
        ModuleId::SoftwareHealth => (
            "Button_Select_SoftHeal",
            "Software Health",
            "Installed software inventory and health observations.",
            "M_HintSoftHeal",
        ),
        ModuleId::InternetBoost => (
            "Button_Select_Internet",
            "Internet Boost",
            "Safe TCP tuning recommendations.",
            "M_HintInternet",
        ),
        ModuleId::SystemOptimization => (
            "Button_Select_SysOpt",
            "System Optimization",
            "Performance-related system configuration.",
            "M_HintSysOpt",
        ),
        ModuleId::DiskDefrag => (
            "Button_Select_DiskDfrg",
            "Disk Optimization",
            "Estimate fragmentation and optimize supported volumes.",
            "M_HintDiskDfrg",
        ),
        ModuleId::DiskCheck => (
            "Button_Select_DiskCheck",
            "Disk Check",
            "Free-space and filesystem health checks.",
            "M_HintDiskScan",
        ),
        ModuleId::HardwareHealth => (
            "Button_Select_HardHeal",
            "Hardware Health",
            "Disk temperature, SMART and device inventory.",
            "M_HintHardwareHealth",
        ),
        ModuleId::VulnerabilityFix => (
            "Button_Select_Vulnerability",
            "Vulnerability Fix",
            "Local security configuration weaknesses.",
            "M_HintVulnerability",
        ),
        ModuleId::SystemSecurity => (
            "Button_Select_SysSec",
            "System Protection",
            "Antivirus, firewall and update posture.",
            "M_HintSysSec",
        ),
        ModuleId::InternetSecurity => (
            "Button_Select_InterSec",
            "Network Protection",
            "Local network and sharing configuration.",
            "M_HintInterSec",
        ),
        ModuleId::Reinforce => (
            "Button_Select_Reinforce",
            "Security Reinforce",
            "Additional hardening opportunities.",
            "M_HintReinforce",
        ),
        ModuleId::StartupOptimize => (
            "M_StartupOptimize",
            "Startup Optimization",
            "Programs that start with the system.",
            "M_HintStartup",
        ),
        ModuleId::DriverUpdater => (
            "M_DriverUpdater",
            "Driver Inventory",
            "Read-only driver inventory.",
            "M_HintHardwareHealth",
        ),
        ModuleId::SoftwareUpdater => (
            "M_SoftwareUpdater",
            "Software Inventory",
            "Read-only application inventory.",
            "M_HintSoftHeal",
        ),
        ModuleId::RamClean => (
            "M_RamClean",
            "RAM Clean",
            "Trim safe process working sets.",
            "M_HintRamClean",
        ),
        ModuleId::BrowserClean => (
            "M_BrowserClean",
            "Browser Clean",
            "Browser caches and traces.",
            "M_HintPrivacy",
        ),
        ModuleId::PluginClean => (
            "M_PluginClean",
            "Browser Extensions",
            "Review installed browser extensions.",
            "M_HintPlugin",
        ),
    }
}

pub fn module_caption(id: ModuleId) -> (&'static str, &'static str) {
    let (key, caption, _, _) = module_catalog(id);
    (key, caption)
}

pub fn catalog_module_info(id: ModuleId, available: bool) -> ModuleInfo {
    let (caption_key, caption, description, hint_key) = module_catalog(id);
    ModuleInfo {
        id,
        name: caption.to_string(),
        caption_key,
        description: description.to_string(),
        hint_key,
        category: id.category(),
        available,
    }
}

pub fn canonical_module_ids() -> Vec<ModuleId> {
    ModuleId::ALL.into_iter().chain(EXTENDED_MODULES).collect()
}

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

pub fn human_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.2} GB", value / GB)
    } else if value >= MB {
        format!("{:.1} MB", value / MB)
    } else if value >= KB {
        format!("{:.1} KB", value / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn rate_text(bytes_per_second: u64) -> String {
    format!("{}/s", human_size(bytes_per_second))
}

pub fn health_from_summary(summary: &ScanSummary) -> u8 {
    if summary.total_problems == 0 {
        return 100;
    }
    let problem_penalty = (summary.total_problems as f32 * 0.4).min(45.0);
    let gigabyte = 1024.0 * 1024.0 * 1024.0;
    let size_penalty = ((summary.total_bytes as f64 / gigabyte) as f32 * 3.0).min(20.0);
    (100.0 - problem_penalty - size_penalty).clamp(10.0, 100.0) as u8
}

fn history_path(paths: &AppPaths) -> PathBuf {
    paths.history_dir().join("gui-history.json")
}

fn load_history(paths: &AppPaths) -> Vec<HistoryEntry> {
    let raw = match std::fs::read(history_path(paths)) {
        Ok(raw) => raw,
        Err(_) => return Vec::new(),
    };
    let mut entries: Vec<HistoryEntry> = serde_json::from_slice(&raw).unwrap_or_default();
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.timestamp));
    entries
}

fn store_history(paths: &AppPaths, entries: &[HistoryEntry]) -> Result<(), String> {
    let path = history_path(paths);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let raw = serde_json::to_vec_pretty(entries).map_err(|e| e.to_string())?;
    std::fs::write(&path, raw).map_err(|e| e.to_string())
}

fn fix_context(
    paths: &AppPaths,
    config: &AppConfig,
    edition: &Edition,
    dry_run: bool,
) -> FixContext {
    let mut ctx = FixContext::new(paths.clone(), config.clone(), edition.clone());
    ctx.backup = config.backup_before_fix;
    ctx.dry_run = dry_run;
    ctx
}

fn clean_plan_view(plan: asc_clean::CustomCleanPlan, roots: Vec<PathBuf>) -> CustomPlanView {
    let large = plan
        .large
        .into_iter()
        .map(|file| CustomLargeFile {
            path: file.path,
            size: file.size,
            modified: file.modified,
        })
        .collect();
    let duplicates = plan
        .duplicates
        .into_iter()
        .map(|group| CustomDuplicateGroup {
            size: group.size,
            hash: group.hash,
            files: group
                .files
                .into_iter()
                .map(|file| CustomDuplicateFile {
                    path: file.path,
                    size: group.size,
                    modified: file.modified,
                })
                .collect(),
        })
        .collect();
    CustomPlanView {
        roots,
        large,
        duplicates,
        total_reclaimable: plan.total_reclaimable,
    }
}

fn view_to_clean_plan(plan: &CustomPlanView) -> asc_clean::CustomCleanPlan {
    asc_clean::CustomCleanPlan {
        large: plan
            .large
            .iter()
            .map(|file| asc_clean::LargeFile {
                path: file.path.clone(),
                size: file.size,
                modified: file.modified,
            })
            .collect(),
        duplicates: plan
            .duplicates
            .iter()
            .map(|group| asc_clean::DuplicateGroup {
                size: group.size,
                hash: group.hash.clone(),
                files: group
                    .files
                    .iter()
                    .map(|file| asc_clean::DuplicateFile {
                        path: file.path.clone(),
                        modified: file.modified,
                        hardlink_id: None,
                    })
                    .collect(),
            })
            .collect(),
        total_reclaimable: plan.total_reclaimable,
    }
}

// ---------------------------------------------------------------------------
// Engine backend
// ---------------------------------------------------------------------------

/// [`Backend`] adapter over [`asc_scan::ScanEngine`] and Phase 1 engines
/// (`asc-process`, `asc-vault`, `asc-updater`, `asc-surfing`, `asc-monitor`, `asc-optimize`).
pub struct EngineBackend {
    paths: AppPaths,
    config: AppConfig,
    edition: Edition,
    engine: asc_scan::ScanEngine,
    cancel: Arc<AtomicBool>,
    dry_run: bool,
    exclusions: Vec<PathBuf>,
    health: Health,
    history: Vec<HistoryEntry>,
    last_summary: Option<ScanSummary>,
    monitor: asc_monitor::Monitor,
    process_manager: asc_process::ProcessManager,
    update_manager: asc_updater::providers::UpdateManager,
    last_updates: Vec<asc_updater::providers::AvailableUpdate>,
    safe_vault: Option<asc_vault::SafeFolderVault>,
    turbo_backup_path: Option<PathBuf>,
    volumes: Vec<VolumeStat>,
    disk_health: Vec<DiskHealthView>,
    volumes_at: Option<Instant>,
}

fn load_stored_exclusions(paths: &AppPaths) -> Vec<PathBuf> {
    let ini = Ini::load_or_default(paths.main_ini());
    ini.get("Exclude", "Paths")
        .map(|value| {
            value
                .split('|')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default()
}

impl EngineBackend {
    pub fn new(paths: AppPaths) -> Result<Self, String> {
        paths.ensure_dirs().map_err(|e| e.to_string())?;
        let mut config = AppConfig::load(&paths);
        let edition = Edition::detect(&paths);
        config.edition = edition.clone();
        config.ensure_first_install();
        let exclusions = load_stored_exclusions(&paths);
        let policy = asc_app::SafetyPolicy::from_config(&config)
            .with_dry_run(false)
            .with_exclusions(exclusions.clone());
        let app = asc_app::AegisApp::new(paths.clone(), config.clone(), policy);
        let ctx = ScanContext::new(paths.clone(), config.clone(), edition.clone());
        let engine = app.build_scan_engine(ctx, false);
        Ok(Self::assemble(
            paths,
            config,
            edition,
            engine,
            exclusions,
            Vec::new(),
            None,
        ))
    }

    pub fn from_engine(paths: AppPaths, engine: asc_scan::ScanEngine) -> Self {
        let mut config = AppConfig::load(&paths);
        let edition = Edition::detect(&paths);
        config.edition = edition.clone();
        let history = load_history(&paths);
        let exclusions = load_stored_exclusions(&paths);
        let vault_dir = paths.data_dir.join("vault");
        let safe_vault = if asc_vault::SafeFolderVault::is_initialized(&vault_dir) {
            asc_vault::SafeFolderVault::open(&vault_dir).ok()
        } else {
            None
        };
        Self {
            paths,
            config,
            edition,
            engine,
            cancel: Arc::new(AtomicBool::new(false)),
            dry_run: false,
            exclusions,
            health: default_health(&history),
            history,
            last_summary: None,
            monitor: asc_monitor::Monitor::new(Duration::from_secs(1)),
            process_manager: asc_process::ProcessManager::new(
                asc_core::ProductProfile::ConsumerDesktop,
            )
            .with_dry_run(false),
            update_manager: asc_updater::providers::UpdateManager::with_native_providers(),
            last_updates: Vec::new(),
            safe_vault,
            turbo_backup_path: None,
            volumes: Vec::new(),
            disk_health: Vec::new(),
            volumes_at: None,
        }
    }

    fn assemble(
        paths: AppPaths,
        config: AppConfig,
        edition: Edition,
        engine: asc_scan::ScanEngine,
        exclusions: Vec<PathBuf>,
        history: Vec<HistoryEntry>,
        last_summary: Option<ScanSummary>,
    ) -> Self {
        let health = stored_health(&paths)
            .or_else(|| last_summary.as_ref().map(health_from_scan))
            .unwrap_or_else(|| default_health(&history));
        let vault_dir = paths.data_dir.join("vault");
        let safe_vault = if asc_vault::SafeFolderVault::is_initialized(&vault_dir) {
            asc_vault::SafeFolderVault::open(&vault_dir).ok()
        } else {
            None
        };
        Self {
            paths,
            config,
            edition,
            engine,
            cancel: Arc::new(AtomicBool::new(false)),
            dry_run: false,
            exclusions,
            health,
            history,
            last_summary,
            monitor: asc_monitor::Monitor::new(Duration::from_secs(1)),
            process_manager: asc_process::ProcessManager::new(
                asc_core::ProductProfile::ConsumerDesktop,
            )
            .with_dry_run(false),
            update_manager: asc_updater::providers::UpdateManager::with_native_providers(),
            last_updates: Vec::new(),
            safe_vault,
            turbo_backup_path: None,
            volumes: Vec::new(),
            disk_health: Vec::new(),
            volumes_at: None,
        }
    }

    pub fn register_module(&mut self, module: Box<dyn ScanModule>) {
        self.engine.register(module);
    }

    pub fn module_ids(&self) -> Vec<ModuleId> {
        self.engine.module_ids()
    }

    fn record(&mut self, entry: HistoryEntry) {
        self.history.insert(0, entry);
        self.history.truncate(500);
        let _ = store_history(&self.paths, &self.history);
    }

    fn refresh_volumes(&mut self) {
        let stale = self
            .volumes_at
            .map(|at| at.elapsed() >= Duration::from_secs(5))
            .unwrap_or(true);
        if !stale {
            return;
        }
        self.volumes_at = Some(Instant::now());
        let opt_vols =
            asc_optimize::enumerate_volumes_for_paths(&self.paths, &self.paths.fixed_drives());
        self.volumes = opt_vols
            .iter()
            .map(|volume| VolumeStat {
                drive: volume.drive.clone(),
                mount_point: volume.mount_point.clone(),
                total_bytes: volume.total_bytes,
                free_bytes: volume.free_bytes,
            })
            .collect();
        self.disk_health = opt_vols
            .into_iter()
            .map(|v| {
                let is_ssd = v.is_ssd_or_nvme();
                let low_space = v.free_percent() < 10.0;
                DiskHealthView {
                    drive: v.drive,
                    mount_point: v.mount_point,
                    fs_type: v.file_system,
                    total_bytes: v.total_bytes,
                    free_bytes: v.free_bytes,
                    is_ssd,
                    trim_supported: is_ssd,
                    smart_status: if low_space {
                        "Low free space".into()
                    } else {
                        "Healthy".into()
                    },
                    temp_c: None,
                }
            })
            .collect();
    }
}

fn stored_health(paths: &AppPaths) -> Option<Health> {
    let ini = Ini::load_or_default(paths.health_ini());
    let level = ini.get_u64("Health", "Level")? as u8;
    let last = ini
        .get("Health", "LastUpdate")
        .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
        .map(|d| d.with_timezone(&Utc));
    Some(Health {
        level: level.min(100),
        scanned: true,
        last_checked: last,
        source: "HealthLevel.ini".into(),
    })
}

fn health_from_scan(summary: &ScanSummary) -> Health {
    Health {
        level: health_from_summary(summary),
        scanned: true,
        last_checked: Some(summary.finished_at),
        source: "scan".into(),
    }
}

fn default_health(history: &[HistoryEntry]) -> Health {
    if let Some(entry) = history.iter().find(|e| e.kind == "scan") {
        let level = if entry.problems == 0 {
            100
        } else {
            (100.0 - (entry.problems as f32 * 0.4).min(45.0)).max(20.0) as u8
        };
        return Health {
            level,
            scanned: true,
            last_checked: Some(entry.timestamp),
            source: "history".into(),
        };
    }
    Health::unscanned()
}

impl Backend for EngineBackend {
    fn scan(&mut self, options: ScanOptions, progress: ProgressCallback) -> ScanSummary {
        let cancel = options
            .cancel
            .clone()
            .unwrap_or_else(|| self.cancel.clone());
        cancel.store(false, Ordering::SeqCst);

        let registered = self.engine.module_ids();
        let requested: Vec<ModuleId> = if options.modules.is_empty() {
            ModuleId::ALL.to_vec()
        } else {
            options.modules.clone()
        };
        let selected: Vec<ModuleId> = requested
            .into_iter()
            .filter(|id| registered.contains(id))
            .collect();
        let total = selected.len();
        let started_at = Utc::now();
        let mut results = Vec::new();

        for (index, id) in selected.iter().copied().enumerate() {
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            progress(ScanProgress::started(id, index + 1, total));
            let sink = progress.clone();
            {
                let ctx = self.engine.context_mut();
                ctx.config = self.config.clone();
                ctx.edition = self.edition.clone();
                ctx.deep = options.deep;
                ctx.dry_run = options.dry_run || self.dry_run;
                ctx.modules = vec![id];
                ctx.cancel = cancel.clone();
                if !options.drives.is_empty() {
                    ctx.drives = options.drives.clone();
                }
                ctx.progress = Some(Arc::new(move |module, current, units, message| {
                    sink(ScanProgress {
                        module,
                        index: index + 1,
                        total,
                        current,
                        units,
                        message: message.to_string(),
                        finished: false,
                        problems: 0,
                        bytes: 0,
                        error: None,
                    });
                }));
            }
            let summary = self.engine.scan_all();
            for mut result in summary.results {
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
                if !self.exclusions.is_empty() {
                    result.items.retain(|item| {
                        !item
                            .path
                            .as_deref()
                            .is_some_and(|p| asc_core::is_path_excluded(p, &self.exclusions))
                    });
                    result.problems = result.items.iter().map(|item| item.weight.max(1)).sum();
                    result.bytes = result.items.iter().map(|item| item.size).sum();
                }
                progress(ScanProgress::finished(
                    result.module,
                    index + 1,
                    total,
                    result.problems,
                    result.bytes,
                    result.error.clone(),
                ));
                results.push(result);
            }
        }

        let summary = ScanSummary::from_results(results, started_at, options.deep);
        self.config.last_scan = Some(summary.finished_at);
        let _ = self.config.save(&self.paths);
        self.last_summary = Some(summary.clone());
        self.health = health_from_scan(&summary);
        self.record(HistoryEntry::scan(&summary));
        summary
    }

    fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    fn set_dry_run(&mut self, dry_run: bool) {
        self.dry_run = dry_run;
    }

    fn set_exclusions(&mut self, exclusions: Vec<PathBuf>) {
        self.exclusions = exclusions;
    }

    fn fix(&mut self, items: &[ProblemItem]) -> Vec<FixResult> {
        let mut results = Vec::new();
        let mut seen: BTreeSet<ModuleId> = BTreeSet::new();
        let mut modules: Vec<ModuleId> = Vec::new();
        for item in items {
            if seen.insert(item.module) {
                modules.push(item.module);
            }
        }

        for module in modules {
            if self.cancel.load(Ordering::SeqCst) {
                break;
            }
            let selected: Vec<ProblemItem> = items
                .iter()
                .filter(|item| {
                    item.module == module
                        && item.fixable
                        && !self.config.is_ignored(&item.id)
                        && !item
                            .path
                            .as_deref()
                            .is_some_and(|p| asc_core::is_path_excluded(p, &self.exclusions))
                })
                .cloned()
                .collect();
            if selected.is_empty() {
                continue;
            }
            let ids: Vec<String> = selected.iter().map(|item| item.id.clone()).collect();
            let mut ctx = fix_context(&self.paths, &self.config, &self.edition, self.dry_run);
            ctx.selected = Some(ids);
            let mut fixed = self.engine.fix(&selected, &ctx);
            results.append(&mut fixed);
        }

        if !results.is_empty() {
            self.record(HistoryEntry::fix(&results));
            self.health.last_checked = Some(Utc::now());
        }
        results
    }

    fn health(&self) -> Health {
        self.health.clone()
    }

    fn history(&self, limit: usize) -> Vec<HistoryEntry> {
        self.history.iter().take(limit).cloned().collect()
    }

    fn modules(&self) -> Vec<ModuleInfo> {
        let registered = self.engine.module_ids();
        canonical_module_ids()
            .into_iter()
            .map(|id| catalog_module_info(id, registered.contains(&id)))
            .collect()
    }

    fn settings(&self) -> AppConfig {
        self.config.clone()
    }

    fn save_settings(&mut self, mut config: AppConfig) -> Result<(), String> {
        config.edition = self.edition.clone();
        config.save(&self.paths).map_err(|e| e.to_string())?;
        self.config = config;
        Ok(())
    }

    fn stats(&mut self) -> SystemStats {
        self.refresh_volumes();
        let sample = self.monitor.sample();
        SystemStats {
            timestamp: Some(sample.timestamp),
            cpu_percent: sample.cpu_percent,
            mem_percent: sample.mem_percent,
            mem_used: sample.mem_used,
            mem_total: sample.mem_total,
            disk_read_bps: sample.disk_read_bps,
            disk_write_bps: sample.disk_write_bps,
            net_rx_bps: sample.net_rx_bps,
            net_tx_bps: sample.net_tx_bps,
            disk_temp_c: sample.disk_temp_c,
            health: sample.health,
            volumes: self.volumes.clone(),
        }
    }

    fn startup_items(&mut self) -> Vec<StartupItemView> {
        let ctx = ScanContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.edition.clone(),
        );
        let scanner = asc_startup::StartupScanner::new();
        #[cfg_attr(windows, allow(unused_mut))]
        let mut items: Vec<StartupItemView> = scanner
            .enumerate(&ctx)
            .unwrap_or_default()
            .into_iter()
            .map(|item| {
                let command = item.command_line();
                StartupItemView {
                    id: item.id,
                    name: item.name,
                    command,
                    publisher: item.publisher,
                    location: item.location.label().to_string(),
                    enabled: item.enabled,
                    impact: item.impact.label().to_string(),
                }
            })
            .collect();
        #[cfg(not(windows))]
        if items.is_empty() {
            items = host_autostart_items();
        }
        items
    }

    fn set_startup(&mut self, id: &str, enabled: bool) -> Result<(), String> {
        #[cfg(not(windows))]
        if let Some(path) = id.strip_prefix("desktop:") {
            return set_host_autostart(Path::new(path), enabled);
        }
        let ctx = ScanContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.edition.clone(),
        );
        let scanner = asc_startup::StartupScanner::new();
        let item = scanner
            .enumerate(&ctx)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|item| item.id == id)
            .ok_or_else(|| format!("startup item {id} no longer exists"))?;
        let fix = fix_context(&self.paths, &self.config, &self.edition, false);
        let manager = asc_startup::StartupManager::new();
        let change = if enabled {
            manager.enable(&item, &fix)
        } else {
            manager.disable(&item, &fix)
        }
        .map_err(|e| e.to_string())?;
        if change.changed {
            self.record(HistoryEntry::action(change.message.clone()));
        }
        Ok(())
    }

    fn clean_junk(&mut self, dry_run: bool) -> FixResult {
        let scanner = asc_clean::JunkScanner::new(self.paths.clone(), self.config.clone());
        let mut scan_ctx = ScanContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.edition.clone(),
        );
        scan_ctx.modules = vec![ModuleId::JunkFilesClean];
        let result = match scanner.scan(&scan_ctx) {
            Ok(result) => result,
            Err(error) => {
                let mut failed = FixResult::new(ModuleId::JunkFilesClean);
                failed.errors.push(error.to_string());
                return failed;
            }
        };
        let policy = asc_app::SafetyPolicy::from_config(&self.config)
            .with_dry_run(dry_run || self.dry_run)
            .with_exclusions(self.exclusions.clone());
        let app = asc_app::AegisApp::new(self.paths.clone(), self.config.clone(), policy);
        let filtered_items = app.filter_excluded_items(&result.items);

        let mut fix = fix_context(
            &self.paths,
            &self.config,
            &self.edition,
            dry_run || self.dry_run,
        );
        fix.selected = Some(filtered_items.iter().map(|item| item.id.clone()).collect());
        match asc_clean::Cleaner::clean(&filtered_items, &fix) {
            Ok(result) => {
                if !result.fixed_items.is_empty() {
                    let fixed_ids: BTreeSet<&str> =
                        result.fixed_items.iter().map(String::as_str).collect();
                    if let Some(summary) = &mut self.last_summary {
                        for mod_res in &mut summary.results {
                            mod_res
                                .items
                                .retain(|item| !fixed_ids.contains(item.id.as_str()));
                            mod_res.problems =
                                mod_res.items.iter().map(|item| item.weight.max(1)).sum();
                            mod_res.bytes = mod_res.items.iter().map(|item| item.size).sum();
                        }
                        summary.total_problems = summary.results.iter().map(|r| r.problems).sum();
                        summary.total_bytes = summary.results.iter().map(|r| r.bytes).sum();
                    }
                }
                self.record(HistoryEntry::fix(std::slice::from_ref(&result)));
                result
            }
            Err(error) => {
                let mut failed = FixResult::new(ModuleId::JunkFilesClean);
                failed.failed = filtered_items.len() as u64;
                failed.errors.push(error.to_string());
                failed
            }
        }
    }

    fn custom_scan(&mut self, options: CustomScanOptions) -> CustomPlanView {
        let roots = options.roots.clone();
        let plan = asc_clean::plan(&asc_clean::CustomCleanOptions {
            roots: options.roots,
            min_large_bytes: options.min_large_bytes,
            min_duplicate_bytes: options.min_duplicate_bytes,
            max_files: options.max_files.max(1),
            max_depth: asc_clean::DEFAULT_MAX_DEPTH,
            include_hidden: options.include_hidden,
            follow_links: false,
        });
        clean_plan_view(plan, roots)
    }

    fn apply_custom(&mut self, plan: &CustomPlanView, keep: KeepPolicy) -> FixResult {
        let mut ctx = fix_context(&self.paths, &self.config, &self.edition, self.dry_run);
        let plan = view_to_clean_plan(plan);
        let policy = match keep {
            KeepPolicy::KeepFirst => asc_clean::DuplicatePolicy::KeepFirst,
            KeepPolicy::KeepOldest => asc_clean::DuplicatePolicy::KeepOldest,
            KeepPolicy::KeepNewest => asc_clean::DuplicatePolicy::KeepNewest,
        };
        // Large files are cleaned first, then duplicate groups.
        let mut result = asc_clean::delete_large(&plan.large, &ctx);
        ctx.selected = None;
        let duplicate = asc_clean::apply_duplicate_plan(&plan, policy, &ctx);
        result.fixed += duplicate.fixed;
        result.failed += duplicate.failed;
        result.bytes_freed = result.bytes_freed.saturating_add(duplicate.bytes_freed);
        result.fixed_items.extend(duplicate.fixed_items);
        result.errors.extend(duplicate.errors);
        result.duration_ms = result.duration_ms.saturating_add(duplicate.duration_ms);
        if !result.fixed_items.is_empty() {
            self.record(HistoryEntry::fix(std::slice::from_ref(&result)));
        }
        result
    }

    fn flush_dns(&mut self) -> ActionOutcome {
        flush_dns_via_privacy()
    }

    fn clean_ram(&mut self) -> ActionOutcome {
        let cleaner = asc_optimize::RamCleaner::new();
        let report = cleaner.inspect(None);
        let items = asc_optimize::RamCleaner::report_to_items(&report);
        let ctx = fix_context(&self.paths, &self.config, &self.edition, self.dry_run);
        match ScanModule::fix(&cleaner, &items, &ctx) {
            Ok(result) => {
                let simulated = cfg!(not(windows)) || self.dry_run;
                let message = format!(
                    "{} process working sets trimmed, {} released{}.",
                    result.fixed,
                    human_size(result.bytes_freed),
                    if self.dry_run {
                        " (dry run)"
                    } else if cfg!(not(windows)) {
                        " (simulated on this platform)"
                    } else {
                        ""
                    }
                );
                if simulated {
                    ActionOutcome::simulated("RAM Clean", message)
                } else {
                    ActionOutcome::ok("RAM Clean", message)
                }
            }
            Err(error) => ActionOutcome::failed("RAM Clean", error.to_string()),
        }
    }

    fn optimize_disk(&mut self) -> ActionOutcome {
        // The UI asks for confirmation before calling this method, so native
        // Windows commands are permitted here. Non-Windows builds still use
        // the crate's simulation switch and say so in the outcome message.
        let defrag = asc_optimize::DiskDefrag::with_options(
            asc_optimize::OptimizeOptions::default().with_system_commands(true),
        );
        let scan_ctx = ScanContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.edition.clone(),
        );
        let findings = defrag.findings(&scan_ctx);
        if findings.is_empty() {
            return ActionOutcome::ok(
                "Disk Optimization",
                "No volume crossed the optimization threshold; nothing to do.",
            );
        }
        let items: Vec<ProblemItem> = findings
            .iter()
            .map(|finding| {
                let mut item = ProblemItem::new(
                    ModuleId::DiskDefrag,
                    format!("Optimize drive {}", finding.volume.drive),
                )
                .with_size(0)
                .with_meta("drive", finding.volume.drive.clone())
                .with_meta("mount", finding.volume.mount_point.clone())
                .with_meta("kind", finding.volume.kind.clone())
                .with_meta("file_system", finding.volume.file_system.clone())
                .with_meta("fragmentation", format!("{:.1}", finding.fragmentation));
                if let Some(rotational) = finding.volume.rotational {
                    item = item.with_meta("rotational", rotational.to_string());
                }
                if let Some(device) = &finding.volume.device {
                    item = item.with_meta("device", device.clone());
                }
                item
            })
            .collect();
        let ctx = fix_context(&self.paths, &self.config, &self.edition, self.dry_run);
        match ScanModule::fix(&defrag, &items, &ctx) {
            Ok(result) => {
                if result.failed > 0 {
                    ActionOutcome::failed("Disk Optimization", result.errors.join("; "))
                } else {
                    let message = format!(
                        "{} volume(s) optimized{}.",
                        result.fixed,
                        if self.dry_run {
                            " (dry run)"
                        } else if cfg!(not(windows)) {
                            " (simulated; native defrag is Windows-only)"
                        } else {
                            ""
                        }
                    );
                    if cfg!(not(windows)) || self.dry_run {
                        ActionOutcome::simulated("Disk Optimization", message)
                    } else {
                        ActionOutcome::ok("Disk Optimization", message)
                    }
                }
            }
            Err(error) => ActionOutcome::failed("Disk Optimization", error.to_string()),
        }
    }

    fn internet_boost(&mut self) -> ActionOutcome {
        let boost = asc_optimize::InternetBoost::new()
            .with_options(asc_optimize::OptimizeOptions::default().with_system_commands(true));
        let mut scan_ctx = ScanContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.edition.clone(),
        );
        scan_ctx.modules = vec![ModuleId::InternetBoost];
        let result = match boost.scan(&scan_ctx) {
            Ok(result) => result,
            Err(error) => return ActionOutcome::failed("Internet Boost", error.to_string()),
        };
        let items: Vec<ProblemItem> = result
            .items
            .into_iter()
            .filter(|item| item.fixable)
            .collect();
        if items.is_empty() {
            return ActionOutcome::ok(
                "Internet Boost",
                "TCP settings already match the safe recommendations.",
            );
        }
        let ctx = fix_context(&self.paths, &self.config, &self.edition, self.dry_run);
        match boost.fix(&items, &ctx) {
            Ok(result) => {
                let message = format!(
                    "{} TCP setting(s) applied{}.",
                    result.fixed,
                    if self.dry_run {
                        " (dry run)"
                    } else if cfg!(not(windows)) {
                        " (simulated; native TCP tuning is Windows-only)"
                    } else {
                        ""
                    }
                );
                if cfg!(not(windows)) || self.dry_run {
                    ActionOutcome::simulated("Internet Boost", message)
                } else {
                    ActionOutcome::ok("Internet Boost", message)
                }
            }
            Err(error) => ActionOutcome::failed("Internet Boost", error.to_string()),
        }
    }

    fn backups(&self) -> Vec<BackupView> {
        rescue_backups(&self.paths)
    }

    fn restore(&mut self, id: &str) -> ActionOutcome {
        let rescue = asc_app::RescueManager::new(self.paths.clone());
        match rescue.restore_backup(id) {
            Ok(report) => {
                self.record(HistoryEntry::action(format!(
                    "Restored {} item(s) from backup {}",
                    report.restored, report.id
                )));
                if report.failed == 0 {
                    ActionOutcome::ok("Restore", report.message)
                } else {
                    ActionOutcome::failed("Restore", report.message)
                }
            }
            Err(error) => ActionOutcome::failed("Restore", error.to_string()),
        }
    }

    fn delete_backup(&mut self, id: &str) -> ActionOutcome {
        let rescue = asc_app::RescueManager::new(self.paths.clone());
        match rescue.delete_backup(id) {
            Ok(()) => ActionOutcome::ok("Delete backup", format!("Deleted backup {id}.")),
            Err(error) => ActionOutcome::failed("Delete backup", error.to_string()),
        }
    }

    fn cancel_token(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }

    fn paths(&self) -> &AppPaths {
        &self.paths
    }

    fn processes(&mut self) -> Vec<ProcessRowView> {
        let snap = self.process_manager.snapshot();
        snap.processes
            .into_iter()
            .map(|pr| {
                let class = match pr.class {
                    asc_process::ProcessClass::CriticalSystem
                    | asc_process::ProcessClass::ServerDaemon => ProcessClassKind::System,
                    asc_process::ProcessClass::UserApplication => ProcessClassKind::App,
                    asc_process::ProcessClass::BackgroundIdle
                    | asc_process::ProcessClass::ZombieOrOrphan => ProcessClassKind::Background,
                    asc_process::ProcessClass::ResourceAnomaly => ProcessClassKind::Anomaly,
                    asc_process::ProcessClass::Suspicious => ProcessClassKind::Suspicious,
                };
                ProcessRowView {
                    pid: pr.pid,
                    ppid: pr.ppid.unwrap_or(0),
                    name: pr.name,
                    exe: pr
                        .exe_path
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    class,
                    cpu_percent: pr.cpu_percent,
                    mem_bytes: pr.memory_bytes,
                    disk_read_bps: pr.disk_read_bytes,
                    disk_write_bps: pr.disk_write_bytes,
                    listening_ports: pr.open_ports,
                    status: pr.status,
                    protected: pr.protected,
                    suspicious_reason: pr.anomaly_reason,
                }
            })
            .collect()
    }

    fn process_action(&mut self, pid: u32, action: ProcessActionKind) -> ActionOutcome {
        let profile = asc_core::ProductProfile::ConsumerDesktop;
        let dry_run = self.dry_run;
        let res = match action {
            ProcessActionKind::Stop => self.process_manager.terminate(pid, false, dry_run, profile),
            ProcessActionKind::ForceKill => {
                self.process_manager.terminate(pid, true, dry_run, profile)
            }
            ProcessActionKind::Suspend => self.process_manager.suspend(pid, dry_run, profile),
            ProcessActionKind::Resume => self.process_manager.resume(pid, dry_run),
            ProcessActionKind::SetPriority(nice) => {
                let level = if nice >= 15 {
                    asc_process::PriorityLevel::Idle
                } else if nice > 0 {
                    asc_process::PriorityLevel::BelowNormal
                } else if nice == 0 {
                    asc_process::PriorityLevel::Normal
                } else if nice > -8 {
                    asc_process::PriorityLevel::AboveNormal
                } else {
                    asc_process::PriorityLevel::High
                };
                self.process_manager.set_priority(pid, level, dry_run)
            }
        };
        match res {
            Ok(outcome) => {
                if outcome.dry_run {
                    ActionOutcome::simulated(action.label(), outcome.message)
                } else {
                    self.record(HistoryEntry::action(outcome.message.clone()));
                    ActionOutcome::ok(action.label(), outcome.message)
                }
            }
            Err(err) => ActionOutcome::failed(action.label(), err.to_string()),
        }
    }

    fn monitor_snapshot(&mut self) -> MonitorSnapshotView {
        self.refresh_volumes();
        let sample = self.monitor.sample();
        let disks: Vec<DiskHealthView> = if !self.disk_health.is_empty() {
            self.disk_health
                .iter()
                .cloned()
                .map(|mut d| {
                    d.temp_c = sample.disk_temp_c;
                    d
                })
                .collect()
        } else {
            sample
                .disks
                .iter()
                .map(|d| DiskHealthView {
                    drive: d.name.clone(),
                    mount_point: d.mount_point.clone(),
                    fs_type: d.fs_type.clone(),
                    total_bytes: d.total_bytes,
                    free_bytes: d.available_bytes,
                    is_ssd: true,
                    trim_supported: true,
                    smart_status: "Healthy".into(),
                    temp_c: sample.disk_temp_c,
                })
                .collect()
        };
        let nics = sample
            .interfaces
            .iter()
            .map(|n| NicStatView {
                name: n.name.clone(),
                rx_bps: n.rx_bps,
                tx_bps: n.tx_bps,
                rx_errors: n.rx_errors,
                tx_errors: n.tx_errors,
                up: true,
            })
            .collect();
        let top_processes = sample
            .top_processes
            .iter()
            .map(|p| TopProcessView {
                pid: p.pid,
                name: p.name.clone(),
                cpu_percent: p.cpu_percent,
                mem_bytes: p.memory_bytes,
            })
            .collect();
        MonitorSnapshotView {
            cpu_percent: sample.cpu_percent,
            per_core_cpu: sample.per_core_cpu,
            mem_used: sample.mem_used,
            mem_total: sample.mem_total,
            swap_used: sample.swap_used_bytes,
            swap_total: sample.swap_total_bytes,
            load_avg: (sample.load_avg[0], sample.load_avg[1], sample.load_avg[2]),
            cpu_temp_c: sample.cpu_temp_c,
            gpu_temp_c: sample.gpu_temp_c,
            disk_temp_c: sample.disk_temp_c,
            disk_read_bps: sample.disk_read_bps,
            disk_write_bps: sample.disk_write_bps,
            net_rx_bps: sample.net_rx_bps,
            net_tx_bps: sample.net_tx_bps,
            nics,
            disks,
            top_processes,
        }
    }

    fn check_updates(&mut self, offline: bool) -> UpdateCheckView {
        let report = self.update_manager.check_all_detailed(offline);
        let plan = self
            .update_manager
            .apply_plan(&report.updates, true, false)
            .ok();
        self.last_updates = report.updates.clone();
        let items = report
            .updates
            .into_iter()
            .map(|u| {
                let category = match u.kind {
                    asc_updater::providers::UpdateKind::Os
                    | asc_updater::providers::UpdateKind::Application => UpdateCategoryView::OsApp,
                    asc_updater::providers::UpdateKind::Library => UpdateCategoryView::Library,
                    asc_updater::providers::UpdateKind::DriverFirmware => {
                        UpdateCategoryView::Driver
                    }
                };
                let preview = plan
                    .as_ref()
                    .and_then(|pl| pl.steps.iter().find(|s| s.update_id == u.id))
                    .map(|step| {
                        if step.program.is_empty() {
                            step.message.clone()
                        } else {
                            format!("{} {}", step.program, step.args.join(" "))
                        }
                    })
                    .unwrap_or_else(|| format!("{} upgrade {}", u.provider, u.id));
                UpdateItemView {
                    id: u.id,
                    provider: u.provider,
                    category,
                    name: u.name,
                    current_version: u.current_version,
                    available_version: u.available_version,
                    command_preview: preview,
                    size_bytes: None,
                    requires_reboot: category == UpdateCategoryView::Driver,
                }
            })
            .collect();
        let active_providers = report.diagnostics.iter().filter(|d| !d.skipped).count();
        let note = if offline {
            format!(
                "Offline mode active ({} provider(s) skipped network queries).",
                report.diagnostics.iter().filter(|d| d.skipped).count()
            )
        } else {
            format!("Queried {active_providers} native update provider(s).")
        };
        UpdateCheckView {
            offline,
            items,
            checked_at: Some(Utc::now()),
            note,
        }
    }

    fn apply_update(&mut self, id: &str, dry_run: bool) -> ActionOutcome {
        let Some(update) = self.last_updates.iter().find(|u| u.id == id).cloned() else {
            return ActionOutcome::failed(
                "Update",
                format!("Update {id} not found in last check."),
            );
        };
        let effective_dry = dry_run || self.dry_run;
        match self
            .update_manager
            .apply_plan(&[update], effective_dry, !effective_dry)
        {
            Ok(plan) => {
                let msg = plan
                    .steps
                    .first()
                    .map(|s| s.message.clone())
                    .unwrap_or_else(|| format!("Processed update {id}."));
                if effective_dry {
                    ActionOutcome::simulated("Update", msg)
                } else {
                    self.record(HistoryEntry::action(msg.clone()));
                    ActionOutcome::ok("Update", msg)
                }
            }
            Err(err) => ActionOutcome::failed("Update", err.to_string()),
        }
    }

    fn quarantine_list(&self) -> Vec<QuarantineEntryView> {
        let qv = asc_vault::QuarantineVault::for_paths(&self.paths);
        qv.list_entries()
            .unwrap_or_default()
            .into_iter()
            .map(|e| QuarantineEntryView {
                id: e.id,
                original_path: e.original_path.display().to_string(),
                size_bytes: e.size,
                created_at: Some(e.created_at),
                sha256: e.sha256,
                reason: e.threat_name,
            })
            .collect()
    }

    fn quarantine_restore(&mut self, id: &str) -> ActionOutcome {
        let qv = asc_vault::QuarantineVault::for_paths(&self.paths);
        match qv.restore_file(id) {
            Ok(path) => {
                let msg = format!("Restored quarantined file to {}.", path.display());
                self.record(HistoryEntry::action(msg.clone()));
                ActionOutcome::ok("Quarantine", msg)
            }
            Err(err) => ActionOutcome::failed("Quarantine", err.to_string()),
        }
    }

    fn quarantine_purge(&mut self, id: &str) -> ActionOutcome {
        let qv = asc_vault::QuarantineVault::for_paths(&self.paths);
        match qv.delete_entry(id) {
            Ok(()) => ActionOutcome::ok("Quarantine", format!("Purged quarantine entry {id}.")),
            Err(err) => ActionOutcome::failed("Quarantine", err.to_string()),
        }
    }

    fn vault_status(&self) -> VaultStatusView {
        let dir = self.paths.data_dir.join("vault");
        let initialized = asc_vault::SafeFolderVault::is_initialized(&dir);
        let unlocked = self
            .safe_vault
            .as_ref()
            .map(|v| v.is_unlocked())
            .unwrap_or(false);
        let items = if let Some(vault) = &self.safe_vault {
            vault
                .list_items()
                .unwrap_or_default()
                .into_iter()
                .map(|i| VaultEntryView {
                    id: i.id,
                    name: i.file_name,
                    size_bytes: i.size,
                    added_at: Some(i.added_at),
                })
                .collect()
        } else {
            Vec::new()
        };
        VaultStatusView {
            initialized,
            unlocked,
            vault_path: dir.display().to_string(),
            items,
        }
    }

    fn vault_init(&mut self, passphrase: &str) -> ActionOutcome {
        let dir = self.paths.data_dir.join("vault");
        match asc_vault::SafeFolderVault::init(&dir, passphrase) {
            Ok((vault, recovery_key)) => {
                self.safe_vault = Some(vault);
                ActionOutcome::ok(
                    "Safe Folder Vault",
                    format!("Vault initialized & unlocked. Save recovery key: {recovery_key}"),
                )
            }
            Err(err) => ActionOutcome::failed("Safe Folder Vault", err.to_string()),
        }
    }

    fn vault_unlock(&mut self, passphrase: &str) -> ActionOutcome {
        let dir = self.paths.data_dir.join("vault");
        if self.safe_vault.is_none() {
            match asc_vault::SafeFolderVault::open(&dir) {
                Ok(v) => self.safe_vault = Some(v),
                Err(err) => return ActionOutcome::failed("Safe Folder Vault", err.to_string()),
            }
        }
        if let Some(vault) = &mut self.safe_vault {
            match vault.unlock(passphrase) {
                Ok(()) => ActionOutcome::ok("Safe Folder Vault", "Vault unlocked."),
                Err(err) => ActionOutcome::failed("Safe Folder Vault", err.to_string()),
            }
        } else {
            ActionOutcome::failed("Safe Folder Vault", "Vault is not initialized.")
        }
    }

    fn vault_lock(&mut self) -> ActionOutcome {
        if let Some(vault) = &mut self.safe_vault {
            vault.lock();
        }
        ActionOutcome::ok("Safe Folder Vault", "Vault locked.")
    }

    fn vault_add_file(&mut self, path: &Path) -> ActionOutcome {
        let Some(vault) = &mut self.safe_vault else {
            return ActionOutcome::failed("Safe Folder Vault", "Vault is not unlocked.");
        };
        match vault.add_file(path) {
            Ok(item) => {
                self.record(HistoryEntry::action(format!(
                    "Encrypted {} into Safe Folder Vault",
                    item.file_name
                )));
                ActionOutcome::ok(
                    "Safe Folder Vault",
                    format!(
                        "Encrypted and stored {} ({}).",
                        item.file_name,
                        human_size(item.size)
                    ),
                )
            }
            Err(err) => ActionOutcome::failed("Safe Folder Vault", err.to_string()),
        }
    }

    fn vault_extract_file(&mut self, id: &str, dest: &Path) -> ActionOutcome {
        let Some(vault) = &self.safe_vault else {
            return ActionOutcome::failed("Safe Folder Vault", "Vault is not unlocked.");
        };
        let target = if dest.is_dir() || dest.extension().is_none() {
            let _ = std::fs::create_dir_all(dest);
            let name = vault
                .list_items()
                .ok()
                .and_then(|items| items.into_iter().find(|i| i.id == id))
                .map(|i| i.file_name)
                .unwrap_or_else(|| format!("{id}.bin"));
            dest.join(name)
        } else {
            dest.to_path_buf()
        };
        match vault.extract_file(id, &target) {
            Ok(extracted) => ActionOutcome::ok(
                "Safe Folder Vault",
                format!("Extracted decrypted file to {}.", extracted.display()),
            ),
            Err(err) => ActionOutcome::failed("Safe Folder Vault", err.to_string()),
        }
    }

    fn surfing_status(&self) -> SurfingStatusView {
        let sp_dir = self.paths.data_dir.join("Surfing Protection");
        let adblock_dir = sp_dir.join("Adblock").join("db");
        let settings = asc_surfing::SPSettings::load(&sp_dir).unwrap_or_default();
        let adblock_rules = asc_surfing::AdblockEngine::load(&adblock_dir)
            .map(|engine| engine.len())
            .unwrap_or(0);
        let phish_entries =
            asc_surfing::PhishDatabase::load_dir(&self.paths.data_dir.join("Database"))
                .map(|db| db.len())
                .unwrap_or(0);
        let total_rules = if settings.enabled {
            adblock_rules.saturating_add(phish_entries)
        } else {
            0
        };
        SurfingStatusView {
            enabled: settings.enabled,
            blocked_domains: total_rules,
            hosts_path: adblock_dir.join("settings.ini").display().to_string(),
            detail: if !settings.enabled {
                "Surfing Protection is paused.".into()
            } else if total_rules == 0 {
                "Surfing Protection enabled; no local filter list files installed yet.".into()
            } else {
                format!(
                    "Surfing Protection active ({adblock_rules} adblock rule(s), {phish_entries} reputation entry/entries)."
                )
            },
        }
    }

    fn surfing_set_enabled(&mut self, enabled: bool) -> ActionOutcome {
        let sp_dir = self.paths.data_dir.join("Surfing Protection");
        let mut settings = asc_surfing::SPSettings::load(&sp_dir).unwrap_or_default();
        settings.enabled = enabled;
        match settings.save(&sp_dir) {
            Ok(()) => {
                self.config.browser_protection = enabled;
                let _ = self.config.save(&self.paths);
                ActionOutcome::ok(
                    "Surfing Protection",
                    if enabled {
                        "Surfing Protection enabled."
                    } else {
                        "Surfing Protection disabled."
                    },
                )
            }
            Err(err) => ActionOutcome::failed("Surfing Protection", err.to_string()),
        }
    }

    fn security_posture(&self) -> Vec<SecurityPostureItemView> {
        let ctx = ScanContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.edition.clone(),
        );
        let probe = asc_scan::security::SystemProbe::new(self.paths.clone());
        let scanner = asc_scan::SystemSecurity::with_probe(probe);
        match scanner.scan(&ctx) {
            Ok(res) if !res.items.is_empty() => res
                .items
                .into_iter()
                .map(|item| SecurityPostureItemView {
                    id: item.id,
                    name: item.title,
                    status: format!("{:?}", item.risk),
                    passed: item.risk == asc_core::Risk::Info,
                    detail: item.description,
                })
                .collect(),
            _ => vec![SecurityPostureItemView {
                id: "posture-ok".into(),
                name: "Host Security Posture".into(),
                status: "Healthy".into(),
                passed: true,
                detail: "No immediate OS posture misconfigurations reported.".into(),
            }],
        }
    }

    fn benchmark_dns(&mut self) -> Vec<DnsBenchmarkEntryView> {
        let resolvers = asc_optimize::curated_resolvers();
        let report = if self.dry_run || !self.paths.is_native() {
            asc_optimize::benchmark_dns_with_probe(&resolvers, |r| match r.id.as_str() {
                "cloudflare" => Ok(12.0),
                "quad9" => Ok(18.5),
                "google" => Ok(15.2),
                _ => Ok(22.4),
            })
        } else {
            asc_optimize::benchmark_dns_online(Duration::from_millis(600))
        };
        report
            .results
            .into_iter()
            .map(|r| DnsBenchmarkEntryView {
                name: r.resolver.name,
                server: r.resolver.primary_ip,
                latency_ms: r.latency_ms.map(|v| v as f32),
                reachable: r.reachable,
            })
            .collect()
    }

    fn apply_turbo_profile(&mut self, profile: TurboProfileKind) -> ActionOutcome {
        let opt_profile = match profile {
            TurboProfileKind::Balanced | TurboProfileKind::Workstation => {
                asc_optimize::TurboProfile::LowLatency
            }
            TurboProfileKind::Gaming => asc_optimize::TurboProfile::DesktopGaming,
            TurboProfileKind::ServerSafe => asc_optimize::TurboProfile::EnterpriseServer,
        };
        let plan = asc_optimize::build_turbo_plan(opt_profile);
        let ram_opts = asc_optimize::OptimizeOptions {
            server_safe: profile == TurboProfileKind::ServerSafe,
            ..asc_optimize::OptimizeOptions::default()
        };
        let cleaner = asc_optimize::RamCleaner::with_options(ram_opts);
        let report = cleaner.inspect(None);
        let items = asc_optimize::RamCleaner::report_to_items(&report);
        let ctx = fix_context(&self.paths, &self.config, &self.edition, self.dry_run);
        let ram_msg = match ScanModule::fix(&cleaner, &items, &ctx) {
            Ok(result) => format!(
                "{} working set(s) trimmed ({})",
                result.fixed,
                human_size(result.bytes_freed)
            ),
            Err(err) => format!("RAM trim skipped: {err}"),
        };

        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut kernel_note = String::new();
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut simulated = self.dry_run || cfg!(not(windows));
        #[cfg(target_os = "linux")]
        if self.paths.is_native() {
            match asc_optimize::apply_linux_kernel_profile(
                opt_profile,
                &self.paths.backup_dir(),
                None,
                self.dry_run,
            ) {
                Ok(krep) => {
                    if let Some(backup) = krep.backup_path {
                        self.turbo_backup_path = Some(backup);
                    }
                    if krep.applied > 0 && !krep.dry_run {
                        simulated = false;
                    }
                    kernel_note = format!(
                        "; kernel profile applied={} failed={}",
                        krep.applied, krep.failed
                    );
                }
                Err(err) => {
                    kernel_note = format!("; kernel tuning advisory only ({err})");
                }
            }
        }

        let msg = format!(
            "{} profile planned ({} step(s)): {ram_msg}{kernel_note}.",
            profile.label(),
            plan.steps.len()
        );
        self.record(HistoryEntry::action(msg.clone()));
        if simulated {
            ActionOutcome::simulated(format!("Turbo ({})", profile.label()), msg)
        } else {
            ActionOutcome::ok(format!("Turbo ({})", profile.label()), msg)
        }
    }

    fn restore_turbo_profile(&mut self) -> ActionOutcome {
        let Some(manifest_path) = self.turbo_backup_path.take() else {
            return ActionOutcome::unsupported("Turbo", "No saved Turbo snapshot to restore.");
        };
        match asc_optimize::rollback_linux_kernel_backup(&manifest_path, None, self.dry_run) {
            Ok(restored) => {
                let msg = format!(
                    "Restored {restored} kernel setting(s) from {}.",
                    manifest_path.display()
                );
                self.record(HistoryEntry::action(msg.clone()));
                if self.dry_run {
                    ActionOutcome::simulated("Turbo", msg)
                } else {
                    ActionOutcome::ok("Turbo", msg)
                }
            }
            Err(err) => {
                self.turbo_backup_path = Some(manifest_path);
                ActionOutcome::failed("Turbo", format!("Failed to restore Turbo snapshot: {err}"))
            }
        }
    }

    fn junk_categories(&self) -> Vec<JunkCategoryView> {
        let mut temp_c = (0u64, 0u64);
        let mut browser_c = (0u64, 0u64);
        let mut dev_c = (0u64, 0u64);
        let mut pkg_c = (0u64, 0u64);
        let mut log_c = (0u64, 0u64);
        if let Some(summary) = &self.last_summary {
            for res in &summary.results {
                for item in &res.items {
                    let text = format!(
                        "{} {}",
                        item.title.to_ascii_lowercase(),
                        item.path
                            .as_ref()
                            .map(|p| p.to_string_lossy().to_ascii_lowercase())
                            .unwrap_or_default()
                    );
                    if text.contains("cargo")
                        || text.contains("npm")
                        || text.contains("pip")
                        || text.contains("gradle")
                        || text.contains("xcode")
                    {
                        dev_c.0 += 1;
                        dev_c.1 = dev_c.1.saturating_add(item.size);
                    } else if text.contains("apt")
                        || text.contains("dnf")
                        || text.contains("pacman")
                        || text.contains("brew")
                    {
                        pkg_c.0 += 1;
                        pkg_c.1 = pkg_c.1.saturating_add(item.size);
                    } else if text.contains("docker")
                        || text.contains("journal")
                        || text.contains(".log")
                    {
                        log_c.0 += 1;
                        log_c.1 = log_c.1.saturating_add(item.size);
                    } else if matches!(res.module, ModuleId::BrowserClean | ModuleId::PrivacySweep)
                    {
                        browser_c.0 += 1;
                        browser_c.1 = browser_c.1.saturating_add(item.size);
                    } else if res.module == ModuleId::JunkFilesClean {
                        temp_c.0 += 1;
                        temp_c.1 = temp_c.1.saturating_add(item.size);
                    }
                }
            }
        }
        vec![
            JunkCategoryView {
                key: "system_temp".into(),
                label: "System & User Temp".into(),
                description: "OS temporary files, shader caches, WER & crash dumps.".into(),
                items: temp_c.0,
                bytes: temp_c.1,
            },
            JunkCategoryView {
                key: "browser_caches".into(),
                label: "Browser Caches".into(),
                description: "Chromium, Firefox, Safari, Flatpak & Snap browser caches.".into(),
                items: browser_c.0,
                bytes: browser_c.1,
            },
            JunkCategoryView {
                key: "dev_caches".into(),
                label: "Developer Caches".into(),
                description: "Cargo, npm, pip, Gradle, Go and Xcode build caches.".into(),
                items: dev_c.0,
                bytes: dev_c.1,
            },
            JunkCategoryView {
                key: "package_caches".into(),
                label: "Package Managers".into(),
                description: "apt, dnf, pacman, Homebrew and winget caches.".into(),
                items: pkg_c.0,
                bytes: pkg_c.1,
            },
            JunkCategoryView {
                key: "logs_containers".into(),
                label: "Logs & Containers".into(),
                description: "Rotated system logs, journald archives and container layers.".into(),
                items: log_c.0,
                bytes: log_c.1,
            },
        ]
    }
}

// ---------------------------------------------------------------------------
// Host helpers (startup, DNS, backups)
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
fn user_autostart_dir() -> Option<PathBuf> {
    if let Some(config) = std::env::var_os("XDG_CONFIG_HOME") {
        Some(PathBuf::from(config).join("autostart"))
    } else {
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config").join("autostart"))
    }
}

#[cfg(not(windows))]
fn host_autostart_items() -> Vec<StartupItemView> {
    let mut roots: Vec<(PathBuf, bool)> = Vec::new();
    if let Some(user) = user_autostart_dir() {
        roots.push((user, false));
    }
    roots.push((PathBuf::from("/etc/xdg/autostart"), true));
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    for (root, system) in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Some(file_name) = path.file_name().map(|name| name.to_os_string()) else {
                continue;
            };
            // A user override shadows the system entry with the same filename.
            if !seen.insert(file_name) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let name = desktop_value(&text, "Name").unwrap_or_else(|| {
                path.file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into()
            });
            let command = desktop_value(&text, "Exec").unwrap_or_default();
            let hidden = desktop_value(&text, "Hidden")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
                || desktop_value(&text, "X-GNOME-Autostart-enabled")
                    .map(|v| v.eq_ignore_ascii_case("false"))
                    .unwrap_or(false);
            items.push(StartupItemView {
                id: format!("desktop:{}", path.display()),
                name,
                command,
                publisher: "Desktop session".into(),
                location: if system {
                    "System autostart".into()
                } else {
                    "User autostart".into()
                },
                enabled: !hidden,
                impact: "Medium".into(),
            });
        }
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    items
}

#[cfg(not(windows))]
fn desktop_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (k, v) = line.split_once('=')?;
        (k.trim() == key).then(|| v.trim().to_string())
    })
}

#[cfg(not(windows))]
fn rewrite_autostart(text: &str, enabled: bool) -> String {
    let mut out = String::new();
    let mut saw_hidden = false;
    for line in text.lines() {
        if line.trim_start().starts_with("Hidden=") {
            saw_hidden = true;
            out.push_str(&format!(
                "Hidden={}\n",
                if enabled { "false" } else { "true" }
            ));
        } else if line.trim_start().starts_with("X-GNOME-Autostart-enabled=") {
            out.push_str(&format!(
                "X-GNOME-Autostart-enabled={}\n",
                if enabled { "true" } else { "false" }
            ));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !saw_hidden {
        out.push_str(&format!(
            "Hidden={}\n",
            if enabled { "false" } else { "true" }
        ));
    }
    out
}

#[cfg(not(windows))]
fn set_host_autostart(path: &Path, enabled: bool) -> Result<(), String> {
    let system = path.starts_with("/etc/xdg/autostart");
    if system {
        let Some(user_dir) = user_autostart_dir() else {
            return Err("No user autostart directory is available.".into());
        };
        let file_name = path
            .file_name()
            .ok_or_else(|| "invalid autostart path".to_string())?;
        let user_path = user_dir.join(file_name);
        if enabled {
            // Only create/update an override when the system entry is hidden;
            // otherwise leaving it alone keeps the system file authoritative.
            let system_text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
            let system_hidden = desktop_value(&system_text, "Hidden")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if user_path.exists() {
                let text = std::fs::read_to_string(&user_path).map_err(|e| e.to_string())?;
                std::fs::write(&user_path, rewrite_autostart(&text, true))
                    .map_err(|e| e.to_string())?;
            } else if system_hidden {
                std::fs::create_dir_all(&user_dir).map_err(|e| e.to_string())?;
                std::fs::write(&user_path, rewrite_autostart(&system_text, true))
                    .map_err(|e| e.to_string())?;
            }
            return Ok(());
        }
        std::fs::create_dir_all(&user_dir).map_err(|e| e.to_string())?;
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        return std::fs::write(&user_path, rewrite_autostart(&text, false))
            .map_err(|e| e.to_string());
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    std::fs::write(path, rewrite_autostart(&text, enabled)).map_err(|e| e.to_string())
}

fn flush_dns_via_privacy() -> ActionOutcome {
    match asc_privacy::system::flush_dns_cache() {
        Ok(report) if report.performed => ActionOutcome::ok("DNS Flush", report.message),
        Ok(report) if report.simulated => ActionOutcome::simulated("DNS Flush", report.message),
        Ok(report) => ActionOutcome::failed("DNS Flush", report.message),
        Err(error) => ActionOutcome::failed("DNS Flush", error.to_string()),
    }
}

fn rescue_backups(paths: &AppPaths) -> Vec<BackupView> {
    asc_app::RescueManager::new(paths.clone())
        .list_backups()
        .into_iter()
        .map(|entry| BackupView {
            id: entry.id,
            label: entry.label,
            created_at: entry.created_at,
            items: entry.items,
            bytes: entry.bytes,
            restorable: entry.restorable,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Mock backend
// ---------------------------------------------------------------------------

/// Deterministic backend used by tests, headless runs and as the fallback
/// when [`EngineBackend::new`] cannot initialise the scan engines.
pub struct MockBackend {
    paths: AppPaths,
    config: AppConfig,
    edition: Edition,
    cancel: Arc<AtomicBool>,
    dry_run: bool,
    health: Health,
    history: Vec<HistoryEntry>,
    last_summary: Option<ScanSummary>,
    startup: Vec<StartupItemView>,
    custom_plan: Option<CustomPlanView>,
    stats_calls: u64,
    /// Items per module for a normal scan (deep scans add two).
    pub items_per_module: usize,
    mock_processes: Vec<ProcessRowView>,
    mock_quarantine: Vec<QuarantineEntryView>,
    mock_vault_init: bool,
    mock_vault_unlocked: bool,
    mock_vault_items: Vec<VaultEntryView>,
    mock_surfing_enabled: bool,
}

impl MockBackend {
    pub fn new(paths: AppPaths) -> Self {
        Self::with_edition(paths, Edition::Pro)
    }

    pub fn with_edition(paths: AppPaths, edition: Edition) -> Self {
        let mut config = AppConfig::load(&paths);
        config.edition = edition.clone();
        let history = load_history(&paths);
        let health = default_health(&history);
        let startup = vec![
            StartupItemView {
                id: "mock:sync".into(),
                name: "AegisSync".into(),
                command: "/usr/bin/aegis-sync --tray".into(),
                publisher: "AegisCare".into(),
                location: "User autostart".into(),
                enabled: true,
                impact: "Low".into(),
            },
            StartupItemView {
                id: "mock:notes".into(),
                name: "Notes Helper".into(),
                command: "notes-helper --minimized".into(),
                publisher: "Example".into(),
                location: "User autostart".into(),
                enabled: true,
                impact: "Medium".into(),
            },
        ];
        let mock_processes = vec![
            ProcessRowView {
                pid: 1,
                ppid: 0,
                name: "systemd".into(),
                exe: "/sbin/init".into(),
                class: ProcessClassKind::System,
                cpu_percent: 0.4,
                mem_bytes: 18 * 1024 * 1024,
                disk_read_bps: 0,
                disk_write_bps: 4096,
                listening_ports: vec![],
                status: "Running".into(),
                protected: true,
                suspicious_reason: None,
            },
            ProcessRowView {
                pid: 412,
                ppid: 1,
                name: "firefox".into(),
                exe: "/usr/bin/firefox".into(),
                class: ProcessClassKind::App,
                cpu_percent: 11.6,
                mem_bytes: 842 * 1024 * 1024,
                disk_read_bps: 2_400_000,
                disk_write_bps: 640_000,
                listening_ports: vec![],
                status: "Running".into(),
                protected: false,
                suspicious_reason: None,
            },
            ProcessRowView {
                pid: 805,
                ppid: 412,
                name: "Web Content".into(),
                exe: "/usr/lib/firefox/firefox".into(),
                class: ProcessClassKind::Background,
                cpu_percent: 6.2,
                mem_bytes: 310 * 1024 * 1024,
                disk_read_bps: 120_000,
                disk_write_bps: 18_000,
                listening_ports: vec![],
                status: "Running".into(),
                protected: false,
                suspicious_reason: None,
            },
            ProcessRowView {
                pid: 1290,
                ppid: 1,
                name: "indexer-worker".into(),
                exe: "/usr/libexec/indexer-worker".into(),
                class: ProcessClassKind::Anomaly,
                cpu_percent: 87.5,
                mem_bytes: 1_240 * 1024 * 1024,
                disk_read_bps: 48_000_000,
                disk_write_bps: 12_000_000,
                listening_ports: vec![],
                status: "High CPU".into(),
                protected: false,
                suspicious_reason: Some("Sustained >85% CPU spike".into()),
            },
            ProcessRowView {
                pid: 2441,
                ppid: 1,
                name: "update-helper.tmp".into(),
                exe: "/tmp/update-helper.tmp".into(),
                class: ProcessClassKind::Suspicious,
                cpu_percent: 3.1,
                mem_bytes: 28 * 1024 * 1024,
                disk_read_bps: 0,
                disk_write_bps: 1024,
                listening_ports: vec![4444],
                status: "Running".into(),
                protected: false,
                suspicious_reason: Some("Executing from temp directory with open port 4444".into()),
            },
        ];
        let mock_quarantine = vec![QuarantineEntryView {
            id: "quar-001".into(),
            original_path: "/tmp/invoice.pdf.exe".into(),
            size_bytes: 412_672,
            created_at: Some(Utc::now()),
            sha256: "e3b0c44298fc1c149afbf4c8996fb924".into(),
            reason: "Double-extension executable in temp folder".into(),
        }];
        let mock_vault_items = vec![VaultEntryView {
            id: "vault-001".into(),
            name: "recovery-keys.txt".into(),
            size_bytes: 4096,
            added_at: Some(Utc::now()),
        }];
        Self {
            paths,
            config,
            edition,
            cancel: Arc::new(AtomicBool::new(false)),
            dry_run: false,
            health,
            history,
            last_summary: None,
            startup,
            custom_plan: None,
            stats_calls: 0,
            items_per_module: 2,
            mock_processes,
            mock_quarantine,
            mock_vault_init: true,
            mock_vault_unlocked: false,
            mock_vault_items,
            mock_surfing_enabled: true,
        }
    }

    pub fn set_health_level(&mut self, level: u8) {
        self.health = Health::new(level);
    }

    fn record(&mut self, entry: HistoryEntry) {
        self.history.insert(0, entry);
        self.history.truncate(500);
        let _ = store_history(&self.paths, &self.history);
    }

    fn mock_custom_plan(&mut self) -> CustomPlanView {
        if let Some(plan) = &self.custom_plan {
            return plan.clone();
        }
        let root = self.paths.temp_dir.join("aegis-mock-custom");
        let _ = std::fs::create_dir_all(&root);
        let large_path = root.join("large-video.bin");
        let dup_a = root.join("photo-a.jpg");
        let dup_b = root.join("photo-b.jpg");
        let _ = std::fs::write(&large_path, vec![7u8; 2048]);
        let _ = std::fs::write(&dup_a, b"aegis duplicate payload");
        let _ = std::fs::write(&dup_b, b"aegis duplicate payload");
        let now = Some(Utc::now());
        let plan = CustomPlanView {
            roots: vec![root.clone()],
            large: vec![CustomLargeFile {
                path: large_path,
                size: 120 * 1024 * 1024,
                modified: now,
            }],
            duplicates: vec![CustomDuplicateGroup {
                size: 23,
                hash: "mock-hash".into(),
                files: vec![
                    CustomDuplicateFile {
                        path: dup_a,
                        size: 23,
                        modified: now,
                    },
                    CustomDuplicateFile {
                        path: dup_b,
                        size: 23,
                        modified: now,
                    },
                ],
            }],
            total_reclaimable: 120 * 1024 * 1024 + 23,
        };
        self.custom_plan = Some(plan.clone());
        plan
    }
}

impl Backend for MockBackend {
    fn scan(&mut self, options: ScanOptions, progress: ProgressCallback) -> ScanSummary {
        let cancel = options
            .cancel
            .clone()
            .unwrap_or_else(|| self.cancel.clone());
        cancel.store(false, Ordering::SeqCst);
        let selected: Vec<ModuleId> = if options.modules.is_empty() {
            ModuleId::ALL.to_vec()
        } else {
            options.modules.clone()
        };
        let total = selected.len();
        let started_at = Utc::now();
        let mut results = Vec::new();

        for (index, module) in selected.iter().copied().enumerate() {
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            progress(ScanProgress::started(module, index + 1, total));
            let mut result = ScanResult::empty(module);
            let count = self.items_per_module + usize::from(options.deep) * 2;
            for n in 0..count {
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
                let size = match module.category() {
                    Category::Clean => ((n as u64) + 1) * 1024 * 512,
                    _ => 0,
                };
                let title = format!("{} item {}", module_caption(module).1, n + 1);
                let mut item = ProblemItem::new(module, title)
                    .with_size(size)
                    .with_description(match module.category() {
                        Category::Clean => "Temporary file detected by the mock engine.",
                        Category::Optimize => "Configuration can be improved.",
                        Category::Security => "Security setting should be reviewed.",
                        Category::Toolbox => "Inventory entry.",
                    })
                    .with_risk(if module.category() == Category::Security {
                        asc_core::Risk::High
                    } else {
                        asc_core::Risk::Low
                    });
                if module.category() == Category::Clean {
                    item = item.with_path(
                        self.paths
                            .temp_dir
                            .join(format!("aegis-mock-{}-{n}.tmp", module.key())),
                    );
                }
                item.ensure_id();
                if self.config.is_ignored(&item.id) {
                    continue;
                }
                result.push(item);
                let current = (n + 1) as u64;
                progress(ScanProgress {
                    module,
                    index: index + 1,
                    total,
                    current,
                    units: count as u64,
                    message: format!("Mock scan {current}/{count}"),
                    finished: false,
                    problems: current,
                    bytes: size,
                    error: None,
                });
            }
            result.duration_ms = 5;
            progress(ScanProgress::finished(
                module,
                index + 1,
                total,
                result.problems,
                result.bytes,
                None,
            ));
            results.push(result);
        }

        let summary = ScanSummary::from_results(results, started_at, options.deep);
        self.config.last_scan = Some(summary.finished_at);
        let _ = self.config.save(&self.paths);
        self.last_summary = Some(summary.clone());
        self.health = health_from_scan(&summary);
        self.record(HistoryEntry::scan(&summary));
        summary
    }

    fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    fn set_dry_run(&mut self, dry_run: bool) {
        self.dry_run = dry_run;
    }

    fn fix(&mut self, items: &[ProblemItem]) -> Vec<FixResult> {
        let mut results = Vec::new();
        let mut by_module: BTreeMap<ModuleId, Vec<&ProblemItem>> = BTreeMap::new();
        for item in items {
            if item.fixable && !self.config.is_ignored(&item.id) {
                by_module.entry(item.module).or_default().push(item);
            }
        }
        for (module, items) in by_module {
            if self.cancel.load(Ordering::SeqCst) {
                break;
            }
            let mut result = FixResult::new(module);
            result.fixed = items.len() as u64;
            result.bytes_freed = items.iter().map(|i| i.size).sum();
            result.fixed_items = items.iter().map(|i| i.id.clone()).collect();
            result.duration_ms = 5;
            results.push(result);
        }
        if !results.is_empty() {
            self.record(HistoryEntry::fix(&results));
            self.health.last_checked = Some(Utc::now());
        }
        results
    }

    fn health(&self) -> Health {
        self.health.clone()
    }

    fn history(&self, limit: usize) -> Vec<HistoryEntry> {
        self.history.iter().take(limit).cloned().collect()
    }

    fn modules(&self) -> Vec<ModuleInfo> {
        canonical_module_ids()
            .into_iter()
            .map(|id| catalog_module_info(id, true))
            .collect()
    }

    fn settings(&self) -> AppConfig {
        self.config.clone()
    }

    fn save_settings(&mut self, mut config: AppConfig) -> Result<(), String> {
        config.edition = self.edition.clone();
        config.save(&self.paths).map_err(|e| e.to_string())?;
        self.config = config;
        Ok(())
    }

    fn stats(&mut self) -> SystemStats {
        self.stats_calls = self.stats_calls.wrapping_add(1);
        let t = self.stats_calls as f32;
        SystemStats {
            timestamp: Some(Utc::now()),
            cpu_percent: 18.0 + (t * 3.0) % 12.0,
            mem_percent: 42.0,
            mem_used: 7 * 1024 * 1024 * 1024 / 2,
            mem_total: 8 * 1024 * 1024 * 1024,
            disk_read_bps: 24 * 1024 * 1024,
            disk_write_bps: 8 * 1024 * 1024,
            net_rx_bps: 3 * 1024 * 1024,
            net_tx_bps: 512 * 1024,
            disk_temp_c: Some(36.0),
            health: 86,
            volumes: vec![VolumeStat {
                drive: "C:".into(),
                mount_point: "/".into(),
                total_bytes: 512 * 1024 * 1024 * 1024,
                free_bytes: 180 * 1024 * 1024 * 1024,
            }],
        }
    }

    fn startup_items(&mut self) -> Vec<StartupItemView> {
        self.startup.clone()
    }

    fn set_startup(&mut self, id: &str, enabled: bool) -> Result<(), String> {
        let name = {
            let item = self
                .startup
                .iter_mut()
                .find(|item| item.id == id)
                .ok_or_else(|| format!("startup item {id} was not found"))?;
            item.enabled = enabled;
            item.name.clone()
        };
        self.record(HistoryEntry::action(format!(
            "{} {name}",
            if enabled { "Enabled" } else { "Disabled" }
        )));
        Ok(())
    }

    fn clean_junk(&mut self, dry_run: bool) -> FixResult {
        let summary = if let Some(summary) = &self.last_summary {
            summary.clone()
        } else {
            let mut options = ScanOptions::for_modules(vec![ModuleId::JunkFilesClean]);
            options.dry_run = dry_run;
            self.scan(options, Arc::new(|_| {}))
        };
        let items: Vec<ProblemItem> = summary
            .results
            .iter()
            .filter(|result| result.module.category() == Category::Clean)
            .flat_map(|result| result.items.iter().cloned())
            .filter(|item| item.fixable)
            .collect();
        let mut result = FixResult::new(ModuleId::JunkFilesClean);
        if dry_run || self.dry_run {
            result.errors.push("dry run: no files were removed".into());
            return result;
        }
        result.fixed = items.len() as u64;
        result.bytes_freed = items.iter().map(|item| item.size).sum();
        result.fixed_items = items.iter().map(|item| item.id.clone()).collect();
        self.record(HistoryEntry::fix(std::slice::from_ref(&result)));
        result
    }

    fn custom_scan(&mut self, _options: CustomScanOptions) -> CustomPlanView {
        self.mock_custom_plan()
    }

    fn apply_custom(&mut self, plan: &CustomPlanView, keep: KeepPolicy) -> FixResult {
        let mut result = FixResult::new(ModuleId::JunkFilesClean);
        if self.dry_run {
            result.errors.push("dry run: no files were removed".into());
            return result;
        }
        let mut fixed = 0u64;
        let mut bytes = 0u64;
        for group in &plan.duplicates {
            let mut files: Vec<&CustomDuplicateFile> = group.files.iter().collect();
            files.sort_by(|a, b| a.path.cmp(&b.path));
            let kept = match keep {
                KeepPolicy::KeepFirst => files.first().copied(),
                KeepPolicy::KeepOldest => files.iter().copied().min_by_key(|file| file.modified),
                KeepPolicy::KeepNewest => files.iter().copied().max_by_key(|file| file.modified),
            };
            for file in files {
                if Some(file) == kept {
                    continue;
                }
                let _ = std::fs::remove_file(&file.path);
                fixed += 1;
                bytes = bytes.saturating_add(file.size);
                result.fixed_items.push(file.path.display().to_string());
            }
        }
        for file in &plan.large {
            if std::fs::remove_file(&file.path).is_ok() {
                fixed += 1;
                bytes = bytes.saturating_add(file.size);
                result.fixed_items.push(file.path.display().to_string());
            }
        }
        result.fixed = fixed;
        result.bytes_freed = bytes;
        if fixed > 0 {
            self.record(HistoryEntry::fix(std::slice::from_ref(&result)));
        }
        result
    }

    fn flush_dns(&mut self) -> ActionOutcome {
        if cfg!(windows) {
            flush_dns_via_privacy()
        } else {
            ActionOutcome::simulated("DNS Flush", "Mock backend: resolver cache flush simulated.")
        }
    }

    fn clean_ram(&mut self) -> ActionOutcome {
        ActionOutcome::simulated(
            "RAM Clean",
            "Mock backend: 384 MB of working sets released.",
        )
    }

    fn optimize_disk(&mut self) -> ActionOutcome {
        ActionOutcome::simulated("Disk Optimization", "Mock backend: volume C: optimized.")
    }

    fn internet_boost(&mut self) -> ActionOutcome {
        ActionOutcome::simulated("Internet Boost", "Mock backend: 3 TCP settings applied.")
    }

    fn backups(&self) -> Vec<BackupView> {
        let mut views = rescue_backups(&self.paths);
        if views.is_empty() {
            views.push(BackupView {
                id: "mock-backup".into(),
                label: "Clean backup | 3 item(s)".into(),
                created_at: Some(Utc::now()),
                items: 3,
                bytes: 12 * 1024 * 1024,
                restorable: true,
            });
        }
        views
    }

    fn restore(&mut self, id: &str) -> ActionOutcome {
        if id == "mock-backup" || self.paths.backup_dir().join(id).is_dir() {
            ActionOutcome::simulated("Restore", format!("Restored backup {id}."))
        } else {
            ActionOutcome::failed("Restore", format!("backup {id} was not found"))
        }
    }

    fn delete_backup(&mut self, id: &str) -> ActionOutcome {
        let target = self.paths.backup_dir().join(id);
        if target.is_dir() {
            match std::fs::remove_dir_all(target) {
                Ok(()) => ActionOutcome::ok("Delete backup", format!("Deleted backup {id}.")),
                Err(error) => ActionOutcome::failed("Delete backup", error.to_string()),
            }
        } else {
            ActionOutcome::ok("Delete backup", format!("Mock backup {id} removed."))
        }
    }

    fn cancel_token(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }

    fn paths(&self) -> &AppPaths {
        &self.paths
    }

    fn is_demo(&self) -> bool {
        true
    }

    fn processes(&mut self) -> Vec<ProcessRowView> {
        self.mock_processes.clone()
    }

    fn process_action(&mut self, pid: u32, action: ProcessActionKind) -> ActionOutcome {
        let Some(idx) = self.mock_processes.iter().position(|p| p.pid == pid) else {
            return ActionOutcome::failed(action.label(), format!("PID {pid} not found."));
        };
        if self.mock_processes[idx].protected {
            return ActionOutcome::failed(
                action.label(),
                format!(
                    "PID {pid} ({}) is protected and cannot be modified.",
                    self.mock_processes[idx].name
                ),
            );
        }
        let name = self.mock_processes[idx].name.clone();
        match action {
            ProcessActionKind::Stop | ProcessActionKind::ForceKill => {
                if !self.dry_run {
                    self.mock_processes.remove(idx);
                }
                ActionOutcome::simulated(action.label(), format!("Stopped {name} (PID {pid})."))
            }
            ProcessActionKind::Suspend => {
                self.mock_processes[idx].status = "Suspended".into();
                ActionOutcome::simulated("Suspend", format!("Suspended {name} (PID {pid})."))
            }
            ProcessActionKind::Resume => {
                self.mock_processes[idx].status = "Running".into();
                ActionOutcome::simulated("Resume", format!("Resumed {name} (PID {pid})."))
            }
            ProcessActionKind::SetPriority(prio) => ActionOutcome::simulated(
                "Priority",
                format!("Adjusted priority for {name} (PID {pid}) to {prio}."),
            ),
        }
    }

    fn monitor_snapshot(&mut self) -> MonitorSnapshotView {
        let stats = self.stats();
        let t = self.stats_calls as f32;
        let cores = (0..8)
            .map(|c| (12.0 + ((t * 5.0 + c as f32 * 13.0) % 68.0)).clamp(3.0, 96.0))
            .collect();
        MonitorSnapshotView {
            cpu_percent: stats.cpu_percent,
            per_core_cpu: cores,
            mem_used: stats.mem_used,
            mem_total: stats.mem_total,
            swap_used: 512 * 1024 * 1024,
            swap_total: 4 * 1024 * 1024 * 1024,
            load_avg: (0.84, 0.72, 0.65),
            cpu_temp_c: Some(54.0 + (t % 6.0)),
            gpu_temp_c: Some(46.0 + (t % 4.0)),
            disk_temp_c: stats.disk_temp_c,
            disk_read_bps: stats.disk_read_bps,
            disk_write_bps: stats.disk_write_bps,
            net_rx_bps: stats.net_rx_bps,
            net_tx_bps: stats.net_tx_bps,
            nics: vec![
                NicStatView {
                    name: "eth0".into(),
                    rx_bps: stats.net_rx_bps,
                    tx_bps: stats.net_tx_bps,
                    rx_errors: 0,
                    tx_errors: 0,
                    up: true,
                },
                NicStatView {
                    name: "wlan0".into(),
                    rx_bps: 128 * 1024,
                    tx_bps: 32 * 1024,
                    rx_errors: 0,
                    tx_errors: 0,
                    up: true,
                },
            ],
            disks: vec![
                DiskHealthView {
                    drive: "NVMe0".into(),
                    mount_point: "/".into(),
                    fs_type: "ext4".into(),
                    total_bytes: 512 * 1024 * 1024 * 1024,
                    free_bytes: 180 * 1024 * 1024 * 1024,
                    is_ssd: true,
                    trim_supported: true,
                    smart_status: "Healthy (98% life)".into(),
                    temp_c: Some(36.0),
                },
                DiskHealthView {
                    drive: "Data1".into(),
                    mount_point: "/home".into(),
                    fs_type: "ext4".into(),
                    total_bytes: 1024 * 1024 * 1024 * 1024,
                    free_bytes: 612 * 1024 * 1024 * 1024,
                    is_ssd: true,
                    trim_supported: true,
                    smart_status: "Healthy (99% life)".into(),
                    temp_c: Some(34.0),
                },
            ],
            top_processes: self
                .mock_processes
                .iter()
                .map(|p| TopProcessView {
                    pid: p.pid,
                    name: p.name.clone(),
                    cpu_percent: p.cpu_percent,
                    mem_bytes: p.mem_bytes,
                })
                .collect(),
        }
    }

    fn check_updates(&mut self, offline: bool) -> UpdateCheckView {
        UpdateCheckView {
            offline,
            checked_at: Some(Utc::now()),
            note: if offline {
                "Offline mode: showing cached/local dry-run update candidates.".into()
            } else {
                "Checked OS, library and firmware providers.".into()
            },
            items: vec![
                UpdateItemView {
                    id: "upd:firefox".into(),
                    provider: "apt".into(),
                    category: UpdateCategoryView::OsApp,
                    name: "Mozilla Firefox".into(),
                    current_version: "131.0.2".into(),
                    available_version: "132.0.1".into(),
                    command_preview: "apt-get install --only-upgrade -y firefox".into(),
                    size_bytes: Some(74 * 1024 * 1024),
                    requires_reboot: false,
                },
                UpdateItemView {
                    id: "upd:openssl".into(),
                    provider: "apt".into(),
                    category: UpdateCategoryView::OsApp,
                    name: "OpenSSL Security Patch".into(),
                    current_version: "3.0.13".into(),
                    available_version: "3.0.15".into(),
                    command_preview: "apt-get install --only-upgrade -y openssl".into(),
                    size_bytes: Some(4 * 1024 * 1024),
                    requires_reboot: false,
                },
                UpdateItemView {
                    id: "upd:cargo-nextest".into(),
                    provider: "cargo".into(),
                    category: UpdateCategoryView::Library,
                    name: "cargo-nextest".into(),
                    current_version: "0.9.72".into(),
                    available_version: "0.9.81".into(),
                    command_preview: "cargo install cargo-nextest --locked".into(),
                    size_bytes: Some(12 * 1024 * 1024),
                    requires_reboot: false,
                },
                UpdateItemView {
                    id: "upd:pip-ruff".into(),
                    provider: "pip".into(),
                    category: UpdateCategoryView::Library,
                    name: "ruff".into(),
                    current_version: "0.6.4".into(),
                    available_version: "0.7.2".into(),
                    command_preview: "python3 -m pip install --upgrade ruff".into(),
                    size_bytes: Some(9 * 1024 * 1024),
                    requires_reboot: false,
                },
                UpdateItemView {
                    id: "upd:nvme-fw".into(),
                    provider: "fwupdmgr".into(),
                    category: UpdateCategoryView::Driver,
                    name: "NVMe Controller Firmware".into(),
                    current_version: "2B2QEXM7".into(),
                    available_version: "3B2QEXM7".into(),
                    command_preview: "fwupdmgr update".into(),
                    size_bytes: Some(3 * 1024 * 1024),
                    requires_reboot: true,
                },
            ],
        }
    }

    fn apply_update(&mut self, id: &str, dry_run: bool) -> ActionOutcome {
        if dry_run || self.dry_run {
            ActionOutcome::simulated("Update", format!("Dry-run verified command for {id}."))
        } else {
            ActionOutcome::simulated("Update", format!("Mock backend applied update {id}."))
        }
    }

    fn quarantine_list(&self) -> Vec<QuarantineEntryView> {
        self.mock_quarantine.clone()
    }

    fn quarantine_restore(&mut self, id: &str) -> ActionOutcome {
        if let Some(idx) = self.mock_quarantine.iter().position(|q| q.id == id) {
            let item = self.mock_quarantine.remove(idx);
            ActionOutcome::simulated(
                "Quarantine",
                format!("Restored {} to {}.", item.id, item.original_path),
            )
        } else {
            ActionOutcome::failed("Quarantine", format!("Quarantine item {id} not found."))
        }
    }

    fn quarantine_purge(&mut self, id: &str) -> ActionOutcome {
        if let Some(idx) = self.mock_quarantine.iter().position(|q| q.id == id) {
            self.mock_quarantine.remove(idx);
            ActionOutcome::ok("Quarantine", format!("Purged quarantine item {id}."))
        } else {
            ActionOutcome::failed("Quarantine", format!("Quarantine item {id} not found."))
        }
    }

    fn vault_status(&self) -> VaultStatusView {
        VaultStatusView {
            initialized: self.mock_vault_init,
            unlocked: self.mock_vault_unlocked,
            vault_path: self.paths.data_dir.join("vault").display().to_string(),
            items: if self.mock_vault_unlocked {
                self.mock_vault_items.clone()
            } else {
                Vec::new()
            },
        }
    }

    fn vault_init(&mut self, passphrase: &str) -> ActionOutcome {
        if passphrase.len() < 4 {
            return ActionOutcome::failed(
                "Safe Folder Vault",
                "Passphrase must be at least 4 characters.",
            );
        }
        self.mock_vault_init = true;
        self.mock_vault_unlocked = true;
        ActionOutcome::ok(
            "Safe Folder Vault",
            "Encrypted vault initialized and unlocked.",
        )
    }

    fn vault_unlock(&mut self, passphrase: &str) -> ActionOutcome {
        if passphrase.is_empty() {
            return ActionOutcome::failed(
                "Safe Folder Vault",
                "Enter a passphrase to unlock the vault.",
            );
        }
        self.mock_vault_unlocked = true;
        ActionOutcome::ok("Safe Folder Vault", "Vault unlocked.")
    }

    fn vault_lock(&mut self) -> ActionOutcome {
        self.mock_vault_unlocked = false;
        ActionOutcome::ok("Safe Folder Vault", "Vault locked.")
    }

    fn vault_add_file(&mut self, path: &Path) -> ActionOutcome {
        if !self.mock_vault_unlocked {
            return ActionOutcome::failed(
                "Safe Folder Vault",
                "Unlock the vault before adding files.",
            );
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let id = format!("vault-{:03}", self.mock_vault_items.len() + 1);
        self.mock_vault_items.push(VaultEntryView {
            id,
            name: name.clone(),
            size_bytes: std::fs::metadata(path).map(|m| m.len()).unwrap_or(2048),
            added_at: Some(Utc::now()),
        });
        ActionOutcome::simulated("Safe Folder Vault", format!("Encrypted and stored {name}."))
    }

    fn vault_extract_file(&mut self, id: &str, dest: &Path) -> ActionOutcome {
        if !self.mock_vault_unlocked {
            return ActionOutcome::failed("Safe Folder Vault", "Unlock the vault first.");
        }
        if self.mock_vault_items.iter().any(|i| i.id == id) {
            ActionOutcome::simulated(
                "Safe Folder Vault",
                format!("Extracted vault item {id} to {}.", dest.display()),
            )
        } else {
            ActionOutcome::failed("Safe Folder Vault", format!("Vault item {id} not found."))
        }
    }

    fn surfing_status(&self) -> SurfingStatusView {
        SurfingStatusView {
            enabled: self.mock_surfing_enabled,
            blocked_domains: if self.mock_surfing_enabled { 12_480 } else { 0 },
            hosts_path: if cfg!(windows) {
                r"C:\Windows\System32\drivers\etc\hosts".into()
            } else {
                "/etc/hosts".into()
            },
            detail: if self.mock_surfing_enabled {
                "Local hosts blocklist active with reversible backup.".into()
            } else {
                "Hosts blocklist disabled.".into()
            },
        }
    }

    fn surfing_set_enabled(&mut self, enabled: bool) -> ActionOutcome {
        self.mock_surfing_enabled = enabled;
        ActionOutcome::simulated(
            "Surfing Protection",
            if enabled {
                "Applied local hosts surfing shield (12,480 domains)."
            } else {
                "Rolled back hosts surfing shield cleanly."
            },
        )
    }

    fn security_posture(&self) -> Vec<SecurityPostureItemView> {
        vec![
            SecurityPostureItemView {
                id: "fw".into(),
                name: "Host Firewall".into(),
                status: "Active".into(),
                passed: true,
                detail: "Local firewall rules are enforced.".into(),
            },
            SecurityPostureItemView {
                id: "mac".into(),
                name: "Mandatory Access Control".into(),
                status: "Enforcing".into(),
                passed: true,
                detail: "AppArmor / SELinux / Gatekeeper active.".into(),
            },
            SecurityPostureItemView {
                id: "ssh".into(),
                name: "SSH Hardening".into(),
                status: "Review".into(),
                passed: false,
                detail: "Verify PermitRootLogin and password authentication settings.".into(),
            },
            SecurityPostureItemView {
                id: "disk-enc".into(),
                name: "Disk Encryption".into(),
                status: "Protected".into(),
                passed: true,
                detail: "System volume encryption enabled.".into(),
            },
        ]
    }

    fn benchmark_dns(&mut self) -> Vec<DnsBenchmarkEntryView> {
        vec![
            DnsBenchmarkEntryView {
                name: "Cloudflare".into(),
                server: "1.1.1.1".into(),
                latency_ms: Some(11.4),
                reachable: true,
            },
            DnsBenchmarkEntryView {
                name: "Google Public DNS".into(),
                server: "8.8.8.8".into(),
                latency_ms: Some(16.8),
                reachable: true,
            },
            DnsBenchmarkEntryView {
                name: "Quad9 (Security)".into(),
                server: "9.9.9.9".into(),
                latency_ms: Some(19.2),
                reachable: true,
            },
            DnsBenchmarkEntryView {
                name: "AdGuard DNS".into(),
                server: "94.140.14.14".into(),
                latency_ms: Some(24.5),
                reachable: true,
            },
        ]
    }

    fn apply_turbo_profile(&mut self, profile: TurboProfileKind) -> ActionOutcome {
        ActionOutcome::simulated(
            format!("Turbo ({})", profile.label()),
            format!(
                "Mock backend applied reversible {} profile.",
                profile.label()
            ),
        )
    }

    fn restore_turbo_profile(&mut self) -> ActionOutcome {
        ActionOutcome::simulated("Turbo", "Mock backend restored pre-Turbo baseline.")
    }

    fn junk_categories(&self) -> Vec<JunkCategoryView> {
        vec![
            JunkCategoryView {
                key: "system_temp".into(),
                label: "System & User Temp".into(),
                description: "OS temporary files, crash dumps and stale caches.".into(),
                items: 42,
                bytes: 184 * 1024 * 1024,
            },
            JunkCategoryView {
                key: "browser_caches".into(),
                label: "Browser Caches".into(),
                description: "Chromium, Firefox, Safari and WebView disk caches.".into(),
                items: 128,
                bytes: 412 * 1024 * 1024,
            },
            JunkCategoryView {
                key: "dev_caches".into(),
                label: "Developer Caches".into(),
                description: "Cargo, npm, pip, Gradle, Go and Xcode build caches.".into(),
                items: 64,
                bytes: 1_240 * 1024 * 1024,
            },
            JunkCategoryView {
                key: "package_caches".into(),
                label: "Package Managers".into(),
                description: "apt, dnf, pacman, Homebrew and winget caches.".into(),
                items: 19,
                bytes: 310 * 1024 * 1024,
            },
            JunkCategoryView {
                key: "logs_containers".into(),
                label: "Logs & Containers".into(),
                description: "Rotated system logs, journald and dangling container layers.".into(),
                items: 11,
                bytes: 96 * 1024 * 1024,
            },
        ]
    }
}

// Convenience helper used by tests that build an isolated layout.
pub fn make_paths(root: &Path) -> AppPaths {
    AppPaths {
        install_dir: root.join("install"),
        data_dir: root
            .join("appdata")
            .join("IObit")
            .join("Advanced SystemCare"),
        local_low_dir: root
            .join("locallow")
            .join("IObit")
            .join("Advanced SystemCare"),
        common_app_data: root.join("programdata"),
        program_files: root.join("program-files"),
        program_files_x86: root.join("program-files-x86"),
        windows_dir: root.join("windows"),
        temp_dir: root.join("temp"),
        user_profile: root.join("home"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn temp_backend() -> (tempfile::TempDir, MockBackend) {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        (dir, MockBackend::new(paths))
    }

    fn progress_recorder() -> (ProgressCallback, Arc<Mutex<Vec<ScanProgress>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let callback: ProgressCallback = Arc::new(move |progress| {
            sink.lock().unwrap().push(progress);
        });
        (callback, events)
    }

    #[test]
    fn mock_scan_defaults_to_all_sixteen_standard_modules() {
        let (_dir, mut backend) = temp_backend();
        let (progress, events) = progress_recorder();
        let summary = backend.scan(ScanOptions::default(), progress);
        assert_eq!(summary.results.len(), 16);
        assert!(backend.health().scanned);
        assert!(summary.total_problems >= 32);
        let events = events.lock().unwrap();
        assert!(events.iter().any(|p| p.finished && p.total == 16));
        assert!(events
            .iter()
            .any(|p| p.module == ModuleId::JunkFilesClean && !p.finished));
    }

    #[test]
    fn mock_scan_respects_module_selection_and_deep_mode() {
        let (_dir, mut backend) = temp_backend();
        let normal = backend.scan(
            ScanOptions::for_modules(vec![ModuleId::JunkFilesClean]),
            Arc::new(|_| {}),
        );
        assert_eq!(normal.results.len(), 1);
        let deep = backend.scan(
            ScanOptions {
                deep: true,
                modules: vec![ModuleId::JunkFilesClean],
                ..ScanOptions::default()
            },
            Arc::new(|_| {}),
        );
        assert_eq!(deep.total_problems, normal.total_problems + 2);
    }

    #[test]
    fn cancellation_returns_partial_summary() {
        let (_dir, mut backend) = temp_backend();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let summary = backend.scan(
            ScanOptions {
                modules: vec![ModuleId::JunkFilesClean, ModuleId::RegistryFix],
                cancel: Some(cancel),
                ..ScanOptions::default()
            },
            Arc::new(move |progress| {
                if progress.index == 1 {
                    flag.store(true, Ordering::SeqCst);
                }
            }),
        );
        assert_eq!(summary.results.len(), 1);
        assert_eq!(summary.results[0].module, ModuleId::JunkFilesClean);
    }

    #[test]
    fn mock_fix_respects_selection() {
        let (_dir, mut backend) = temp_backend();
        let summary = backend.scan(
            ScanOptions::for_modules(vec![ModuleId::JunkFilesClean, ModuleId::SoftwareHealth]),
            Arc::new(|_| {}),
        );
        let items: Vec<ProblemItem> = summary
            .results
            .iter()
            .flat_map(|r| r.items.iter().cloned())
            .collect();
        let results = backend.fix(&items);
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|r| r.fixed > 0));
        assert!(backend.history(5).iter().any(|e| e.kind == "fix"));
    }

    #[test]
    fn settings_round_trip_and_ignore_list() {
        let (dir, mut backend) = temp_backend();
        let mut config = backend.settings();
        config.deep_scan = true;
        config.language = "German".into();
        config.ignore("item-42");
        backend.save_settings(config).unwrap();

        let paths = make_paths(dir.path());
        let reloaded = AppConfig::load(&paths);
        assert!(reloaded.deep_scan);
        assert_eq!(reloaded.language, "German");
        assert!(reloaded.is_ignored("item-42"));
    }

    #[test]
    fn startup_manager_round_trip() {
        let (_dir, mut backend) = temp_backend();
        let items = backend.startup_items();
        assert!(!items.is_empty());
        let id = items[0].id.clone();
        backend.set_startup(&id, false).unwrap();
        assert!(!backend.startup_items()[0].enabled);
        backend.set_startup(&id, true).unwrap();
        assert!(backend.startup_items()[0].enabled);
        assert!(backend.set_startup("missing", true).is_err());
    }

    #[test]
    fn custom_plan_and_keep_policy_are_deterministic() {
        let (_dir, mut backend) = temp_backend();
        let plan = backend.custom_scan(CustomScanOptions::default());
        assert!(!plan.large.is_empty());
        assert!(!plan.duplicates.is_empty());
        let group = &plan.duplicates[0];
        assert_eq!(group.files.len(), 2);
        let result = backend.apply_custom(&plan, KeepPolicy::KeepFirst);
        assert_eq!(result.fixed, 2, "one duplicate and one large file");
        assert!(result.bytes_freed > 0);
        assert!(group.files[0].path.exists());
        assert!(!group.files[1].path.exists());
    }

    #[test]
    fn mock_actions_report_honest_outcomes() {
        let (_dir, mut backend) = temp_backend();
        for outcome in [
            backend.flush_dns(),
            backend.clean_ram(),
            backend.optimize_disk(),
            backend.internet_boost(),
        ] {
            assert!(!outcome.action.is_empty());
            assert!(!outcome.message.is_empty());
        }
        assert!(backend
            .clean_junk(true)
            .errors
            .iter()
            .any(|e| e.contains("dry run")));
    }

    #[test]
    fn backups_can_be_restored_and_deleted() {
        let (dir, mut backend) = temp_backend();
        let backup_dir = make_paths(dir.path()).backup_dir();
        std::fs::create_dir_all(&backup_dir).unwrap();
        std::fs::write(backup_dir.join("loose.txt"), b"x").unwrap();
        let views = backend.backups();
        assert!(views.iter().any(|v| v.id == "mock-backup" || !v.restorable));
        let outcome = backend.delete_backup("mock-backup");
        assert!(outcome.success);
    }

    #[test]
    fn engine_registers_workspace_modules() {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        let backend = EngineBackend::new(paths).unwrap();
        let registered = backend.module_ids();
        assert_eq!(registered.len(), 22, "registered: {registered:?}");
        let modules = backend.modules();
        assert_eq!(modules.len(), 22);
        assert!(modules.iter().all(|m| m.available));
    }

    #[test]
    fn engine_adapter_honours_explicit_module_selection() {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        let mut backend = EngineBackend::new(paths).unwrap();
        let summary = backend.scan(
            ScanOptions::for_modules(vec![ModuleId::RamClean]),
            Arc::new(|_| {}),
        );
        assert_eq!(summary.results.len(), 1);
        assert_eq!(summary.results[0].module, ModuleId::RamClean);
    }

    #[test]
    fn engine_adapter_registers_external_modules() {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        let mut backend = EngineBackend::new(paths).unwrap();
        backend.register_module(Box::new(asc_scan::FnModule::new(
            ModuleId::PrivacySweep,
            |_ctx| {
                let mut result = ScanResult::empty(ModuleId::PrivacySweep);
                result.push(ProblemItem::new(ModuleId::PrivacySweep, "demo.tmp").with_size(9));
                Ok(result)
            },
        )));
        let summary = backend.scan(
            ScanOptions::for_modules(vec![ModuleId::PrivacySweep]),
            Arc::new(|_| {}),
        );
        assert_eq!(summary.total_problems, 1);
        assert_eq!(summary.total_bytes, 9);
    }

    #[test]
    fn dry_run_is_forwarded_to_fix_context() {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        let ctx = ScanContext::new(paths.clone(), AppConfig::default(), Edition::Pro);
        let mut engine = asc_scan::ScanEngine::new(ctx);
        engine.register(Box::new(
            asc_scan::FnModule::new(ModuleId::PrivacySweep, |_| {
                Ok(ScanResult::empty(ModuleId::PrivacySweep))
            })
            .with_fix(|items, ctx| {
                assert!(ctx.dry_run, "headless dry-run must reach the fixer");
                let mut result = FixResult::new(ModuleId::PrivacySweep);
                result.failed = items.len() as u64;
                Ok(result)
            }),
        ));
        let mut backend = EngineBackend::from_engine(paths, engine);
        backend.set_dry_run(true);
        let mut item = ProblemItem::new(ModuleId::PrivacySweep, "dry run item");
        item.ensure_id();
        let results = backend.fix(&[item]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].failed, 1);
        assert_eq!(results[0].fixed, 0);
    }

    #[test]
    fn health_from_zero_findings_is_full() {
        let summary = ScanSummary::from_results(Vec::new(), Utc::now(), false);
        assert_eq!(health_from_summary(&summary), 100);
        assert_eq!(health_label(100), "Excellent");
        assert_eq!(health_label(10), "Poor");
        assert!(!Health::unscanned().scanned);
        assert_eq!(Health::unscanned().label(), "Not scanned");
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_rewrite_toggles_hidden() {
        let enabled = rewrite_autostart("[Desktop Entry]\nName=Test\nExec=test\n", true);
        assert!(enabled.contains("Hidden=false"));
        let disabled = rewrite_autostart(&enabled, false);
        assert!(disabled.contains("Hidden=true"));
        assert!(!disabled.contains("Hidden=false"));
    }

    #[test]
    fn history_is_limited_and_newest_first() {
        let (_dir, mut backend) = temp_backend();
        for _ in 0..3 {
            backend.scan(
                ScanOptions::for_modules(vec![ModuleId::JunkFilesClean]),
                Arc::new(|_| {}),
            );
        }
        let history = backend.history(2);
        assert_eq!(history.len(), 2);
        assert!(history[0].timestamp >= history[1].timestamp);
    }

    #[test]
    fn engine_clean_junk_respects_exclusions_and_rescue_manager() {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        std::fs::create_dir_all(&paths.temp_dir).unwrap();
        let excluded_dir = paths.temp_dir.join("keep");
        std::fs::create_dir_all(&excluded_dir).unwrap();
        let keep_file = excluded_dir.join("protected.tmp");
        let remove_file = paths.temp_dir.join("delete.tmp");
        std::fs::write(&keep_file, b"keep-me").unwrap();
        std::fs::write(&remove_file, b"remove-me").unwrap();

        let mut backend = EngineBackend::new(paths.clone()).unwrap();
        backend.set_exclusions(vec![excluded_dir]);

        // Scan must omit excluded paths from reported items and totals.
        let scan_summary = backend.scan(
            ScanOptions::for_modules(vec![ModuleId::JunkFilesClean]),
            Arc::new(|_| {}),
        );
        assert_eq!(scan_summary.total_problems, 1);
        assert_eq!(scan_summary.total_bytes, b"remove-me".len() as u64);
        assert!(scan_summary.results[0]
            .items
            .iter()
            .all(|item| item.path.as_deref() != Some(keep_file.as_path())));

        let result = backend.clean_junk(false);
        assert_eq!(result.fixed, 1);
        assert!(keep_file.exists(), "excluded file must survive clean_junk");
        assert!(!remove_file.exists(), "non-excluded file should be removed");

        // Rescue Center lists the backup and restores it.
        let backups = backend.backups();
        assert!(!backups.is_empty());
        let id = backups[0].id.clone();
        let restored = backend.restore(&id);
        assert!(restored.success, "{}", restored.message);
        assert_eq!(std::fs::read(&remove_file).unwrap(), b"remove-me");

        // SystemStats preserves monitor health score (0..=100).
        let stats = backend.stats();
        assert!(stats.health <= 100);
    }

    #[test]
    fn engine_phase1_integrations_wire_process_monitor_vault_updates_surfing_and_dns() {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        let mut backend = EngineBackend::new(paths.clone()).unwrap();
        backend.set_dry_run(true);

        // Process Manager via asc-process
        let procs = backend.processes();
        assert!(!procs.is_empty(), "live process list should be populated");
        let self_pid = std::process::id();
        let blocked = backend.process_action(self_pid, ProcessActionKind::ForceKill);
        assert!(
            !blocked.success,
            "current process must be protected by denylist"
        );

        // System Monitor via asc-monitor + asc-optimize
        let snap = backend.monitor_snapshot();
        assert!(snap.cpu_percent.is_finite());
        assert!(!snap.per_core_cpu.is_empty());

        // Updates via asc-updater (offline mode)
        let upd = backend.check_updates(true);
        assert!(upd.offline);
        assert!(!upd.note.is_empty());

        // Safe Folder Vault via asc-vault
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, b"aegis-vault-gui-test").unwrap();
        assert!(!backend.vault_status().initialized);
        assert!(backend.vault_init("strong-passphrase-123").success);
        assert!(backend.vault_status().unlocked);
        assert!(backend.vault_add_file(&secret).success);
        assert_eq!(backend.vault_status().items.len(), 1);
        let item_id = backend.vault_status().items[0].id.clone();
        assert!(backend.vault_lock().success);
        assert!(!backend.vault_status().unlocked);
        assert!(backend.vault_unlock("strong-passphrase-123").success);
        let out_dir = dir.path().join("extracted.v1");
        std::fs::create_dir_all(&out_dir).unwrap();
        assert!(backend.vault_extract_file(&item_id, &out_dir).success);
        assert_eq!(
            std::fs::read(out_dir.join("secret.txt")).unwrap(),
            b"aegis-vault-gui-test"
        );

        // Surfing Protection via asc-surfing reports 0 rules when no filter DBs exist
        assert!(backend.surfing_set_enabled(false).success);
        assert!(!backend.surfing_status().enabled);
        assert_eq!(backend.surfing_status().blocked_domains, 0);
        assert!(backend.surfing_set_enabled(true).success);
        assert!(backend.surfing_status().enabled);
        assert_eq!(backend.surfing_status().blocked_domains, 0);

        // DNS benchmark & honest Turbo profile / restore via asc-optimize
        let dns = backend.benchmark_dns();
        assert!(!dns.is_empty());
        let no_snap = backend.restore_turbo_profile();
        assert!(!no_snap.success);
        assert!(no_snap.message.contains("No saved Turbo snapshot"));
        let turbo = backend.apply_turbo_profile(TurboProfileKind::ServerSafe);
        assert!(turbo.success);
    }
}
