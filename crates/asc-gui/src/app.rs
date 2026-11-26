//! AegisCare — modular 12-page Looking-Glass desktop shell (Dark + Light + System).
//!
//! All state transitions and background workers live here; each of the 12 page
//! views is isolated in [`crate::pages`], and all visual primitives live in
//! [`crate::theme`].

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use asc_core::ini::Ini;
use asc_core::model::{Category, FixResult, ModuleId, ProblemItem, ScanSummary};
use asc_core::{AppConfig, AppPaths};
use eframe::egui::{
    self, Align, Align2, Color32, Frame, Id, Key, Layout, Margin, Order, RichText, Rounding, Sense,
    Stroke, Ui, Vec2,
};

use crate::backend::{
    catalog_module_info, health_from_summary, human_size, module_caption, ActionOutcome,
    BackupView, CustomDuplicateGroup, CustomPlanView, CustomScanOptions, DnsBenchmarkEntryView,
    Health, HistoryEntry, JunkCategoryView, KeepPolicy, ModuleInfo, MonitorSnapshotView,
    ProcessActionKind, ProcessRowView, ProgressCallback, QuarantineEntryView, ScanOptions,
    ScanProgress, SecurityPostureItemView, StartupItemView, SurfingStatusView, SystemStats,
    TurboProfileKind, UpdateCategoryView, UpdateCheckView, VaultStatusView,
};
use crate::theme::{
    self, accent_button_themed, danger_button_themed, detect_system_is_light, ghost_button_themed,
    logo_themed, paint_backdrop, paint_icon, pill, sidebar_nav_item, status_dot, translucent,
    window_button_themed, Icon, SpringValue, TelemetrySeries, ThemeMode, ThemePalette, ThemeState,
};
use crate::Backend;

pub const WINDOW_TITLE: &str = "AegisCare";

pub const SIDEBAR_EXPANDED: f32 = 228.0;
pub const SIDEBAR_COLLAPSED: f32 = 64.0;
const SIDEBAR_NARROW: f32 = 204.0;
const TOPBAR_HEIGHT: f32 = 48.0;
const STATUSBAR_HEIGHT: f32 = 30.0;

/// Responsive layout metrics for desktop & compact windows (`960x640` minimum).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct ShellMetrics {
    pub screen_width: f32,
    pub sidebar_width: f32,
    pub content_margin: f32,
    pub content_width: f32,
    pub stat_columns: usize,
    pub module_columns: usize,
    pub hero_stacked: bool,
    pub compact_top_bar: bool,
}

impl ShellMetrics {
    pub(crate) fn for_width(screen_width: f32, sidebar_collapsed: bool) -> Self {
        let screen_width = screen_width.max(1.0);
        let sidebar_width = if sidebar_collapsed {
            SIDEBAR_COLLAPSED
        } else if screen_width < 1050.0 {
            SIDEBAR_NARROW
        } else {
            SIDEBAR_EXPANDED
        };
        let content_margin = if screen_width < 1050.0 { 18.0 } else { 26.0 };
        let content_width = (screen_width - sidebar_width - content_margin * 2.0 - 12.0).max(1.0);
        Self {
            screen_width,
            sidebar_width,
            content_margin,
            content_width,
            stat_columns: if screen_width < 900.0 { 2 } else { 4 },
            module_columns: if screen_width < 1050.0 { 3 } else { 4 },
            hero_stacked: content_width < 720.0,
            compact_top_bar: screen_width < 1020.0,
        }
    }
}

// ---------------------------------------------------------------------------
// 12 Pages & UI enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    Dashboard,
    Scan,
    Results,
    Clean,
    Process,
    Monitor,
    SpeedUp,
    Protect,
    Updates,
    Rescue,
    Settings,
    About,
}

impl Page {
    pub const ALL: [Page; 12] = [
        Page::Dashboard,
        Page::Scan,
        Page::Results,
        Page::Clean,
        Page::Process,
        Page::Monitor,
        Page::SpeedUp,
        Page::Protect,
        Page::Updates,
        Page::Rescue,
        Page::Settings,
        Page::About,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Dashboard => "dashboard",
            Self::Scan => "scan",
            Self::Results => "results",
            Self::Clean => "clean",
            Self::Process => "process",
            Self::Monitor => "monitor",
            Self::SpeedUp => "speedup",
            Self::Protect => "protect",
            Self::Updates => "updates",
            Self::Rescue => "rescue",
            Self::Settings => "settings",
            Self::About => "about",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Scan => "Scan",
            Self::Results => "Results",
            Self::Clean => "Clean",
            Self::Process => "Process Manager",
            Self::Monitor => "System Monitor",
            Self::SpeedUp => "Speed Up",
            Self::Protect => "Protect",
            Self::Updates => "Updates",
            Self::Rescue => "Rescue Center",
            Self::Settings => "Settings",
            Self::About => "About",
        }
    }

    pub fn icon(self) -> Icon {
        match self {
            Self::Dashboard => Icon::Dashboard,
            Self::Scan => Icon::Scan,
            Self::Results => Icon::Results,
            Self::Clean => Icon::Clean,
            Self::Process => Icon::Process,
            Self::Monitor => Icon::Monitor,
            Self::SpeedUp => Icon::SpeedUp,
            Self::Protect => Icon::Protect,
            Self::Updates => Icon::Updates,
            Self::Rescue => Icon::Rescue,
            Self::Settings => Icon::Settings,
            Self::About => Icon::About,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim().to_ascii_lowercase();
        match value.as_str() {
            "dashboard" | "home" => Some(Self::Dashboard),
            "scan" | "smart scan" => Some(Self::Scan),
            "results" | "fix" | "clean results" => Some(Self::Results),
            "clean" | "clean up" | "cleanup" => Some(Self::Clean),
            "process" | "processes" | "process manager" | "task manager" => Some(Self::Process),
            "monitor" | "system monitor" | "telemetry" | "performance" => Some(Self::Monitor),
            "speedup" | "speed up" | "speed-up" | "tuneup" | "turbo" => Some(Self::SpeedUp),
            "protect" | "protection" | "security" => Some(Self::Protect),
            "updates" | "update" | "updater" | "software updates" => Some(Self::Updates),
            "rescue" | "rescue center" | "backups" => Some(Self::Rescue),
            "settings" | "options" | "preferences" => Some(Self::Settings),
            "about" | "info" => Some(Self::About),
            _ => Self::ALL
                .into_iter()
                .find(|page| page.label().eq_ignore_ascii_case(&value)),
        }
    }

    pub fn subtitle(self) -> &'static str {
        match self {
            Self::Dashboard => "Your system at a glance",
            Self::Scan => "Choose what to inspect",
            Self::Results => "Review and fix findings",
            Self::Clean => "Reclaim disk space",
            Self::Process => "Inspect and manage running processes",
            Self::Monitor => "Real-time system telemetry",
            Self::SpeedUp => "Tune performance",
            Self::Protect => "Privacy, vault and local security",
            Self::Updates => "Software, library and firmware updates",
            Self::Rescue => "Restore changes and backups",
            Self::Settings => "Preferences, themes and automation",
            Self::About => "About AegisCare",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultTab {
    Clean,
    Optimize,
    Security,
}

impl ResultTab {
    pub const ALL: [ResultTab; 3] = [Self::Clean, Self::Optimize, Self::Security];

    pub fn label(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Optimize => "Optimize",
            Self::Security => "Security",
        }
    }

    pub fn category(self) -> Category {
        match self {
            Self::Clean => Category::Clean,
            Self::Optimize => Category::Optimize,
            Self::Security => Category::Security,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessFilterTab {
    All,
    Apps,
    Background,
    Anomalies,
    Suspicious,
    System,
}

impl ProcessFilterTab {
    pub const ALL: [ProcessFilterTab; 6] = [
        Self::All,
        Self::Apps,
        Self::Background,
        Self::Anomalies,
        Self::Suspicious,
        Self::System,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Apps => "Apps",
            Self::Background => "Background",
            Self::Anomalies => "Anomalies",
            Self::Suspicious => "Suspicious",
            Self::System => "System",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanState {
    Ready,
    Running,
    Done,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixState {
    Ready,
    Running,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowStatus {
    Pending,
    Running,
    Done,
    Error,
}

#[derive(Debug, Clone)]
pub struct ScanRow {
    pub module: ModuleId,
    pub name: String,
    pub status: RowStatus,
    pub problems: u64,
    pub bytes: u64,
    pub fraction: f32,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanTab {
    Junk,
    Leftovers,
    Browser,
    Large,
    Duplicates,
}

impl CleanTab {
    pub const ALL: [CleanTab; 5] = [
        Self::Junk,
        Self::Leftovers,
        Self::Browser,
        Self::Large,
        Self::Duplicates,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Junk => "Junk",
            Self::Leftovers => "Leftovers",
            Self::Browser => "Browser traces",
            Self::Large => "Large files",
            Self::Duplicates => "Duplicates",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectKind {
    PrivacyShield,
    Browser,
    Dns,
    Realtime,
}

impl ProtectKind {
    pub const ALL: [ProtectKind; 4] = [
        Self::PrivacyShield,
        Self::Browser,
        Self::Dns,
        Self::Realtime,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    DnsFlush,
    CleanRam,
    OptimizeDisk,
    InternetBoost,
    Turbo,
}

impl ActionKind {
    fn label(self) -> &'static str {
        match self {
            Self::DnsFlush => "DNS Flush",
            Self::CleanRam => "RAM Clean",
            Self::OptimizeDisk => "Disk Optimization",
            Self::InternetBoost => "Internet Boost",
            Self::Turbo => "Turbo profile",
        }
    }
}

// ---------------------------------------------------------------------------
// Ctrl+K Command Palette
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteCommand {
    Navigate(Page),
    SmartScan,
    CleanNow,
    CleanRam,
    FlushDns,
    ToggleTheme,
    ToggleTurbo,
    ToggleSidebar,
    CheckUpdates,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteEntry {
    pub title: String,
    pub subtitle: String,
    pub keywords: String,
    pub icon: Icon,
    pub command: PaletteCommand,
}

fn build_palette_entries() -> Vec<PaletteEntry> {
    let mut entries: Vec<PaletteEntry> = Page::ALL
        .into_iter()
        .map(|page| PaletteEntry {
            title: format!("Go to {}", page.label()),
            subtitle: page.subtitle().to_string(),
            keywords: format!("page nav {} {}", page.key(), page.label().to_lowercase()),
            icon: page.icon(),
            command: PaletteCommand::Navigate(page),
        })
        .collect();
    entries.extend([
        PaletteEntry {
            title: "Run Smart Scan".into(),
            subtitle: "Scan all 16 standard modules".into(),
            keywords: "smart scan check inspect modules".into(),
            icon: Icon::Scan,
            command: PaletteCommand::SmartScan,
        },
        PaletteEntry {
            title: "Clean Now".into(),
            subtitle: "Clean detected junk files with backup".into(),
            keywords: "clean junk temp cache free space".into(),
            icon: Icon::Clean,
            command: PaletteCommand::CleanNow,
        },
        PaletteEntry {
            title: "Clean RAM".into(),
            subtitle: "Trim safe process working sets".into(),
            keywords: "ram memory trim optimize".into(),
            icon: Icon::Memory,
            command: PaletteCommand::CleanRam,
        },
        PaletteEntry {
            title: "Flush DNS Cache".into(),
            subtitle: "Clear the local OS DNS resolver cache".into(),
            keywords: "dns flush network resolver cache".into(),
            icon: Icon::Globe,
            command: PaletteCommand::FlushDns,
        },
        PaletteEntry {
            title: "Toggle Dark / Light Theme".into(),
            subtitle: "Switch Looking-Glass appearance mode".into(),
            keywords: "theme dark light system skin appearance".into(),
            icon: Icon::Sun,
            command: PaletteCommand::ToggleTheme,
        },
        PaletteEntry {
            title: "Toggle Turbo Mode".into(),
            subtitle: "Arm or disarm reversible Turbo profile".into(),
            keywords: "turbo speed boost performance".into(),
            icon: Icon::SpeedUp,
            command: PaletteCommand::ToggleTurbo,
        },
        PaletteEntry {
            title: "Check for Updates".into(),
            subtitle: "Inspect OS, libraries and firmware updates".into(),
            keywords: "updates upgrade packages drivers firmware".into(),
            icon: Icon::Updates,
            command: PaletteCommand::CheckUpdates,
        },
        PaletteEntry {
            title: "Toggle Compact Sidebar".into(),
            subtitle: "Switch between full 248px sidebar and 68px icon rail".into(),
            keywords: "sidebar collapse expand rail layout".into(),
            icon: Icon::SidebarCollapse,
            command: PaletteCommand::ToggleSidebar,
        },
    ]);
    entries
}

fn fuzzy_score(haystack: &str, query: &str) -> Option<i32> {
    if query.is_empty() {
        return Some(100);
    }
    let hay = haystack.to_ascii_lowercase();
    let q = query.to_ascii_lowercase();
    if let Some(pos) = hay.find(&q) {
        return Some(200 - pos as i32);
    }
    // Ordered subsequence fuzzy match
    let mut chars = q.chars();
    let mut target = chars.next()?;
    let mut score = 50;
    for ch in hay.chars() {
        if ch == target {
            score += 10;
            if let Some(next) = chars.next() {
                target = next;
            } else {
                return Some(score);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Worker messages & Confirmation Diff Modal
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RescueKind {
    Restore,
    DeleteBackup,
}

enum WorkerMsg {
    Progress(ScanProgress),
    ScanDone(Box<dyn Backend>, ScanSummary),
    FixDone(Box<dyn Backend>, Vec<FixResult>),
    CleanDone(Box<dyn Backend>, FixResult),
    CustomDone(Box<dyn Backend>, CustomPlanView),
    CustomApplied(Box<dyn Backend>, FixResult, CleanTab),
    ActionDone(Box<dyn Backend>, Vec<ActionOutcome>),
    RescueDone(Box<dyn Backend>, ActionOutcome),
}

struct Worker {
    rx: Receiver<WorkerMsg>,
    cancel: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
pub(crate) enum PendingAction {
    Fix {
        count: usize,
        bytes: u64,
        backup: bool,
        preview: Vec<String>,
    },
    CleanJunk,
    CleanTab {
        tab: CleanTab,
        count: usize,
        bytes: u64,
        preview: Vec<String>,
    },
    ApplyCustom {
        tab: CleanTab,
        groups: usize,
        files: usize,
        bytes: u64,
        preview: Vec<String>,
    },
    Action(ActionKind),
    ApplyTurboProfile(TurboProfileKind),
    ProcessAction {
        pid: u32,
        name: String,
        action: ProcessActionKind,
    },
    ApplyUpdate {
        id: String,
        name: String,
        command: String,
    },
    Restore(String),
    DeleteBackup(String),
    ResetSettings,
}

impl PendingAction {
    fn title(&self) -> String {
        match self {
            Self::Fix { .. } => "Confirm fix diff".into(),
            Self::CleanJunk => "Clean junk files?".into(),
            Self::CleanTab { tab, .. } => format!("Clean {} findings?", tab.label()),
            Self::ApplyCustom { .. } => "Apply Custom Clean?".into(),
            Self::Action(ActionKind::CleanRam) => "Clean RAM?".into(),
            Self::Action(ActionKind::OptimizeDisk) => "Optimize disk?".into(),
            Self::Action(ActionKind::InternetBoost) => "Apply Internet Boost?".into(),
            Self::Action(ActionKind::Turbo) => "Apply Turbo profile?".into(),
            Self::Action(ActionKind::DnsFlush) => "Flush DNS cache?".into(),
            Self::ApplyTurboProfile(profile) => format!("Apply {} Turbo profile?", profile.label()),
            Self::ProcessAction { pid, name, action } => {
                format!("{} on {} (#{})?", action.label(), name, pid)
            }
            Self::ApplyUpdate { name, .. } => format!("Apply update: {name}?"),
            Self::Restore(_) => "Restore this backup?".into(),
            Self::DeleteBackup(_) => "Delete this backup?".into(),
            Self::ResetSettings => "Reset all settings?".into(),
        }
    }

    fn body(&self) -> String {
        match self {
            Self::Fix {
                count,
                bytes,
                backup,
                ..
            } => format!(
                "{count} selected item(s), {} in total. Backup before fix is {}.",
                human_size(*bytes),
                if *backup { "ON" } else { "OFF" }
            ),
            Self::CleanJunk => "Temporary files and caches selected by the junk scanner will be removed. A backup mirror is created first when backups are enabled.".into(),
            Self::CleanTab { tab, count, bytes, .. } => format!(
                "Apply {count} finding(s) in {} ({}). Advisory items are skipped; backups are created first when enabled.",
                tab.label(),
                human_size(*bytes)
            ),
            Self::ApplyCustom { groups, files, bytes, .. } => format!(
                "{groups} duplicate group(s) and {files} file(s), about {} reclaimable. Backups are created first when enabled.",
                human_size(*bytes)
            ),
            Self::Action(ActionKind::CleanRam) => "Safe process working sets are trimmed. Protected and system processes are never touched.".into(),
            Self::Action(ActionKind::OptimizeDisk) => "Mounted volumes above threshold are optimized (SSD TRIM or HDD defrag).".into(),
            Self::Action(ActionKind::InternetBoost) => "Safe local TCP / sysctl settings are applied with rollback state saved.".into(),
            Self::Action(ActionKind::Turbo) => "Turbo combines Internet Boost and RAM Clean.".into(),
            Self::Action(ActionKind::DnsFlush) => "The local resolver cache is flushed.".into(),
            Self::ApplyTurboProfile(profile) => format!(
                "{} All changes are reversible via the Restore button.",
                profile.description()
            ),
            Self::ProcessAction { pid, name, action } => format!(
                "Perform '{}' on process {} (PID {}). Protected OS processes are guarded by denylist.",
                action.label(),
                name,
                pid
            ),
            Self::ApplyUpdate { command, .. } => {
                format!("Consent required before executing update command:\n$ {command}")
            }
            Self::Restore(id) => format!("Files recorded in backup {id} are copied back to their original locations."),
            Self::DeleteBackup(id) => format!("Backup {id} is permanently deleted. This cannot be undone."),
            Self::ResetSettings => "Language, theme, automation, protection and backup preferences return to their defaults.".into(),
        }
    }

    fn preview_lines(&self) -> &[String] {
        match self {
            Self::Fix { preview, .. }
            | Self::CleanTab { preview, .. }
            | Self::ApplyCustom { preview, .. } => preview,
            _ => &[],
        }
    }

    fn confirm_label(&self) -> &'static str {
        match self {
            Self::Fix { .. } => "Fix selected",
            Self::CleanJunk => "Clean junk",
            Self::CleanTab { .. } => "Clean findings",
            Self::ApplyCustom { .. } => "Apply",
            Self::Action(_) | Self::ApplyTurboProfile(_) => "Apply",
            Self::ProcessAction { action, .. } => match action {
                ProcessActionKind::ForceKill => "Force kill",
                ProcessActionKind::Stop => "Stop",
                ProcessActionKind::Suspend => "Suspend",
                ProcessActionKind::Resume => "Resume",
                ProcessActionKind::SetPriority(_) => "Set priority",
            },
            Self::ApplyUpdate { .. } => "Apply update",
            Self::Restore(_) => "Restore",
            Self::DeleteBackup(_) => "Delete",
            Self::ResetSettings => "Reset",
        }
    }

    fn destructive(&self) -> bool {
        !matches!(
            self,
            Self::Action(ActionKind::DnsFlush)
                | Self::Action(ActionKind::CleanRam)
                | Self::ProcessAction {
                    action: ProcessActionKind::Resume | ProcessActionKind::SetPriority(_),
                    ..
                }
        )
    }
}

#[derive(Clone)]
struct Toast {
    id: u64,
    text: String,
    at: f64,
    tone: Color32,
}

// ---------------------------------------------------------------------------
// App State Machine
// ---------------------------------------------------------------------------

pub struct AscApp {
    pub(crate) backend: Option<Box<dyn Backend>>,
    worker: Option<Worker>,
    demo_backend: bool,
    pub(crate) paths: AppPaths,
    pub(crate) config: AppConfig,
    pub(crate) health: Health,
    pub(crate) health_spring: SpringValue,
    pub(crate) history: Vec<HistoryEntry>,
    pub(crate) modules: Vec<ModuleInfo>,
    pub(crate) stats: SystemStats,
    stats_at: Option<Instant>,

    // Dual-theme Prism UI engine
    pub(crate) theme_state: ThemeState,
    pub(crate) sidebar_collapsed: bool,
    pub(crate) dashboard_category: usize,
    pub(crate) dashboard_grid_view: bool,
    fonts_installed: bool,

    // Ctrl+K Command Palette
    palette_open: bool,
    palette_query: String,
    palette_selected: usize,
    palette_entries: Vec<PaletteEntry>,

    // Live telemetry ring buffers
    pub(crate) cpu_history: TelemetrySeries,
    pub(crate) mem_history: TelemetrySeries,
    pub(crate) disk_read_history: TelemetrySeries,
    pub(crate) disk_write_history: TelemetrySeries,
    pub(crate) net_rx_history: TelemetrySeries,
    pub(crate) net_tx_history: TelemetrySeries,

    // Navigation & animation clock
    page: Page,
    page_changed_at: f64,
    last_time: f64,
    last_activity_at: f64,
    animation_clock: f64,
    pub(crate) animation_time: f64,

    // Scan & Results
    pub(crate) scan_modules: BTreeSet<ModuleId>,
    pub(crate) deep_scan: bool,
    pub(crate) scan_state: ScanState,
    pub(crate) scan_rows: Vec<ScanRow>,
    pub(crate) scan_summary: Option<ScanSummary>,
    pub(crate) scan_fraction: f32,
    pub(crate) scan_message: String,
    stop_requested: bool,

    pub(crate) fix_state: FixState,
    pub(crate) fix_results: Vec<FixResult>,
    fixed_counts: (u64, u64, u64),
    fix_started: Option<Instant>,
    pub(crate) result_tab: ResultTab,
    pub(crate) results_filter: String,
    pub(crate) selected: BTreeSet<String>,

    // Clean & Custom Clean
    pub(crate) clean_tab: CleanTab,
    pub(crate) custom_options: CustomScanOptions,
    pub(crate) custom_folder_draft: String,
    pub(crate) custom_plan: Option<CustomPlanView>,
    pub(crate) custom_scanning: bool,
    pub(crate) keep_policy: KeepPolicy,
    pub(crate) last_clean: Option<FixResult>,
    pub(crate) junk_categories: Vec<JunkCategoryView>,

    // Process Manager
    pub(crate) processes: Vec<ProcessRowView>,
    pub(crate) processes_loaded: bool,
    pub(crate) process_filter: ProcessFilterTab,
    pub(crate) process_search: String,
    pub(crate) process_tree_view: bool,
    pub(crate) selected_pid: Option<u32>,

    // System Monitor
    pub(crate) monitor_snapshot: MonitorSnapshotView,
    pub(crate) monitor_loaded: bool,

    // Speed Up & Startup
    pub(crate) startup: Vec<StartupItemView>,
    pub(crate) startup_loaded: bool,
    pub(crate) turbo: bool,
    pub(crate) turbo_profile: TurboProfileKind,
    pub(crate) dns_benchmark: Vec<DnsBenchmarkEntryView>,

    // Protect (Vault / Quarantine / Surfing / Posture)
    pub(crate) privacy_shield: bool,
    pub(crate) protect_loaded: bool,
    pub(crate) quarantine_entries: Vec<QuarantineEntryView>,
    pub(crate) vault_status: VaultStatusView,
    pub(crate) vault_passphrase: String,
    pub(crate) vault_file_draft: String,
    pub(crate) surfing_status: SurfingStatusView,
    pub(crate) security_posture: Vec<SecurityPostureItemView>,

    // Updates
    pub(crate) updates_loaded: bool,
    pub(crate) updates_offline: bool,
    pub(crate) updates_tab: UpdateCategoryView,
    pub(crate) update_check: UpdateCheckView,

    // Settings & Rescue
    pub(crate) start_minimized: bool,
    pub(crate) exclusions: Vec<String>,
    pub(crate) exclusion_draft: String,
    pub(crate) settings_status: Option<(bool, String)>,
    pub(crate) rescue: Vec<BackupView>,
    pub(crate) rescue_loaded: bool,

    // Overlays
    pub(crate) pending: Option<PendingAction>,
    toasts: VecDeque<Toast>,
    next_toast_id: u64,
    dry_run: bool,
    start_minimized_applied: bool,
    screenshot_capture: Option<ScreenshotCaptureState>,
}

struct ScreenshotCaptureState {
    dir: PathBuf,
    demo_mode: bool,
    targets: Vec<(&'static str, Page, ThemeMode)>,
    index: usize,
    settle_frames: u8,
    requested: bool,
    step_started: Option<Instant>,
}

impl ScreenshotCaptureState {
    fn from_env() -> Option<Self> {
        if let Some(dir) = std::env::var_os("ASC_DEMO_DIR") {
            if !dir.is_empty() {
                return Some(Self {
                    dir: PathBuf::from(dir),
                    demo_mode: true,
                    targets: vec![
                        ("demo_00.png", Page::Dashboard, ThemeMode::Dark),
                        ("demo_01.png", Page::Dashboard, ThemeMode::Dark),
                        ("demo_02.png", Page::Dashboard, ThemeMode::Dark),
                        ("demo_03.png", Page::Dashboard, ThemeMode::Dark),
                        ("demo_04.png", Page::Dashboard, ThemeMode::Dark),
                        ("demo_05.png", Page::Scan, ThemeMode::Dark),
                        ("demo_06.png", Page::Scan, ThemeMode::Dark),
                        ("demo_07.png", Page::Results, ThemeMode::Dark),
                        ("demo_08.png", Page::Process, ThemeMode::Dark),
                        ("demo_09.png", Page::Process, ThemeMode::Dark),
                        ("demo_10.png", Page::Monitor, ThemeMode::Dark),
                        ("demo_11.png", Page::Monitor, ThemeMode::Dark),
                        ("demo_12.png", Page::SpeedUp, ThemeMode::Dark),
                        ("demo_13.png", Page::Protect, ThemeMode::Dark),
                        ("demo_14.png", Page::Dashboard, ThemeMode::Light),
                        ("demo_15.png", Page::Dashboard, ThemeMode::Light),
                    ],
                    index: 0,
                    settle_frames: 0,
                    requested: false,
                    step_started: None,
                });
            }
        }
        let dir = std::env::var_os("ASC_SCREENSHOT_DIR")?;
        if dir.is_empty() {
            return None;
        }
        Some(Self {
            dir: PathBuf::from(dir),
            demo_mode: false,
            targets: vec![
                ("dashboard-dark.png", Page::Dashboard, ThemeMode::Dark),
                ("dashboard-light.png", Page::Dashboard, ThemeMode::Light),
                ("process-manager.png", Page::Process, ThemeMode::Dark),
                ("system-monitor.png", Page::Monitor, ThemeMode::Dark),
                ("clean.png", Page::Clean, ThemeMode::Dark),
                ("protect.png", Page::Protect, ThemeMode::Dark),
                ("rescue-center.png", Page::Rescue, ThemeMode::Dark),
            ],
            index: 0,
            settle_frames: 0,
            requested: false,
            step_started: None,
        })
    }
}

impl AscApp {
    pub fn new(backend: Box<dyn Backend>) -> Self {
        let paths = backend.paths().clone();
        let config = backend.settings();
        let health = backend.health();
        let history = backend.history(40);
        let modules = backend.modules();
        let demo_backend = backend.is_demo();
        let junk_categories = backend.junk_categories();
        let initial_mode = ThemeMode::parse(&config.skin);
        let (turbo, privacy_shield, exclusions, start_minimized) = load_gui_preferences(&paths);
        let initial_score = if health.scanned {
            health.level as f32
        } else {
            0.0
        };
        let mut app = Self {
            backend: Some(backend),
            worker: None,
            demo_backend,
            paths: paths.clone(),
            config,
            health,
            health_spring: SpringValue::new(initial_score),
            history,
            modules,
            stats: SystemStats::default(),
            stats_at: None,
            theme_state: ThemeState::new(initial_mode, false),
            sidebar_collapsed: false,
            dashboard_category: 0,
            dashboard_grid_view: true,
            fonts_installed: false,
            palette_open: false,
            palette_query: String::new(),
            palette_selected: 0,
            palette_entries: build_palette_entries(),
            cpu_history: TelemetrySeries::new(40),
            mem_history: TelemetrySeries::new(40),
            disk_read_history: TelemetrySeries::new(40),
            disk_write_history: TelemetrySeries::new(40),
            net_rx_history: TelemetrySeries::new(40),
            net_tx_history: TelemetrySeries::new(40),
            page: Page::Dashboard,
            page_changed_at: 0.0,
            last_time: 0.0,
            last_activity_at: 0.0,
            animation_clock: 0.0,
            animation_time: 0.0,
            scan_modules: ModuleId::ALL.into_iter().collect(),
            deep_scan: false,
            scan_state: ScanState::Ready,
            scan_rows: ModuleId::ALL
                .into_iter()
                .map(|module| ScanRow {
                    module,
                    name: module_caption(module).1.to_string(),
                    status: RowStatus::Pending,
                    problems: 0,
                    bytes: 0,
                    fraction: 0.0,
                    message: String::new(),
                })
                .collect(),
            scan_summary: None,
            scan_fraction: 0.0,
            scan_message: String::new(),
            stop_requested: false,
            fix_state: FixState::Ready,
            fix_results: Vec::new(),
            fixed_counts: (0, 0, 0),
            fix_started: None,
            result_tab: ResultTab::Clean,
            results_filter: String::new(),
            selected: BTreeSet::new(),
            clean_tab: CleanTab::Junk,
            custom_options: CustomScanOptions {
                roots: default_custom_roots(&paths),
                ..CustomScanOptions::default()
            },
            custom_folder_draft: String::new(),
            custom_plan: None,
            custom_scanning: false,
            keep_policy: KeepPolicy::KeepFirst,
            last_clean: None,
            junk_categories,
            processes: Vec::new(),
            processes_loaded: false,
            process_filter: ProcessFilterTab::All,
            process_search: String::new(),
            process_tree_view: false,
            selected_pid: None,
            monitor_snapshot: MonitorSnapshotView::default(),
            monitor_loaded: false,
            startup: Vec::new(),
            startup_loaded: false,
            turbo,
            turbo_profile: TurboProfileKind::Balanced,
            dns_benchmark: Vec::new(),
            privacy_shield,
            protect_loaded: false,
            quarantine_entries: Vec::new(),
            vault_status: VaultStatusView::default(),
            vault_passphrase: String::new(),
            vault_file_draft: String::new(),
            surfing_status: SurfingStatusView::default(),
            security_posture: Vec::new(),
            updates_loaded: false,
            updates_offline: true,
            updates_tab: UpdateCategoryView::OsApp,
            update_check: UpdateCheckView::default(),
            start_minimized,
            exclusions,
            exclusion_draft: String::new(),
            settings_status: None,
            rescue: Vec::new(),
            rescue_loaded: false,
            pending: None,
            toasts: VecDeque::new(),
            next_toast_id: 1,
            dry_run: false,
            start_minimized_applied: false,
            screenshot_capture: ScreenshotCaptureState::from_env(),
        };
        app.sync_backend_exclusions();
        app.refresh_stats();
        app.deep_scan = app.config.deep_scan;
        app
    }

    pub fn with_start_page(mut self, page: Page) -> Self {
        self.navigate(page);
        self
    }

    // -- theme & palette accessors ------------------------------------------

    pub fn theme_mode(&self) -> ThemeMode {
        self.theme_state.mode()
    }

    pub fn theme_palette(&self) -> ThemePalette {
        self.theme_state.palette()
    }

    pub fn set_theme_mode(&mut self, mode: ThemeMode, system_is_light: bool) {
        self.theme_state
            .set_mode(mode, self.last_time, system_is_light);
        self.config.skin = mode.as_str().to_string();
        let _ = self.persist_config();
    }

    pub fn snap_theme(&mut self, mode: ThemeMode, system_is_light: bool) {
        self.theme_state
            .set_mode(mode, self.last_time, system_is_light);
        self.theme_state.snap(system_is_light);
        self.config.skin = mode.as_str().to_string();
    }

    pub fn open_command_palette(&mut self) {
        self.palette_open = true;
        self.palette_query.clear();
        self.palette_selected = 0;
    }

    pub fn close_command_palette(&mut self) {
        self.palette_open = false;
    }

    pub fn is_command_palette_open(&self) -> bool {
        self.palette_open
    }

    pub fn command_palette_results(&self, query: &str) -> Vec<PaletteEntry> {
        let mut scored: Vec<(i32, PaletteEntry)> = self
            .palette_entries
            .iter()
            .filter_map(|entry| {
                let hay = format!("{} {} {}", entry.title, entry.subtitle, entry.keywords);
                fuzzy_score(&hay, query).map(|s| (s, entry.clone()))
            })
            .collect();
        scored.sort_by_key(|a| std::cmp::Reverse(a.0));
        scored.into_iter().map(|(_, e)| e).collect()
    }

    pub fn execute_palette_command(&mut self, cmd: PaletteCommand, system_is_light: bool) {
        self.palette_open = false;
        match cmd {
            PaletteCommand::Navigate(page) => self.navigate(page),
            PaletteCommand::SmartScan => {
                self.select_all_scan_modules(true);
                self.start_scan();
            }
            PaletteCommand::CleanNow => {
                self.request_clean_junk();
            }
            PaletteCommand::CleanRam => {
                self.request_action(ActionKind::CleanRam);
            }
            PaletteCommand::FlushDns => {
                self.request_action(ActionKind::DnsFlush);
            }
            PaletteCommand::ToggleTheme => {
                let next = match self.theme_mode() {
                    ThemeMode::Dark => ThemeMode::Light,
                    ThemeMode::Light => ThemeMode::Dark,
                    ThemeMode::System => {
                        if system_is_light {
                            ThemeMode::Dark
                        } else {
                            ThemeMode::Light
                        }
                    }
                };
                self.set_theme_mode(next, system_is_light);
                self.notify(format!("Theme switched to {}.", next.full_label()));
            }
            PaletteCommand::ToggleTurbo => {
                let next = !self.turbo;
                self.set_turbo(next);
                self.notify(format!(
                    "Turbo profile {}.",
                    if next { "armed" } else { "disarmed" }
                ));
            }
            PaletteCommand::ToggleSidebar => {
                self.sidebar_collapsed = !self.sidebar_collapsed;
            }
            PaletteCommand::CheckUpdates => {
                self.navigate(Page::Updates);
                self.refresh_updates();
            }
        }
    }

    // -- read-only accessors ------------------------------------------------

    pub fn page(&self) -> Page {
        self.page
    }
    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }
    pub fn config(&self) -> &AppConfig {
        &self.config
    }
    pub fn config_mut(&mut self) -> &mut AppConfig {
        &mut self.config
    }
    pub fn health(&self) -> &Health {
        &self.health
    }
    pub fn history(&self) -> &[HistoryEntry] {
        &self.history
    }
    pub fn modules(&self) -> &[ModuleInfo] {
        &self.modules
    }
    pub fn stats(&self) -> &SystemStats {
        &self.stats
    }
    pub fn scan_state(&self) -> ScanState {
        self.scan_state
    }
    pub fn scan_rows(&self) -> &[ScanRow] {
        &self.scan_rows
    }
    pub fn scan_summary(&self) -> Option<&ScanSummary> {
        self.scan_summary.as_ref()
    }
    pub fn selected_scan_modules(&self) -> Vec<ModuleId> {
        ModuleId::ALL
            .into_iter()
            .filter(|module| self.scan_modules.contains(module))
            .collect()
    }
    pub fn selected_ids(&self) -> &BTreeSet<String> {
        &self.selected
    }
    pub fn active_tab(&self) -> ResultTab {
        self.result_tab
    }
    pub fn fix_state(&self) -> FixState {
        self.fix_state
    }
    pub fn fix_results(&self) -> &[FixResult] {
        &self.fix_results
    }
    pub fn fixed_counts(&self) -> (u64, u64, u64) {
        self.fixed_counts
    }
    pub fn settings_status(&self) -> Option<&(bool, String)> {
        self.settings_status.as_ref()
    }
    pub fn is_busy(&self) -> bool {
        self.worker.is_some()
    }
    pub fn set_dry_run(&mut self, dry_run: bool) {
        self.dry_run = dry_run;
        if let Some(backend) = &mut self.backend {
            backend.set_dry_run(dry_run);
        }
    }
    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }
    pub fn scan_fraction(&self) -> f32 {
        self.scan_fraction
    }
    pub fn counters(&self) -> (u64, u64, u64) {
        self.scan_summary
            .as_ref()
            .map(ScanSummary::counts)
            .unwrap_or((0, 0, 0))
    }
    pub fn counter_line(&self) -> String {
        let (c, o, s) = self.counters();
        format!("Clean({c}) Optimize({o}) Security({s})")
    }
    pub fn is_dry_run_note(&self) -> bool {
        self.dry_run
    }

    pub fn module_info(&self, id: ModuleId) -> ModuleInfo {
        self.modules
            .iter()
            .find(|module| module.id == id)
            .cloned()
            .unwrap_or_else(|| catalog_module_info(id, true))
    }

    pub fn module_count(&self, id: ModuleId) -> u64 {
        self.scan_summary
            .as_ref()
            .and_then(|summary| summary.results.iter().find(|result| result.module == id))
            .map(|result| result.problems)
            .unwrap_or(0)
    }

    pub fn notify(&mut self, message: impl Into<String>) {
        let tone = self.theme_palette().accent;
        self.notify_tone(message, tone);
    }

    pub(crate) fn notify_tone(&mut self, message: impl Into<String>, tone: Color32) {
        let red = self.theme_palette().red;
        if !self.config.notify && tone != red {
            return;
        }
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.wrapping_add(1);
        self.toasts.push_back(Toast {
            id,
            text: message.into(),
            at: self.last_time,
            tone,
        });
        while self.toasts.len() > 5 {
            self.toasts.pop_front();
        }
    }

    pub fn notification_texts(&self) -> Vec<String> {
        self.toasts.iter().map(|toast| toast.text.clone()).collect()
    }

    // -- navigation ---------------------------------------------------------

    pub fn navigate(&mut self, page: Page) {
        if self.page != page {
            self.page = page;
            self.page_changed_at = self.last_time;
            self.last_activity_at = self.last_time;
        }
        match page {
            Page::Process if !self.processes_loaded => self.refresh_processes(),
            Page::Monitor if !self.monitor_loaded => self.refresh_monitor_snapshot(),
            Page::SpeedUp if !self.startup_loaded => self.refresh_startup(),
            Page::Protect if !self.protect_loaded => self.refresh_protect_views(),
            Page::Updates if !self.updates_loaded => self.refresh_updates(),
            Page::Rescue if !self.rescue_loaded => self.refresh_rescue(),
            _ => {}
        }
    }

    pub fn go_back(&mut self) {
        self.navigate(Page::Dashboard);
    }

    // -- Phase 1 page actions -----------------------------------------------

    pub fn refresh_processes(&mut self) {
        if let Some(backend) = &mut self.backend {
            self.processes = backend.processes();
            self.processes_loaded = true;
        }
    }

    pub fn processes(&self) -> &[ProcessRowView] {
        &self.processes
    }

    pub fn run_process_action(&mut self, pid: u32, action: ProcessActionKind) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed(action.label(), "Backend busy.");
        };
        let outcome = backend.process_action(pid, action);
        let p = self.theme_palette();
        let tone = if outcome.success {
            if outcome.simulated {
                p.warn
            } else {
                p.green
            }
        } else {
            p.red
        };
        self.notify_tone(format!("{}: {}", outcome.action, outcome.message), tone);
        self.refresh_processes();
        outcome
    }

    pub fn refresh_monitor_snapshot(&mut self) {
        if let Some(backend) = &mut self.backend {
            let snap = backend.monitor_snapshot();
            self.cpu_history.push(snap.cpu_percent);
            let mem_pct = if snap.mem_total > 0 {
                snap.mem_used as f32 * 100.0 / snap.mem_total as f32
            } else {
                0.0
            };
            self.mem_history.push(mem_pct);
            self.disk_read_history.push(snap.disk_read_bps as f32);
            self.disk_write_history.push(snap.disk_write_bps as f32);
            self.net_rx_history.push(snap.net_rx_bps as f32);
            self.net_tx_history.push(snap.net_tx_bps as f32);
            self.monitor_snapshot = snap;
            self.monitor_loaded = true;
            self.stats_at = Some(Instant::now());
        }
    }

    pub fn monitor_snapshot(&self) -> &MonitorSnapshotView {
        &self.monitor_snapshot
    }

    pub fn refresh_updates(&mut self) {
        if let Some(backend) = &mut self.backend {
            self.update_check = backend.check_updates(self.updates_offline);
            self.updates_loaded = true;
        }
    }

    pub fn update_check(&self) -> &UpdateCheckView {
        &self.update_check
    }

    pub fn apply_update_action(&mut self, id: &str, dry_run: bool) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Update", "Backend busy.");
        };
        let outcome = backend.apply_update(id, dry_run || self.dry_run);
        let p = self.theme_palette();
        let tone = if outcome.success { p.green } else { p.red };
        self.notify_tone(format!("{}: {}", outcome.action, outcome.message), tone);
        outcome
    }

    pub fn refresh_protect_views(&mut self) {
        if let Some(backend) = &self.backend {
            self.quarantine_entries = backend.quarantine_list();
            self.vault_status = backend.vault_status();
            self.surfing_status = backend.surfing_status();
            self.security_posture = backend.security_posture();
            self.protect_loaded = true;
        }
    }

    pub fn set_surfing_enabled(&mut self, enabled: bool) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Surfing Protection", "Backend busy.");
        };
        let outcome = backend.surfing_set_enabled(enabled);
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        self.refresh_protect_views();
        outcome
    }

    pub fn restore_quarantine(&mut self, id: &str) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Quarantine", "Backend busy.");
        };
        let outcome = backend.quarantine_restore(id);
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        self.refresh_protect_views();
        outcome
    }

    pub fn purge_quarantine(&mut self, id: &str) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Quarantine", "Backend busy.");
        };
        let outcome = backend.quarantine_purge(id);
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        self.refresh_protect_views();
        outcome
    }

    pub fn vault_init_action(&mut self, passphrase: &str) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Safe Folder Vault", "Backend busy.");
        };
        let outcome = backend.vault_init(passphrase);
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        self.refresh_protect_views();
        outcome
    }

    pub fn vault_unlock_action(&mut self, passphrase: &str) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Safe Folder Vault", "Backend busy.");
        };
        let outcome = backend.vault_unlock(passphrase);
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        self.refresh_protect_views();
        outcome
    }

    pub fn vault_lock_action(&mut self) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Safe Folder Vault", "Backend busy.");
        };
        let outcome = backend.vault_lock();
        let p = self.theme_palette();
        self.notify_tone(format!("{}: {}", outcome.action, outcome.message), p.accent);
        self.refresh_protect_views();
        outcome
    }

    pub fn vault_add_file_action(&mut self, path: &Path) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Safe Folder Vault", "Backend busy.");
        };
        let outcome = backend.vault_add_file(path);
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        self.refresh_protect_views();
        outcome
    }

    pub fn vault_extract_action(&mut self, id: &str, dest: &Path) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Safe Folder Vault", "Backend busy.");
        };
        let outcome = backend.vault_extract_file(id, dest);
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        self.refresh_protect_views();
        outcome
    }

    pub fn run_dns_benchmark(&mut self) {
        if let Some(backend) = &mut self.backend {
            self.dns_benchmark = backend.benchmark_dns();
            self.notify(format!(
                "DNS benchmark completed ({} resolver(s)).",
                self.dns_benchmark.len()
            ));
        }
    }

    pub fn apply_turbo_profile_action(&mut self, profile: TurboProfileKind) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Turbo", "Backend busy.");
        };
        let outcome = backend.apply_turbo_profile(profile);
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        outcome
    }

    pub fn restore_turbo_profile_action(&mut self) -> ActionOutcome {
        let Some(backend) = &mut self.backend else {
            return ActionOutcome::failed("Turbo", "Backend busy.");
        };
        let outcome = backend.restore_turbo_profile();
        let p = self.theme_palette();
        self.notify_tone(
            format!("{}: {}", outcome.action, outcome.message),
            if outcome.success { p.green } else { p.red },
        );
        outcome
    }

    // -- scan ---------------------------------------------------------------

    pub fn toggle_scan_module(&mut self, module: ModuleId, selected: bool) {
        if selected {
            self.scan_modules.insert(module);
        } else {
            self.scan_modules.remove(&module);
        }
    }

    pub fn select_all_scan_modules(&mut self, selected: bool) {
        self.scan_modules.clear();
        if selected {
            self.scan_modules.extend(ModuleId::ALL);
        }
    }

    pub fn start_scan(&mut self) -> bool {
        let modules = self.selected_scan_modules();
        self.start_scan_with(modules)
    }

    pub fn start_scan_with(&mut self, modules: Vec<ModuleId>) -> bool {
        if self.worker.is_some() {
            self.notify("Another task is already running.");
            return false;
        }
        let modules: Vec<ModuleId> = modules
            .into_iter()
            .filter(|module| {
                self.modules
                    .iter()
                    .any(|info| info.id == *module && info.available)
            })
            .collect();
        if modules.is_empty() {
            self.notify("Select at least one module to scan.");
            return false;
        }
        let Some(mut backend) = self.backend.take() else {
            self.notify("The scan engine is not available.");
            return false;
        };
        let cancel = backend.cancel_token();
        cancel.store(false, Ordering::SeqCst);
        backend.set_dry_run(self.dry_run);
        let options = ScanOptions {
            deep: self.deep_scan || self.config.deep_scan,
            modules: modules.clone(),
            dry_run: self.dry_run,
            drives: Vec::new(),
            cancel: Some(cancel.clone()),
        };
        let total = modules.len();
        self.scan_state = ScanState::Running;
        self.stop_requested = false;
        self.scan_fraction = 0.0;
        self.scan_message = "Starting scan...".into();
        self.scan_summary = None;
        self.fix_state = FixState::Ready;
        self.fix_results.clear();
        self.selected.clear();
        self.scan_rows = modules
            .iter()
            .map(|module| ScanRow {
                module: *module,
                name: module_caption(*module).1.to_string(),
                status: RowStatus::Pending,
                problems: 0,
                bytes: 0,
                fraction: 0.0,
                message: String::new(),
            })
            .collect();
        self.page = Page::Scan;
        self.page_changed_at = self.last_time;

        let (tx, rx) = channel();
        let sink = tx.clone();
        let progress: ProgressCallback = Arc::new(move |progress| {
            let _ = sink.send(WorkerMsg::Progress(progress));
        });
        std::thread::spawn(move || {
            let summary = backend.scan(options, progress);
            let _ = tx.send(WorkerMsg::ScanDone(backend, summary));
        });
        self.worker = Some(Worker { rx, cancel });
        self.notify(format!("Scanning {total} module(s)..."));
        true
    }

    pub fn scan_blocking(&mut self) -> bool {
        let modules = self.selected_scan_modules();
        self.scan_blocking_with(modules)
    }

    pub fn scan_blocking_with(&mut self, modules: Vec<ModuleId>) -> bool {
        if self.worker.is_some() {
            return false;
        }
        let modules: Vec<ModuleId> = modules
            .into_iter()
            .filter(|module| {
                self.modules
                    .iter()
                    .any(|info| info.id == *module && info.available)
            })
            .collect();
        if modules.is_empty() {
            return false;
        }
        let Some(mut backend) = self.backend.take() else {
            return false;
        };
        backend.set_dry_run(self.dry_run);
        self.scan_state = ScanState::Running;
        self.stop_requested = false;
        self.scan_message = "Scanning...".into();
        self.scan_fraction = 0.0;
        self.scan_rows = modules
            .iter()
            .map(|module| ScanRow {
                module: *module,
                name: module_caption(*module).1.to_string(),
                status: RowStatus::Running,
                problems: 0,
                bytes: 0,
                fraction: 0.0,
                message: String::new(),
            })
            .collect();
        let options = ScanOptions {
            deep: self.deep_scan || self.config.deep_scan,
            modules,
            dry_run: self.dry_run,
            drives: Vec::new(),
            cancel: Some(backend.cancel_token()),
        };
        let summary = backend.scan(options, Arc::new(|_| {}));
        self.backend = Some(backend);
        self.finish_scan(summary);
        true
    }

    pub fn stop_scan(&mut self) {
        self.stop_requested = true;
        if let Some(worker) = &self.worker {
            worker.cancel.store(true, Ordering::SeqCst);
        }
        if let Some(backend) = &self.backend {
            backend.cancel();
        }
        self.notify("Stopping after the current module...");
    }

    fn apply_progress(&mut self, progress: ScanProgress) {
        self.scan_fraction = progress.overall_fraction();
        self.scan_message = progress.message.clone();
        let fraction = if progress.units > 0 {
            (progress.current as f32 / progress.units as f32).clamp(0.0, 1.0)
        } else if progress.finished {
            1.0
        } else {
            0.0
        };
        if let Some(row) = self
            .scan_rows
            .iter_mut()
            .find(|row| row.module == progress.module)
        {
            row.status = if progress.finished {
                if progress.error.is_some() {
                    RowStatus::Error
                } else {
                    RowStatus::Done
                }
            } else {
                RowStatus::Running
            };
            row.problems = progress.problems;
            row.bytes = progress.bytes;
            row.fraction = fraction;
            row.message = progress.error.unwrap_or(progress.message);
        }
    }

    fn finish_scan(&mut self, summary: ScanSummary) {
        self.selected.clear();
        for result in &summary.results {
            for item in &result.items {
                if item.fixable && !self.config.is_ignored(&item.id) && !self.is_excluded(item) {
                    self.selected.insert(item.id.clone());
                }
            }
        }
        self.scan_summary = Some(summary.clone());
        self.scan_fraction = 1.0;
        self.scan_message = if self.stop_requested {
            "Scan stopped".into()
        } else {
            format!(
                "Scan complete - {} item(s), {}",
                summary.total_problems,
                human_size(summary.total_bytes)
            )
        };
        self.scan_state = if self.stop_requested {
            ScanState::Cancelled
        } else {
            ScanState::Done
        };
        let level = health_from_summary(&summary);
        self.health = Health {
            level,
            scanned: true,
            last_checked: Some(summary.finished_at),
            source: "scan".into(),
        };
        self.health_spring.set_target(level as f32);
        for row in &mut self.scan_rows {
            if let Some(result) = summary
                .results
                .iter()
                .find(|result| result.module == row.module)
            {
                row.status = if result.error.is_some() {
                    RowStatus::Error
                } else {
                    RowStatus::Done
                };
                row.problems = result.problems;
                row.bytes = result.bytes;
                row.fraction = 1.0;
                row.message = if result.problems == 0 {
                    "No issues".into()
                } else {
                    format!("{} item(s)", result.problems)
                };
            }
        }
        self.navigate(Page::Results);
        self.refresh_backend_views();
        let p = self.theme_palette();
        let errors: Vec<String> = summary
            .results
            .iter()
            .filter_map(|result| {
                result
                    .error
                    .as_ref()
                    .map(|error| format!("{}: {error}", module_caption(result.module).1))
            })
            .collect();
        if !errors.is_empty() {
            self.notify_tone(
                format!("{} module(s) failed: {}", errors.len(), errors.join("; ")),
                p.red,
            );
        }
        if summary.total_problems == 0 && errors.is_empty() {
            self.notify_tone("Scan complete. No issues found.", p.green);
        } else if errors.is_empty() {
            self.notify(format!(
                "Scan complete: {} item(s), {}",
                summary.total_problems,
                human_size(summary.total_bytes)
            ));
        }
    }

    // -- results ------------------------------------------------------------

    pub fn set_active_tab(&mut self, tab: ResultTab) {
        self.result_tab = tab;
    }

    fn item_in_tab(&self, item: &ProblemItem, tab: ResultTab) -> bool {
        item.module.category() == tab.category()
            && !self.config.is_ignored(&item.id)
            && !self.is_excluded(item)
    }

    pub fn tab_items(&self, tab: ResultTab) -> Vec<ProblemItem> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .results
                    .iter()
                    .flat_map(|result| result.items.iter())
                    .filter(|item| self.item_in_tab(item, tab))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn tab_counts(&self, tab: ResultTab) -> (u64, u64) {
        let items = self.tab_items(tab);
        (items.len() as u64, items.iter().map(|item| item.size).sum())
    }

    pub fn tab_selectable_count(&self, tab: ResultTab) -> usize {
        self.tab_items(tab)
            .iter()
            .filter(|item| item.fixable)
            .count()
    }

    pub fn tab_selected_count(&self, tab: ResultTab) -> usize {
        self.tab_items(tab)
            .iter()
            .filter(|item| self.selected.contains(&item.id))
            .count()
    }

    pub fn tab_all_selected(&self, tab: ResultTab) -> bool {
        let selectable = self.tab_selectable_count(tab);
        selectable > 0 && self.tab_selected_count(tab) >= selectable
    }

    pub fn select_all_tab(&mut self, tab: ResultTab, selected: bool) {
        let ids: Vec<String> = self
            .tab_items(tab)
            .into_iter()
            .filter(|item| item.fixable)
            .map(|item| item.id)
            .collect();
        for id in ids {
            if selected {
                self.selected.insert(id);
            } else {
                self.selected.remove(&id);
            }
        }
    }

    pub fn selected_items_for_fix(&self) -> Vec<ProblemItem> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .results
                    .iter()
                    .flat_map(|result| result.items.iter())
                    .filter(|item| {
                        self.selected.contains(&item.id)
                            && item.fixable
                            && !self.config.is_ignored(&item.id)
                            && !self.is_excluded(item)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn selected_fix_size(&self) -> u64 {
        self.selected_items_for_fix()
            .iter()
            .map(|item| item.size)
            .sum()
    }

    pub fn request_fix(&mut self) -> bool {
        let items = self.selected_items_for_fix();
        if items.is_empty() {
            self.notify("Select at least one fixable item.");
            return false;
        }
        let preview = items
            .iter()
            .take(6)
            .map(|item| {
                let target = item
                    .path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| item.title.clone());
                format!("- {} ({})", item.title, target)
            })
            .collect();
        self.pending = Some(PendingAction::Fix {
            count: items.len(),
            bytes: items.iter().map(|item| item.size).sum(),
            backup: self.config.backup_before_fix,
            preview,
        });
        true
    }

    pub fn fix_selected(&mut self) -> bool {
        let items = self.selected_items_for_fix();
        if items.is_empty() {
            self.notify("Select at least one fixable item.");
            return false;
        }
        self.fix_items_async(items)
    }

    fn fix_items_async(&mut self, items: Vec<ProblemItem>) -> bool {
        if self.worker.is_some() {
            self.notify("Another task is already running.");
            return false;
        }
        if items.is_empty() {
            self.notify("Nothing fixable was selected.");
            return false;
        }
        let Some(mut backend) = self.backend.take() else {
            return false;
        };
        backend.set_dry_run(self.dry_run);
        let cancel = backend.cancel_token();
        cancel.store(false, Ordering::SeqCst);
        self.fix_state = FixState::Running;
        self.fix_started = Some(Instant::now());
        self.fix_results.clear();
        self.fixed_counts = (0, 0, 0);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let results = backend.fix(&items);
            let _ = tx.send(WorkerMsg::FixDone(backend, results));
        });
        self.worker = Some(Worker { rx, cancel });
        self.notify("Applying fixes\u{2026}");
        true
    }

    pub fn fix_blocking(&mut self) -> bool {
        let items = self.selected_items_for_fix();
        if items.is_empty() || self.worker.is_some() {
            return false;
        }
        let Some(mut backend) = self.backend.take() else {
            return false;
        };
        backend.set_dry_run(self.dry_run);
        self.fix_state = FixState::Running;
        let results = backend.fix(&items);
        self.backend = Some(backend);
        self.finish_fix(results);
        true
    }

    fn finish_fix(&mut self, results: Vec<FixResult>) {
        let fixed_ids: BTreeSet<String> = results
            .iter()
            .flat_map(|result| result.fixed_items.iter().cloned())
            .collect();
        let mut counts = (0u64, 0u64, 0u64);
        for result in &results {
            match result.module.category() {
                Category::Clean => counts.0 += result.fixed,
                Category::Optimize => counts.1 += result.fixed,
                Category::Security => counts.2 += result.fixed,
                Category::Toolbox => {}
            }
        }
        self.fixed_counts = counts;
        self.fix_results = results.clone();
        if let Some(summary) = &mut self.scan_summary {
            for result in &mut summary.results {
                result.items.retain(|item| !fixed_ids.contains(&item.id));
                result.problems = result.items.len() as u64;
                result.bytes = result.items.iter().map(|item| item.size).sum();
            }
            summary.total_problems = summary.results.iter().map(|result| result.problems).sum();
            summary.total_bytes = summary.results.iter().map(|result| result.bytes).sum();
        }
        for id in fixed_ids {
            self.selected.remove(&id);
        }
        self.fix_state = FixState::Done;
        self.fix_started = None;
        self.rescue_loaded = false;
        self.health = match &self.scan_summary {
            Some(summary) => {
                let level = health_from_summary(summary);
                self.health_spring.set_target(level as f32);
                Health {
                    level,
                    scanned: true,
                    last_checked: Some(chrono::Utc::now()),
                    source: "fix".into(),
                }
            }
            None => self.health.clone(),
        };
        self.refresh_backend_views();
        let p = self.theme_palette();
        let fixed: u64 = results.iter().map(|result| result.fixed).sum();
        let failed: u64 = results.iter().map(|result| result.failed).sum();
        if fixed > 0 {
            self.notify_tone(format!("Fixed {fixed} item(s)."), p.green);
        } else if failed > 0 {
            let detail = results
                .iter()
                .flat_map(|result| result.errors.iter())
                .next()
                .cloned()
                .unwrap_or_else(|| "See the error details.".into());
            self.notify_tone(format!("No item could be fixed: {detail}"), p.red);
        } else {
            self.notify("Nothing needed fixing.");
        }
    }

    pub fn ignore_selected(&mut self) -> usize {
        let tab_ids: BTreeSet<String> = self
            .tab_items(self.result_tab)
            .into_iter()
            .map(|item| item.id)
            .collect();
        let ids: Vec<String> = self
            .selected
            .iter()
            .filter(|id| tab_ids.contains(*id))
            .cloned()
            .collect();
        if ids.is_empty() {
            return 0;
        }
        for id in &ids {
            self.config.ignore(id.clone());
        }
        if let Some(summary) = &mut self.scan_summary {
            for result in &mut summary.results {
                result.items.retain(|item| !ids.contains(&item.id));
                result.problems = result.items.len() as u64;
                result.bytes = result.items.iter().map(|item| item.size).sum();
            }
            summary.total_problems = summary.results.iter().map(|result| result.problems).sum();
            summary.total_bytes = summary.results.iter().map(|result| result.bytes).sum();
        }
        for id in &ids {
            self.selected.remove(id);
        }
        if let Err(error) = self.persist_config() {
            let red = self.theme_palette().red;
            self.notify_tone(error, red);
        }
        self.notify(format!("Ignored {} item(s).", ids.len()));
        ids.len()
    }

    fn exclusion_paths(&self) -> Vec<PathBuf> {
        self.exclusions
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    fn sync_backend_exclusions(&mut self) {
        let exclusions = self.exclusion_paths();
        if let Some(backend) = &mut self.backend {
            backend.set_exclusions(exclusions);
        }
    }

    fn is_excluded(&self, item: &ProblemItem) -> bool {
        item.path
            .as_deref()
            .map(|path| self.is_excluded_path(path))
            .unwrap_or(false)
    }

    pub(crate) fn is_excluded_path(&self, path: &Path) -> bool {
        let exclusions = self.exclusion_paths();
        asc_core::is_path_excluded(path, &exclusions)
    }

    fn filter_custom_plan(&self, mut plan: CustomPlanView) -> CustomPlanView {
        let min_age_cutoff = if self.custom_options.min_age_days > 0 {
            Some(
                chrono::Utc::now()
                    - chrono::Duration::days(i64::from(self.custom_options.min_age_days)),
            )
        } else {
            None
        };
        plan.large.retain(|file| {
            !self.is_excluded_path(&file.path)
                && min_age_cutoff
                    .zip(file.modified)
                    .map(|(cut, m)| m <= cut)
                    .unwrap_or(true)
        });
        for group in &mut plan.duplicates {
            group
                .files
                .retain(|file| !self.is_excluded_path(&file.path));
        }
        plan.duplicates.retain(|group| group.files.len() > 1);
        plan.total_reclaimable = plan
            .large
            .iter()
            .map(|file| file.size)
            .sum::<u64>()
            .saturating_add(
                plan.duplicates
                    .iter()
                    .map(CustomDuplicateGroup::wasted_bytes)
                    .sum::<u64>(),
            );
        plan
    }

    // -- clean --------------------------------------------------------------

    pub fn set_clean_tab(&mut self, tab: CleanTab) {
        self.clean_tab = tab;
    }

    pub fn clean_tab_counts(&self, tab: CleanTab) -> (u64, u64) {
        let modules = Self::clean_tab_modules(tab);
        if modules.is_empty() {
            return (0, 0);
        }
        let mut items = 0u64;
        let mut bytes = 0u64;
        if let Some(summary) = &self.scan_summary {
            for result in &summary.results {
                if modules.contains(&result.module) {
                    items += result.problems;
                    bytes += result.bytes;
                }
            }
        }
        (items, bytes)
    }

    pub fn reclaimable_bytes(&self) -> u64 {
        let scan_bytes = self
            .scan_summary
            .as_ref()
            .map(|summary| summary.total_bytes)
            .unwrap_or(0);
        let custom_bytes = self
            .custom_plan
            .as_ref()
            .map(|plan| {
                let large_bytes: u64 = plan.large.iter().map(|file| file.size).sum();
                let dup_bytes: u64 = plan
                    .duplicates
                    .iter()
                    .map(|group| {
                        (group.files.len().saturating_sub(1) as u64).saturating_mul(group.size)
                    })
                    .sum();
                large_bytes.saturating_add(dup_bytes)
            })
            .unwrap_or(0);
        scan_bytes.saturating_add(custom_bytes)
    }

    pub fn custom_plan(&self) -> Option<&CustomPlanView> {
        self.custom_plan.as_ref()
    }

    pub fn custom_scanning(&self) -> bool {
        self.custom_scanning
    }

    pub fn keep_policy(&self) -> &KeepPolicy {
        &self.keep_policy
    }

    pub fn set_keep_policy(&mut self, policy: KeepPolicy) {
        self.keep_policy = policy;
    }

    pub fn request_clean_junk(&mut self) -> bool {
        self.pending = Some(PendingAction::CleanJunk);
        true
    }

    fn clean_tab_modules(tab: CleanTab) -> &'static [ModuleId] {
        match tab {
            CleanTab::Junk => &[ModuleId::JunkFilesClean],
            CleanTab::Leftovers => &[
                ModuleId::RegistryFix,
                ModuleId::RegistryDefrag,
                ModuleId::ShortcutFix,
            ],
            CleanTab::Browser => &[
                ModuleId::PrivacySweep,
                ModuleId::BrowserClean,
                ModuleId::PluginClean,
            ],
            CleanTab::Large | CleanTab::Duplicates => &[],
        }
    }

    fn clean_tab_items(&self, tab: CleanTab) -> Vec<ProblemItem> {
        let modules = Self::clean_tab_modules(tab);
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .results
                    .iter()
                    .filter(|result| modules.contains(&result.module))
                    .flat_map(|result| result.items.iter())
                    .filter(|item| {
                        item.fixable && !self.config.is_ignored(&item.id) && !self.is_excluded(item)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn request_clean_tab(&mut self) -> bool {
        let items = self.clean_tab_items(self.clean_tab);
        if items.is_empty() {
            self.notify("No fixable findings in this tab. Run a scan first.");
            return false;
        }
        let preview = items
            .iter()
            .take(5)
            .map(|i| format!("- {}", i.title))
            .collect();
        self.pending = Some(PendingAction::CleanTab {
            tab: self.clean_tab,
            count: items.len(),
            bytes: items.iter().map(|item| item.size).sum(),
            preview,
        });
        true
    }

    pub(crate) fn custom_plan_for_tab(&self, tab: CleanTab) -> Option<CustomPlanView> {
        let mut plan = self.custom_plan.clone()?;
        match tab {
            CleanTab::Large => {
                plan.duplicates.clear();
                plan.total_reclaimable = plan.large.iter().map(|file| file.size).sum();
            }
            CleanTab::Duplicates => {
                plan.large.clear();
                plan.total_reclaimable = plan
                    .duplicates
                    .iter()
                    .map(CustomDuplicateGroup::wasted_bytes)
                    .sum();
            }
            _ => {}
        }
        Some(plan)
    }

    pub fn start_custom_scan(&mut self) -> bool {
        if self.worker.is_some() || self.custom_scanning {
            return false;
        }
        let Some(mut backend) = self.backend.take() else {
            return false;
        };
        let options = self.custom_options.clone();
        if options.roots.is_empty() {
            self.backend = Some(backend);
            self.notify("Add at least one folder before scanning.");
            return false;
        }
        self.custom_scanning = true;
        self.custom_plan = None;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let plan = backend.custom_scan(options);
            let _ = tx.send(WorkerMsg::CustomDone(backend, plan));
        });
        self.worker = Some(Worker {
            rx,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        self.notify("Scanning for large files and duplicates\u{2026}");
        true
    }

    pub(crate) fn start_clean_scan(&mut self) {
        let modules = Self::clean_tab_modules(self.clean_tab).to_vec();
        if modules.is_empty() {
            self.start_custom_scan();
        } else {
            self.start_scan_with(modules);
        }
    }

    pub fn request_apply_custom(&mut self) -> bool {
        let Some(plan) = self.custom_plan_for_tab(self.clean_tab) else {
            return false;
        };
        if plan.large.is_empty() && plan.duplicates.is_empty() {
            self.notify("Nothing to clean in this tab.");
            return false;
        }
        let mut preview = Vec::new();
        for f in plan.large.iter().take(4) {
            preview.push(format!("- {} ({})", f.path.display(), human_size(f.size)));
        }
        for g in plan.duplicates.iter().take(4) {
            preview.push(format!(
                "- Duplicate group {} ({} files, {} each)",
                g.hash.chars().take(10).collect::<String>(),
                g.files.len(),
                human_size(g.size)
            ));
        }
        self.pending = Some(PendingAction::ApplyCustom {
            tab: self.clean_tab,
            groups: plan.duplicates.len(),
            files: plan.large.len() + plan.duplicate_file_count(),
            bytes: plan.total_reclaimable,
            preview,
        });
        true
    }

    pub fn clean_junk_blocking(&mut self, dry_run: bool) -> Option<FixResult> {
        if self.worker.is_some() {
            return None;
        }
        let backend = self.backend.as_mut()?;
        let result = backend.clean_junk(dry_run || self.dry_run);
        self.prune_fixed_from_summary(&result.fixed_items);
        self.last_clean = Some(result.clone());
        self.refresh_backend_views();
        Some(result)
    }

    fn prune_fixed_from_summary(&mut self, fixed_items: &[String]) {
        if fixed_items.is_empty() {
            return;
        }
        let fixed_ids: BTreeSet<&str> = fixed_items.iter().map(String::as_str).collect();
        if let Some(summary) = &mut self.scan_summary {
            for result in &mut summary.results {
                result
                    .items
                    .retain(|item| !fixed_ids.contains(item.id.as_str()));
                result.problems = result.items.iter().map(|item| item.weight.max(1)).sum();
                result.bytes = result.items.iter().map(|item| item.size).sum();
            }
            summary.total_problems = summary.results.iter().map(|r| r.problems).sum();
            summary.total_bytes = summary.results.iter().map(|r| r.bytes).sum();
        }
        for id in fixed_items {
            self.selected.remove(id);
        }
    }

    fn spawn_apply_custom(&mut self, tab: CleanTab) {
        if self.worker.is_some() {
            self.notify("Another task is already running.");
            return;
        }
        let Some(plan) = self.custom_plan_for_tab(tab) else {
            return;
        };
        let Some(mut backend) = self.backend.take() else {
            return;
        };
        backend.set_dry_run(self.dry_run);
        let keep = self.keep_policy.clone();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let result = backend.apply_custom(&plan, keep);
            let _ = tx.send(WorkerMsg::CustomApplied(backend, result, tab));
        });
        self.worker = Some(Worker {
            rx,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        self.notify("Applying Custom Clean with backups\u{2026}");
    }

    fn apply_custom_result(&mut self, tab: CleanTab, result: FixResult) {
        self.last_clean = Some(result.clone());
        self.rescue_loaded = false;
        let p = self.theme_palette();
        if result.fixed > 0 {
            self.notify_tone(
                format!("Custom Clean freed {}.", human_size(result.bytes_freed)),
                p.green,
            );
            if let Some(mut remaining) = self.custom_plan.take() {
                match tab {
                    CleanTab::Large => remaining.large.clear(),
                    CleanTab::Duplicates => remaining.duplicates.clear(),
                    _ => {}
                }
                remaining.total_reclaimable = remaining
                    .large
                    .iter()
                    .map(|file| file.size)
                    .sum::<u64>()
                    .saturating_add(
                        remaining
                            .duplicates
                            .iter()
                            .map(CustomDuplicateGroup::wasted_bytes)
                            .sum::<u64>(),
                    );
                if !remaining.large.is_empty() || !remaining.duplicates.is_empty() {
                    self.custom_plan = Some(remaining);
                }
            }
        } else if let Some(error) = result.errors.first() {
            self.notify_tone(format!("Custom Clean failed: {error}"), p.red);
        } else {
            self.notify("No custom-clean file was removed.");
        }
        if let Some(summary) = &mut self.scan_summary {
            for result in &mut summary.results {
                result.items.retain(|item| match item.action {
                    asc_core::model::FixAction::DeleteFile
                    | asc_core::model::FixAction::DeleteDirectory => {
                        item.path.as_ref().map(|path| path.exists()).unwrap_or(true)
                    }
                    _ => true,
                });
                result.problems = result.items.iter().map(|item| item.weight.max(1)).sum();
                result.bytes = result.items.iter().map(|item| item.size).sum();
            }
            summary.total_problems = summary.results.iter().map(|r| r.problems).sum();
            summary.total_bytes = summary.results.iter().map(|r| r.bytes).sum();
        }
        self.refresh_backend_views();
    }

    // -- speed up -----------------------------------------------------------

    pub fn refresh_startup(&mut self) {
        if let Some(backend) = &mut self.backend {
            self.startup = backend.startup_items();
            self.startup_loaded = true;
        }
    }

    pub fn startup_items(&self) -> &[StartupItemView] {
        &self.startup
    }

    pub fn set_startup(&mut self, id: &str, enabled: bool) -> bool {
        let Some(backend) = &mut self.backend else {
            return false;
        };
        match backend.set_startup(id, enabled) {
            Ok(()) => {
                if let Some(item) = self.startup.iter_mut().find(|item| item.id == id) {
                    item.enabled = enabled;
                }
                self.notify(format!(
                    "{} startup item.",
                    if enabled { "Enabled" } else { "Disabled" }
                ));
                true
            }
            Err(error) => {
                let red = self.theme_palette().red;
                self.notify_tone(error, red);
                false
            }
        }
    }

    pub fn turbo_enabled(&self) -> bool {
        self.turbo
    }

    pub fn set_turbo(&mut self, enabled: bool) {
        self.turbo = enabled;
        let _ = save_gui_preferences(
            &self.paths,
            self.turbo,
            self.privacy_shield,
            self.start_minimized,
            &self.exclusions,
        );
    }

    pub fn request_action(&mut self, kind: ActionKind) -> bool {
        if kind == ActionKind::DnsFlush {
            self.spawn_action(kind);
            return true;
        }
        self.pending = Some(PendingAction::Action(kind));
        true
    }

    pub fn run_action_blocking(&mut self, kind: ActionKind) -> Vec<ActionOutcome> {
        let Some(backend) = self.backend.as_mut() else {
            return Vec::new();
        };
        match kind {
            ActionKind::DnsFlush => vec![backend.flush_dns()],
            ActionKind::CleanRam => vec![backend.clean_ram()],
            ActionKind::OptimizeDisk => vec![backend.optimize_disk()],
            ActionKind::InternetBoost => vec![backend.internet_boost()],
            ActionKind::Turbo => vec![backend.internet_boost(), backend.clean_ram()],
        }
    }

    fn spawn_action(&mut self, kind: ActionKind) {
        if self.worker.is_some() {
            self.notify("Another task is already running.");
            return;
        }
        let Some(mut backend) = self.backend.take() else {
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let outcomes = match kind {
                ActionKind::DnsFlush => vec![backend.flush_dns()],
                ActionKind::CleanRam => vec![backend.clean_ram()],
                ActionKind::OptimizeDisk => vec![backend.optimize_disk()],
                ActionKind::InternetBoost => vec![backend.internet_boost()],
                ActionKind::Turbo => vec![backend.internet_boost(), backend.clean_ram()],
            };
            let _ = tx.send(WorkerMsg::ActionDone(backend, outcomes));
        });
        self.worker = Some(Worker {
            rx,
            cancel: Arc::new(AtomicBool::new(false)),
        });
        self.notify(format!("Running {}\u{2026}", kind.label()));
    }

    fn finish_actions(&mut self, outcomes: Vec<ActionOutcome>) {
        let p = self.theme_palette();
        for outcome in outcomes {
            let tone = if outcome.success {
                if outcome.simulated {
                    p.warn
                } else {
                    p.green
                }
            } else {
                p.red
            };
            self.notify_tone(format!("{}: {}", outcome.action, outcome.message), tone);
        }
        self.refresh_backend_views();
    }

    // -- protect ------------------------------------------------------------

    pub fn protect_value(&self, kind: ProtectKind) -> bool {
        match kind {
            ProtectKind::PrivacyShield => self.privacy_shield,
            ProtectKind::Browser => self.config.browser_protection,
            ProtectKind::Dns => self.config.dns_protect,
            ProtectKind::Realtime => self.config.realtime_protect,
        }
    }

    pub fn protection_on_count(&self) -> usize {
        ProtectKind::ALL
            .into_iter()
            .filter(|kind| self.protect_value(*kind))
            .count()
    }

    pub fn set_protect(&mut self, kind: ProtectKind, enabled: bool) -> Result<(), String> {
        match kind {
            ProtectKind::PrivacyShield => {
                self.privacy_shield = enabled;
                save_gui_preferences(
                    &self.paths,
                    self.turbo,
                    self.privacy_shield,
                    self.start_minimized,
                    &self.exclusions,
                )?;
            }
            ProtectKind::Browser => self.config.browser_protection = enabled,
            ProtectKind::Dns => self.config.dns_protect = enabled,
            ProtectKind::Realtime => self.config.realtime_protect = enabled,
        }
        if kind != ProtectKind::PrivacyShield {
            self.persist_config()?;
        }
        self.notify(format!(
            "{} {}.",
            kind_label(kind),
            if enabled { "enabled" } else { "disabled" }
        ));
        Ok(())
    }

    pub fn start_security_scan(&mut self) -> bool {
        self.start_scan_with(vec![
            ModuleId::MalwareRemoval,
            ModuleId::SystemSecurity,
            ModuleId::InternetSecurity,
            ModuleId::VulnerabilityFix,
            ModuleId::Reinforce,
        ])
    }

    pub fn start_privacy_scan(&mut self) -> bool {
        self.start_scan_with(vec![
            ModuleId::PrivacySweep,
            ModuleId::BrowserClean,
            ModuleId::PluginClean,
        ])
    }

    // -- settings -----------------------------------------------------------

    pub fn save_settings(&mut self) -> Result<(), String> {
        self.deep_scan = self.config.deep_scan;
        self.config.skin = self.theme_state.mode().as_str().to_string();
        self.persist_config()?;
        save_gui_preferences(
            &self.paths,
            self.turbo,
            self.privacy_shield,
            self.start_minimized,
            &self.exclusions,
        )?;
        self.sync_backend_exclusions();
        self.settings_status = Some((true, "Settings saved.".into()));
        let green = self.theme_palette().green;
        self.notify_tone("Settings saved.", green);
        Ok(())
    }

    pub fn reset_settings(&mut self) -> Result<(), String> {
        self.config = AppConfig::default();
        self.config.skin = ThemeMode::Dark.as_str().to_string();
        self.theme_state
            .set_mode(ThemeMode::Dark, self.last_time, false);
        self.config.ignored_ids.clear();
        let mut ignore = Ini::load_or_default(self.paths.ignore_ini());
        ignore.set("Ignore", "IDs", "");
        let _ = ignore.save(self.paths.ignore_ini());
        self.deep_scan = self.config.deep_scan;
        self.turbo = false;
        self.privacy_shield = true;
        self.start_minimized = false;
        self.exclusions.clear();
        self.persist_config()?;
        save_gui_preferences(
            &self.paths,
            self.turbo,
            self.privacy_shield,
            self.start_minimized,
            &self.exclusions,
        )?;
        self.sync_backend_exclusions();
        self.settings_status = Some((true, "Defaults restored.".into()));
        let warn = self.theme_palette().warn;
        self.notify_tone("Settings reset to defaults.", warn);
        Ok(())
    }

    pub fn add_exclusion(&mut self, path: &str) -> bool {
        let path = path.trim();
        if path.is_empty() {
            return false;
        }
        if self.exclusions.iter().any(|existing| existing == path) {
            return false;
        }
        self.exclusions.push(path.to_string());
        self.save_exclusions();
        true
    }

    pub fn remove_exclusion(&mut self, index: usize) -> bool {
        if index < self.exclusions.len() {
            self.exclusions.remove(index);
            self.save_exclusions();
            true
        } else {
            false
        }
    }

    pub fn exclusions(&self) -> &[String] {
        &self.exclusions
    }

    fn save_exclusions(&mut self) {
        self.sync_backend_exclusions();
        let _ = save_gui_preferences(
            &self.paths,
            self.turbo,
            self.privacy_shield,
            self.start_minimized,
            &self.exclusions,
        );
    }

    fn persist_config(&mut self) -> Result<(), String> {
        if let Some(backend) = &mut self.backend {
            backend.save_settings(self.config.clone())?;
        }
        Ok(())
    }

    // -- rescue -------------------------------------------------------------

    pub fn refresh_rescue(&mut self) {
        if let Some(backend) = &self.backend {
            self.rescue = backend.backups();
            self.rescue_loaded = true;
        }
    }

    pub fn rescue_entries(&self) -> &[BackupView] {
        &self.rescue
    }

    pub fn request_restore(&mut self, id: &str) -> bool {
        if !self
            .rescue
            .iter()
            .any(|backup| backup.id == id && backup.restorable)
        {
            self.notify("This backup cannot be restored automatically.");
            return false;
        }
        self.pending = Some(PendingAction::Restore(id.to_string()));
        true
    }

    pub fn request_delete_backup(&mut self, id: &str) -> bool {
        self.pending = Some(PendingAction::DeleteBackup(id.to_string()));
        true
    }

    pub fn request_reset_settings(&mut self) -> bool {
        self.pending = Some(PendingAction::ResetSettings);
        true
    }

    // -- background polling -------------------------------------------------

    pub fn poll_worker(&mut self) {
        if self.worker.is_none() {
            return;
        }
        let mut messages = Vec::new();
        let mut disconnected = false;
        if let Some(worker) = &self.worker {
            loop {
                match worker.rx.try_recv() {
                    Ok(message) => messages.push(message),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        let mut terminal = false;
        let p = self.theme_palette();
        for message in messages {
            match message {
                WorkerMsg::Progress(progress) => self.apply_progress(progress),
                WorkerMsg::ScanDone(backend, summary) => {
                    self.backend = Some(backend);
                    self.finish_scan(summary);
                    terminal = true;
                }
                WorkerMsg::FixDone(backend, results) => {
                    self.backend = Some(backend);
                    self.finish_fix(results);
                    terminal = true;
                }
                WorkerMsg::CleanDone(backend, result) => {
                    self.backend = Some(backend);
                    self.prune_fixed_from_summary(&result.fixed_items);
                    self.last_clean = Some(result.clone());
                    self.rescue_loaded = false;
                    if result.fixed > 0 {
                        self.notify_tone(
                            format!("Freed {} of junk.", human_size(result.bytes_freed)),
                            p.green,
                        );
                    } else if let Some(error) = result.errors.first() {
                        self.notify_tone(error.clone(), p.warn);
                    } else {
                        self.notify("No junk file was removed.");
                    }
                    self.refresh_backend_views();
                    terminal = true;
                }
                WorkerMsg::CustomDone(backend, plan) => {
                    self.backend = Some(backend);
                    self.custom_scanning = false;
                    let plan = self.filter_custom_plan(plan);
                    self.notify(format!(
                        "Custom Clean found {} large file(s), {} duplicate file(s) in {} group(s).",
                        plan.large.len(),
                        plan.duplicate_file_count(),
                        plan.duplicates.len()
                    ));
                    self.custom_plan = Some(plan);
                    terminal = true;
                }
                WorkerMsg::CustomApplied(backend, result, tab) => {
                    self.backend = Some(backend);
                    self.apply_custom_result(tab, result);
                    terminal = true;
                }
                WorkerMsg::ActionDone(backend, outcomes) => {
                    self.backend = Some(backend);
                    self.finish_actions(outcomes);
                    terminal = true;
                }
                WorkerMsg::RescueDone(backend, outcome) => {
                    self.backend = Some(backend);
                    let tone = if outcome.success { p.green } else { p.red };
                    self.notify_tone(format!("{}: {}", outcome.action, outcome.message), tone);
                    self.refresh_backend_views();
                    self.refresh_rescue();
                    terminal = true;
                }
            }
        }
        if terminal || disconnected {
            self.worker = None;
            self.custom_scanning = false;
            self.sync_backend_exclusions();
        }
    }

    fn refresh_backend_views(&mut self) {
        if let Some(backend) = &self.backend {
            self.health = backend.health();
            if self.health.scanned {
                self.health_spring.set_target(self.health.level as f32);
            }
            self.history = backend.history(40);
            self.modules = backend.modules();
            self.config = backend.settings();
            self.junk_categories = backend.junk_categories();
            self.deep_scan = self.config.deep_scan;
        }
    }

    fn refresh_stats(&mut self) {
        if let Some(backend) = &mut self.backend {
            let stats = backend.stats();
            self.cpu_history.push(stats.cpu_percent);
            self.mem_history.push(stats.mem_percent);
            self.disk_read_history.push(stats.disk_read_bps as f32);
            self.disk_write_history.push(stats.disk_write_bps as f32);
            self.net_rx_history.push(stats.net_rx_bps as f32);
            self.net_tx_history.push(stats.net_tx_bps as f32);
            self.stats = stats;
            self.stats_at = Some(Instant::now());
        }
    }

    // -- pending actions ----------------------------------------------------

    fn handle_pending(&mut self, action: PendingAction) {
        match action {
            PendingAction::Fix { .. } => {
                self.fix_selected();
            }
            PendingAction::CleanJunk => {
                if self.worker.is_some() {
                    self.notify("Another task is already running.");
                    return;
                }
                let Some(mut backend) = self.backend.take() else {
                    return;
                };
                backend.set_dry_run(self.dry_run);
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let result = backend.clean_junk(false);
                    let _ = tx.send(WorkerMsg::CleanDone(backend, result));
                });
                self.worker = Some(Worker {
                    rx,
                    cancel: Arc::new(AtomicBool::new(false)),
                });
                self.notify("Cleaning junk files\u{2026}");
            }
            PendingAction::CleanTab { tab, .. } => {
                let items = self.clean_tab_items(tab);
                self.fix_items_async(items);
            }
            PendingAction::ApplyCustom { tab, .. } => self.spawn_apply_custom(tab),
            PendingAction::Action(kind) => self.spawn_action(kind),
            PendingAction::ApplyTurboProfile(profile) => {
                self.apply_turbo_profile_action(profile);
            }
            PendingAction::ProcessAction { pid, action, .. } => {
                self.run_process_action(pid, action);
            }
            PendingAction::ApplyUpdate { id, .. } => {
                self.apply_update_action(&id, false);
            }
            PendingAction::Restore(id) => self.spawn_rescue(id, RescueKind::Restore),
            PendingAction::DeleteBackup(id) => self.spawn_rescue(id, RescueKind::DeleteBackup),
            PendingAction::ResetSettings => {
                if let Err(error) = self.reset_settings() {
                    let red = self.theme_palette().red;
                    self.notify_tone(error, red);
                }
            }
        }
    }

    fn spawn_rescue(&mut self, id: String, kind: RescueKind) {
        if self.worker.is_some() {
            self.notify("Another task is already running.");
            return;
        }
        let Some(mut backend) = self.backend.take() else {
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let outcome = match kind {
                RescueKind::Restore => backend.restore(&id),
                RescueKind::DeleteBackup => backend.delete_backup(&id),
            };
            let _ = tx.send(WorkerMsg::RescueDone(backend, outcome));
        });
        self.worker = Some(Worker {
            rx,
            cancel: Arc::new(AtomicBool::new(false)),
        });
    }

    // -- drawing ------------------------------------------------------------

    pub(crate) fn draw(&mut self, ctx: &egui::Context) {
        if !self.fonts_installed {
            self.fonts_installed = true;
            theme::install_fonts(ctx);
        }
        let focused = ctx.input(|input| input.focused);
        let time = ctx.input(|input| input.time);
        if focused {
            self.last_time = time;
        }
        let time = self.last_time;

        // Global Ctrl+K / Cmd+K shortcut for Command Palette
        let open_palette_shortcut = ctx.input(|i| i.modifiers.command && i.key_pressed(Key::K));
        if open_palette_shortcut {
            if self.palette_open {
                self.close_command_palette();
            } else {
                self.open_command_palette();
            }
        }
        if self.palette_open && ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.close_command_palette();
        }

        // Dual-Theme smooth ~220ms eased interpolation
        let system_is_light = detect_system_is_light(ctx);
        let theme_animating = self.theme_state.update(time, system_is_light);
        if let Some(updated_palette) = self.theme_state.take_style_update() {
            theme::apply_palette(ctx, &updated_palette);
        }
        let p = self.theme_state.palette();

        let input_active = ctx.input(|input| {
            input.pointer.any_pressed()
                || input.events.iter().any(|event| {
                    matches!(
                        event,
                        egui::Event::Key { .. }
                            | egui::Event::Text(_)
                            | egui::Event::MouseWheel { .. }
                    )
                })
        });
        if input_active {
            self.last_activity_at = time;
        }

        let frame_dt = (time - self.animation_clock).max(0.0);
        self.animation_clock = time;

        // Advance Health Orb spring numeric score
        let spring_moving = self.health_spring.step(frame_dt as f32);

        let transitioning = time - self.page_changed_at < 0.25;
        let idle_orb = focused
            && self.page == Page::Dashboard
            && self.health.scanned
            && time - self.last_activity_at < 2.2;
        let animating = focused
            && (self.worker.is_some()
                || self.fix_state == FixState::Running
                || transitioning
                || theme_animating
                || spring_moving
                || idle_orb);
        if animating {
            self.animation_time += frame_dt;
        }

        let metrics =
            ShellMetrics::for_width(viewport_width(ctx).min(1920.0), self.sidebar_collapsed);

        // Zero-allocation GPU egui::Mesh Prism obsidian / frosted-ice canvas
        let health_tint = if self.health.scanned {
            Some(if self.health.level >= 75 {
                p.green
            } else if self.health.level >= 50 {
                p.warn
            } else {
                p.red
            })
        } else {
            None
        };
        paint_backdrop(
            &ctx.layer_painter(egui::LayerId::background()),
            ctx.screen_rect(),
            &p,
            self.animation_time as f32,
            animating,
            health_tint,
        );

        egui::TopBottomPanel::top("aegis_top_bar")
            .exact_height(TOPBAR_HEIGHT)
            .frame(
                Frame::none()
                    .fill(p.topbar_fill)
                    .stroke(Stroke::new(1.0_f32, p.glass_border))
                    .inner_margin(Margin::symmetric(14.0, 8.0)),
            )
            .show(ctx, |ui| self.top_bar(ui, ctx, &p, system_is_light));

        egui::TopBottomPanel::bottom("aegis_status_bar")
            .exact_height(STATUSBAR_HEIGHT)
            .frame(
                Frame::none()
                    .fill(p.statusbar_fill)
                    .stroke(Stroke::new(1.0_f32, p.glass_border))
                    .inner_margin(Margin::symmetric(14.0, 5.0)),
            )
            .show(ctx, |ui| self.draw_status_bar(ui, &p));

        // Floating rounded Prism sidebar inset from canvas edges
        egui::SidePanel::left("aegis_side")
            .exact_width(metrics.sidebar_width + 16.0)
            .resizable(false)
            .frame(
                Frame::none()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(Margin {
                        left: 8.0,
                        right: 8.0,
                        top: 8.0,
                        bottom: 8.0,
                    }),
            )
            .show(ctx, |ui| self.sidebar(ui, ctx, &p, system_is_light));

        egui::CentralPanel::default()
            .frame(Frame::none().inner_margin(Margin::symmetric(18.0, 14.0)))
            .show(ctx, |ui| {
                let capped = ui.available_width().max(320.0);
                ui.set_max_width(capped);
                let fade = theme::page_fade(self.page_changed_at, time);
                ui.set_opacity(fade);
                egui::ScrollArea::vertical()
                    .id_salt(("page_scroll", self.page.key()))
                    .max_width(capped)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(capped);
                        ui.set_max_width(capped);
                        match self.page {
                            Page::Dashboard => self.draw_dashboard(ui, &p),
                            Page::Scan => self.draw_scan(ui, &p),
                            Page::Results => self.draw_results(ui, &p),
                            Page::Clean => self.draw_clean(ui, &p),
                            Page::Process => self.draw_process(ui, &p),
                            Page::Monitor => self.draw_monitor(ui, &p),
                            Page::SpeedUp => self.draw_speedup(ui, &p),
                            Page::Protect => self.draw_protect(ui, &p),
                            Page::Updates => self.draw_updates(ui, &p),
                            Page::Rescue => self.draw_rescue(ui, &p),
                            Page::Settings => self.draw_settings(ui, &p),
                            Page::About => self.draw_about(ui, &p),
                        }
                    });
            });

        self.draw_toasts(ctx, &p);
        self.draw_pending(ctx, &p);
        self.draw_command_palette(ctx, &p, system_is_light);

        // Efficient repaint budget (0% idle CPU when unfocused)
        if focused {
            if self.worker.is_some()
                || self.fix_state == FixState::Running
                || transitioning
                || theme_animating
                || spring_moving
            {
                ctx.request_repaint_after(Duration::from_millis(16));
            } else if !self.toasts.is_empty() || idle_orb {
                ctx.request_repaint_after(Duration::from_millis(250));
            } else if matches!(self.page, Page::Dashboard | Page::Monitor) {
                ctx.request_repaint_after(Duration::from_secs(2));
            }
        }
    }

    fn top_bar(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &ThemePalette, sys_light: bool) {
        let compact =
            ShellMetrics::for_width(ui.ctx().screen_rect().width(), self.sidebar_collapsed)
                .compact_top_bar;
        let title_rect = ui.max_rect();
        let drag_rect = egui::Rect::from_min_max(
            title_rect.min,
            egui::pos2(
                (title_rect.right() - 480.0).max(title_rect.left()),
                title_rect.bottom(),
            ),
        );
        let drag = ui.interact(
            drag_rect,
            Id::new("aegis_titlebar_drag"),
            Sense::click_and_drag(),
        );
        if drag.dragged() {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        if drag.double_clicked() {
            let maximized = ctx.input(|input| input.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
        }

        ui.horizontal_centered(|ui| {
            // Left: Primary Smart Scan CTA pill
            if theme::accent_button_with_icon(
                ui,
                p,
                Some(Icon::Plus),
                "Smart Scan",
                Vec2::new(112.0, 30.0),
            )
            .clicked()
            {
                self.select_all_scan_modules(true);
                self.start_scan_with(ModuleId::ALL.to_vec());
            }

            if !compact {
                ui.add_space(6.0);
                theme::toolbar_divider(ui, p);
                ui.add_space(4.0);

                // Quick-Action Monochrome Hairline Toolbar Cluster
                if theme::prism_toolbar_icon_button(
                    ui,
                    p,
                    Icon::Clean,
                    "Clean Junk Now",
                    self.page == Page::Clean,
                )
                .clicked()
                {
                    self.pending = Some(PendingAction::CleanJunk);
                }
                if theme::prism_toolbar_icon_button(ui, p, Icon::Memory, "Clean RAM", false)
                    .clicked()
                {
                    self.pending = Some(PendingAction::Action(ActionKind::CleanRam));
                }
                if theme::prism_toolbar_icon_button(
                    ui,
                    p,
                    Icon::SpeedUp,
                    if self.turbo {
                        "Disable Turbo Mode"
                    } else {
                        "Enable Turbo Mode"
                    },
                    self.turbo,
                )
                .clicked()
                {
                    self.set_turbo(!self.turbo);
                }

                ui.add_space(2.0);
                theme::toolbar_divider(ui, p);
                ui.add_space(2.0);

                for (icon, tip, page) in [
                    (Icon::Process, "Process Manager", Page::Process),
                    (Icon::Monitor, "System Monitor", Page::Monitor),
                    (Icon::Updates, "Software Updates", Page::Updates),
                    (Icon::Rescue, "Rescue Center", Page::Rescue),
                ] {
                    if theme::prism_toolbar_icon_button(ui, p, icon, tip, self.page == page)
                        .clicked()
                    {
                        self.navigate(page);
                    }
                }
            }

            if self.is_dry_run_note() {
                ui.add_space(6.0);
                pill(ui, "Dry run", p.pill_fill(p.warn), p.warn);
            }
            if self.demo_backend {
                pill(
                    ui,
                    if compact { "Demo" } else { "Demo data" },
                    p.pill_fill(p.red),
                    p.red,
                );
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if window_button_themed(ui, p, Icon::Close, p.red).clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if window_button_themed(ui, p, Icon::Maximize, p.accent).clicked() {
                    let maximized = ctx.input(|input| input.viewport().maximized.unwrap_or(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized));
                }
                if window_button_themed(ui, p, Icon::Minimize, p.text_muted).clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }

                let sb_icon = if self.sidebar_collapsed {
                    Icon::SidebarExpand
                } else {
                    Icon::SidebarCollapse
                };
                if theme::prism_toolbar_icon_button(
                    ui,
                    p,
                    sb_icon,
                    "Toggle compact sidebar",
                    self.sidebar_collapsed,
                )
                .clicked()
                {
                    self.sidebar_collapsed = !self.sidebar_collapsed;
                }

                // Single clean Moon / Sun icon cycling Dark <-> Light
                let (t_icon, t_tip, next_mode) = if p.is_light() {
                    (Icon::Moon, "Switch to Dark theme", ThemeMode::Dark)
                } else {
                    (Icon::Sun, "Switch to Light theme", ThemeMode::Light)
                };
                if theme::prism_toolbar_icon_button(ui, p, t_icon, t_tip, false).clicked() {
                    self.set_theme_mode(next_mode, sys_light);
                }

                // Sleek recessed search trigger (`Search tools...` + `Ctrl K`)
                let search_w = if compact { 96.0 } else { 200.0 };
                let (s_rect, s_resp) =
                    ui.allocate_exact_size(Vec2::new(search_w, 28.0), Sense::click());
                let sp = ui.painter();
                sp.rect_filled(s_rect, Rounding::same(theme::ROUNDING), p.recessed_bg);
                sp.rect_stroke(
                    s_rect,
                    Rounding::same(theme::ROUNDING),
                    Stroke::new(
                        1.0_f32,
                        if s_resp.hovered() {
                            p.glass_border_hover
                        } else {
                            p.glass_border
                        },
                    ),
                );
                paint_icon(
                    sp,
                    Icon::Search,
                    egui::pos2(s_rect.left() + 14.0, s_rect.center().y),
                    12.5,
                    p.text_muted,
                );
                sp.text(
                    egui::pos2(s_rect.left() + 28.0, s_rect.center().y),
                    Align2::LEFT_CENTER,
                    if compact {
                        "Search..."
                    } else {
                        "Search tools..."
                    },
                    egui::FontId::proportional(11.5),
                    p.text_muted,
                );
                if !compact {
                    let kbd_rect = egui::Rect::from_center_size(
                        egui::pos2(s_rect.right() - 24.0, s_rect.center().y),
                        Vec2::new(38.0, 18.0),
                    );
                    sp.rect_filled(kbd_rect, Rounding::same(4.0), p.segment_active);
                    sp.text(
                        kbd_rect.center(),
                        Align2::CENTER_CENTER,
                        "Ctrl K",
                        egui::FontId::proportional(9.5),
                        p.text_muted,
                    );
                }
                if s_resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    self.open_command_palette();
                }
            });
        });
    }

    fn draw_status_bar(&self, ui: &mut Ui, p: &ThemePalette) {
        let total_findings = self
            .scan_summary
            .as_ref()
            .map(|s| s.total_problems)
            .unwrap_or(0);
        let scanning = self.scan_state == ScanState::Running;
        let (_disk_total, disk_free) = self.stats.disk_totals();

        ui.horizontal_centered(|ui| {
            let (arrow_rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
            paint_icon(
                ui.painter(),
                Icon::ArrowDown,
                arrow_rect.center(),
                10.5,
                p.accent,
            );
            ui.label(
                RichText::new(crate::backend::rate_text(self.stats.total_net_bps()))
                    .size(11.0)
                    .color(p.text_muted),
            );
            ui.label(RichText::new("|").size(11.0).color(p.glass_border));
            let scan_summary_text = if scanning {
                format!("Scanning {:.0}%...", self.scan_fraction * 100.0)
            } else if total_findings > 0 {
                format!("{total_findings} issue(s) detected")
            } else {
                "16 modules ready".to_string()
            };
            ui.label(
                RichText::new(scan_summary_text)
                    .size(11.0)
                    .color(p.text_muted),
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(if self.demo_backend {
                        "Demo mode"
                    } else {
                        "Engine OK"
                    })
                    .size(11.0)
                    .color(p.text_muted),
                );
                status_dot(ui, if self.demo_backend { p.warn } else { p.green });
                ui.label(RichText::new("|").size(11.0).color(p.glass_border));
                ui.label(
                    RichText::new(format!("{} free", human_size(disk_free)))
                        .size(11.0)
                        .color(p.text_muted),
                );
                ui.label(RichText::new("|").size(11.0).color(p.glass_border));
                ui.label(
                    RichText::new(format!("RAM {:.0}%", self.stats.mem_percent))
                        .size(11.0)
                        .color(p.text_muted),
                );
            });
        });
    }

    fn sidebar(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &ThemePalette, sys_light: bool) {
        let collapsed = self.sidebar_collapsed;
        let shimmer = self.animation_time as f32;
        let total_findings = self
            .scan_summary
            .as_ref()
            .map(|s| s.total_problems)
            .unwrap_or(0);
        let update_count = self.update_check.items.len() as u64;
        let proc_count = self.processes.len() as u64;
        let rescue_count = self.rescue.len() as u64;

        Frame::none()
            .fill(p.sidebar_fill)
            .rounding(Rounding::same(12.0))
            .stroke(Stroke::new(1.0_f32, p.glass_border))
            .inner_margin(Margin::symmetric(if collapsed { 8.0 } else { 12.0 }, 12.0))
            .show(ui, |ui| {
                ui.set_min_height(ui.available_height());
                ui.set_width(ui.available_width());

                // Header
                if collapsed {
                    ui.vertical_centered(|ui| {
                        logo_themed(ui, 30.0, p, shimmer);
                    });
                    ui.add_space(12.0);
                } else {
                    ui.horizontal(|ui| {
                        logo_themed(ui, 30.0, p, shimmer);
                        ui.add_space(8.0);
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(theme::APP_NAME)
                                    .size(16.0)
                                    .strong()
                                    .color(p.text),
                            );
                            ui.label(
                                RichText::new("Local System Care")
                                    .size(10.0)
                                    .color(p.text_muted),
                            );
                        });
                    });
                    ui.add_space(12.0);
                }

                // Bottom Footer Reserved Space (~42px expanded, ~96px collapsed)
                let footer_reserve = if collapsed { 96.0 } else { 42.0 };
                let scroll_h = (ui.available_height() - footer_reserve).max(120.0);
                let mut target = None;

                egui::ScrollArea::vertical()
                    .id_salt("aegis_sidebar_scroll")
                    .max_height(scroll_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for page in [Page::Dashboard, Page::Scan, Page::Results] {
                            let badge = match page {
                                Page::Results if total_findings > 0 => Some(total_findings),
                                _ => None,
                            };
                            if sidebar_nav_item(
                                ui,
                                p,
                                page.label(),
                                page.icon(),
                                self.page == page,
                                collapsed,
                                badge,
                            )
                            .clicked()
                            {
                                target = Some(page);
                            }
                        }

                        ui.add_space(8.0);
                        if !collapsed {
                            ui.label(
                                RichText::new("  OPTIMIZE")
                                    .size(10.0)
                                    .strong()
                                    .color(p.text_muted),
                            );
                            ui.add_space(3.0);
                        }
                        for page in [Page::Clean, Page::Process, Page::Monitor, Page::SpeedUp] {
                            let badge = match page {
                                Page::Process if proc_count > 0 => Some(proc_count),
                                _ => None,
                            };
                            if sidebar_nav_item(
                                ui,
                                p,
                                page.label(),
                                page.icon(),
                                self.page == page,
                                collapsed,
                                badge,
                            )
                            .clicked()
                            {
                                target = Some(page);
                            }
                        }

                        ui.add_space(8.0);
                        if !collapsed {
                            ui.label(
                                RichText::new("  SECURITY")
                                    .size(10.0)
                                    .strong()
                                    .color(p.text_muted),
                            );
                            ui.add_space(3.0);
                        }
                        for page in [Page::Protect, Page::Updates, Page::Rescue] {
                            let badge = match page {
                                Page::Updates if update_count > 0 => Some(update_count),
                                Page::Rescue if rescue_count > 0 => Some(rescue_count),
                                _ => None,
                            };
                            if sidebar_nav_item(
                                ui,
                                p,
                                page.label(),
                                page.icon(),
                                self.page == page,
                                collapsed,
                                badge,
                            )
                            .clicked()
                            {
                                target = Some(page);
                            }
                        }

                        // Embedded Recessed SYSTEM LOAD Telemetry Card
                        if !collapsed {
                            ui.add_space(12.0);
                            Frame::none()
                                .fill(p.sidebar_recessed)
                                .rounding(Rounding::same(10.0))
                                .stroke(Stroke::new(1.0_f32, p.glass_border))
                                .inner_margin(Margin::same(10.0))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("SYSTEM LOAD")
                                                .size(9.5)
                                                .strong()
                                                .color(p.text_muted),
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "CPU {:.0}%",
                                                        self.stats.cpu_percent
                                                    ))
                                                    .size(10.5)
                                                    .strong()
                                                    .color(p.accent),
                                                );
                                            },
                                        );
                                    });
                                    ui.add_space(4.0);
                                    let (spark_rect, _) = ui.allocate_exact_size(
                                        Vec2::new(ui.available_width(), 30.0),
                                        Sense::hover(),
                                    );
                                    let vals = self.cpu_history.values();
                                    theme::mini_sparkline(
                                        ui.painter(),
                                        spark_rect,
                                        &vals,
                                        100.0,
                                        p.accent,
                                    );
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        let peak =
                                            self.cpu_history.peak().max(self.stats.cpu_percent);
                                        ui.label(
                                            RichText::new(format!("Peak {peak:.0}%"))
                                                .size(9.5)
                                                .color(p.text_muted),
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "RAM {:.0}%",
                                                        self.stats.mem_percent
                                                    ))
                                                    .size(9.5)
                                                    .color(p.text_muted),
                                                );
                                            },
                                        );
                                    });
                                });
                        }
                    });

                // Pinned Footer Bar
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    if collapsed {
                        ui.vertical_centered(|ui| {
                            if theme::prism_toolbar_icon_button(
                                ui,
                                p,
                                Icon::About,
                                "About",
                                self.page == Page::About,
                            )
                            .clicked()
                            {
                                target = Some(Page::About);
                            }
                            if theme::prism_toolbar_icon_button(
                                ui,
                                p,
                                Icon::Settings,
                                "Settings",
                                self.page == Page::Settings,
                            )
                            .clicked()
                            {
                                target = Some(Page::Settings);
                            }
                            let t_icon = if p.is_light() { Icon::Moon } else { Icon::Sun };
                            if theme::prism_toolbar_icon_button(
                                ui,
                                p,
                                t_icon,
                                "Switch Dark / Light theme",
                                false,
                            )
                            .clicked()
                            {
                                let next = if p.is_light() {
                                    ThemeMode::Dark
                                } else {
                                    ThemeMode::Light
                                };
                                self.set_theme_mode(next, sys_light);
                            }
                        });
                    } else {
                        ui.horizontal(|ui| {
                            status_dot(ui, p.green);
                            ui.label(RichText::new("Protected").size(11.0).color(p.text_muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if theme::prism_toolbar_icon_button(
                                    ui,
                                    p,
                                    Icon::About,
                                    "About AegisCare",
                                    self.page == Page::About,
                                )
                                .clicked()
                                {
                                    target = Some(Page::About);
                                }
                                if theme::prism_toolbar_icon_button(
                                    ui,
                                    p,
                                    Icon::Settings,
                                    "Settings",
                                    self.page == Page::Settings,
                                )
                                .clicked()
                                {
                                    target = Some(Page::Settings);
                                }
                                let t_icon = if p.is_light() { Icon::Moon } else { Icon::Sun };
                                if theme::prism_toolbar_icon_button(
                                    ui,
                                    p,
                                    t_icon,
                                    "Switch Dark / Light theme",
                                    false,
                                )
                                .clicked()
                                {
                                    let next = if p.is_light() {
                                        ThemeMode::Dark
                                    } else {
                                        ThemeMode::Light
                                    };
                                    self.set_theme_mode(next, sys_light);
                                }
                            });
                        });
                        ui.add_space(4.0);
                        theme::divider_themed(ui, p);
                    }
                });

                if let Some(page) = target {
                    self.navigate(page);
                }
                let _ = ctx;
            });
    }

    // -- overlays -----------------------------------------------------------

    fn draw_toasts(&mut self, ctx: &egui::Context, p: &ThemePalette) {
        let now = self.last_time;
        let lifetime = 5.5_f64;
        self.toasts.retain(|toast| now - toast.at < lifetime);
        if self.toasts.is_empty() {
            return;
        }
        let mut dismiss_id: Option<u64> = None;
        egui::Area::new(Id::new("aegis_toasts"))
            .anchor(Align2::RIGHT_BOTTOM, [-20.0, -40.0])
            .order(Order::Foreground)
            .show(ctx, |ui| {
                ui.set_max_width(370.0);
                for toast in self.toasts.iter().rev().take(4) {
                    let age = (now - toast.at).max(0.0);
                    let remain = (1.0 - (age / lifetime) as f32).clamp(0.0, 1.0);
                    let resp = Frame::none()
                        .fill(p.toast_fill)
                        .stroke(Stroke::new(1.0_f32, translucent(toast.tone, 0.55)))
                        .rounding(Rounding::same(14.0))
                        .inner_margin(Margin::symmetric(14.0, 10.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                status_dot(ui, toast.tone);
                                ui.label(RichText::new(&toast.text).size(11.5).color(p.text));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let (r, close) =
                                        ui.allocate_exact_size(Vec2::splat(18.0), Sense::click());
                                    paint_icon(
                                        ui.painter(),
                                        Icon::Close,
                                        r.center(),
                                        10.0,
                                        if close.hovered() { p.red } else { p.text_muted },
                                    );
                                    if close.clicked() {
                                        dismiss_id = Some(toast.id);
                                    }
                                });
                            });
                        })
                        .response;
                    // Bottom progress decay hairline
                    let bar = egui::Rect::from_min_size(
                        egui::pos2(resp.rect.left() + 14.0, resp.rect.bottom() - 2.0),
                        egui::vec2((resp.rect.width() - 28.0).max(1.0) * remain, 2.0),
                    );
                    ui.painter().rect_filled(
                        bar,
                        Rounding::same(1.0),
                        translucent(toast.tone, 0.75),
                    );
                    ui.add_space(6.0);
                }
            });
        if let Some(id) = dismiss_id {
            self.toasts.retain(|t| t.id != id);
        }
    }

    fn draw_pending(&mut self, ctx: &egui::Context, p: &ThemePalette) {
        let Some(pending) = self.pending.clone() else {
            return;
        };
        let mut confirm = false;
        let mut cancel = false;
        egui::Window::new(pending.title())
            .id(Id::new("aegis_confirm"))
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .frame(
                Frame::none()
                    .fill(p.modal_fill)
                    .stroke(Stroke::new(1.0_f32, p.glass_border_hover))
                    .rounding(Rounding::same(20.0))
                    .inner_margin(Margin::same(22.0)),
            )
            .show(ctx, |ui| {
                ui.set_max_width(480.0);
                ui.label(
                    RichText::new(pending.title())
                        .size(19.0)
                        .strong()
                        .color(p.text),
                );
                ui.add_space(6.0);
                ui.label(RichText::new(pending.body()).size(12.0).color(p.text_muted));

                let preview = pending.preview_lines();
                if !preview.is_empty() {
                    ui.add_space(8.0);
                    Frame::none()
                        .fill(p.surface_code)
                        .stroke(Stroke::new(1.0_f32, p.glass_border))
                        .rounding(Rounding::same(10.0))
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new("Preview of affected items")
                                    .size(10.0)
                                    .strong()
                                    .color(p.accent),
                            );
                            for line in preview {
                                ui.label(
                                    RichText::new(theme::truncate(line, 68))
                                        .size(10.5)
                                        .monospace()
                                        .color(p.text_muted),
                                );
                            }
                        });
                }

                if pending.destructive() {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("This action modifies local state after your confirmation.")
                            .size(10.5)
                            .color(p.warn),
                    );
                }
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ghost_button_themed(ui, p, "Cancel", Vec2::new(92.0, 34.0)).clicked() {
                        cancel = true;
                    }
                    if pending.destructive() {
                        if danger_button_themed(
                            ui,
                            p,
                            pending.confirm_label(),
                            Vec2::new(128.0, 34.0),
                        )
                        .clicked()
                        {
                            confirm = true;
                        }
                    } else if accent_button_themed(
                        ui,
                        p,
                        pending.confirm_label(),
                        Vec2::new(128.0, 34.0),
                    )
                    .clicked()
                    {
                        confirm = true;
                    }
                });
            });
        if cancel {
            self.pending = None;
        } else if confirm {
            self.pending = None;
            self.handle_pending(pending);
        }
    }

    fn draw_command_palette(&mut self, ctx: &egui::Context, p: &ThemePalette, sys_light: bool) {
        if !self.palette_open {
            return;
        }
        let matches = self.command_palette_results(&self.palette_query);
        if self.palette_selected >= matches.len() {
            self.palette_selected = 0;
        }
        if ctx.input(|i| i.key_pressed(Key::ArrowDown)) && !matches.is_empty() {
            self.palette_selected = (self.palette_selected + 1) % matches.len();
        }
        if ctx.input(|i| i.key_pressed(Key::ArrowUp)) && !matches.is_empty() {
            self.palette_selected = (self.palette_selected + matches.len() - 1) % matches.len();
        }
        let mut chosen: Option<PaletteCommand> = None;
        if ctx.input(|i| i.key_pressed(Key::Enter)) {
            if let Some(entry) = matches.get(self.palette_selected) {
                chosen = Some(entry.command.clone());
            }
        }

        egui::Window::new("Command Palette")
            .id(Id::new("aegis_command_palette"))
            .anchor(Align2::CENTER_TOP, [0.0, 84.0])
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .order(Order::Foreground)
            .frame(
                Frame::none()
                    .fill(p.modal_fill)
                    .stroke(Stroke::new(1.0_f32, p.glass_border_hover))
                    .rounding(Rounding::same(18.0))
                    .inner_margin(Margin::same(16.0)),
            )
            .show(ctx, |ui| {
                ui.set_width(500.0);
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                    paint_icon(ui.painter(), Icon::Search, r.center(), 16.0, p.accent);
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.palette_query)
                            .hint_text(
                                "Type a page or action... (Smart Scan, Clean RAM, Dark/Light)",
                            )
                            .desired_width(420.0),
                    );
                    edit.request_focus();
                    if window_button_themed(ui, p, Icon::Close, p.red).clicked() {
                        self.palette_open = false;
                    }
                });
                theme::divider_themed(ui, p);

                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        if matches.is_empty() {
                            ui.label(
                                RichText::new("No matching pages or actions.")
                                    .size(12.0)
                                    .color(p.text_muted),
                            );
                        } else {
                            for (idx, entry) in matches.iter().take(12).enumerate() {
                                let active = idx == self.palette_selected;
                                let (rect, resp) = ui.allocate_exact_size(
                                    Vec2::new(ui.available_width(), 42.0),
                                    Sense::click(),
                                );
                                let fill = if active || resp.hovered() {
                                    p.pill_fill(p.accent)
                                } else {
                                    Color32::TRANSPARENT
                                };
                                ui.painter().rect_filled(rect, Rounding::same(10.0), fill);
                                paint_icon(
                                    ui.painter(),
                                    entry.icon,
                                    egui::pos2(rect.left() + 20.0, rect.center().y),
                                    16.0,
                                    if active { p.accent } else { p.text_muted },
                                );
                                ui.painter().text(
                                    egui::pos2(rect.left() + 40.0, rect.center().y - 8.0),
                                    Align2::LEFT_TOP,
                                    &entry.title,
                                    egui::FontId::proportional(12.5),
                                    p.text,
                                );
                                ui.painter().text(
                                    egui::pos2(rect.left() + 40.0, rect.center().y + 5.0),
                                    Align2::LEFT_TOP,
                                    &entry.subtitle,
                                    egui::FontId::proportional(10.0),
                                    p.text_muted,
                                );
                                if resp.clicked() {
                                    chosen = Some(entry.command.clone());
                                }
                            }
                        }
                    });
            });

        if let Some(cmd) = chosen {
            self.execute_palette_command(cmd, sys_light);
        }
    }
}

impl eframe::App for AscApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.start_minimized_applied {
            self.start_minimized_applied = true;
            if self.start_minimized {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
        }
        self.poll_worker();
        let focused = ctx.input(|input| input.focused);
        let stats_due = self
            .stats_at
            .map(|at| at.elapsed() >= Duration::from_secs(2))
            .unwrap_or(true);
        if focused && stats_due {
            match self.page {
                Page::Dashboard => self.refresh_stats(),
                Page::Monitor => self.refresh_monitor_snapshot(),
                _ => {}
            }
        }
        self.draw(ctx);
        self.step_screenshot_capture(ctx);
    }
}

impl AscApp {
    fn step_screenshot_capture(&mut self, ctx: &egui::Context) {
        let Some(mut state) = self.screenshot_capture.take() else {
            return;
        };

        let captured = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                egui::Event::Screenshot { image, .. } => Some(Arc::clone(image)),
                _ => None,
            })
        });

        if state.requested {
            if let Some(image) = captured {
                if let Some((filename, _, _)) = state.targets.get(state.index) {
                    let _ = std::fs::create_dir_all(&state.dir);
                    let out_path = state.dir.join(filename);
                    let _ = image::save_buffer(
                        &out_path,
                        image.as_raw(),
                        image.width() as u32,
                        image.height() as u32,
                        image::ColorType::Rgba8,
                    );
                }
                state.index += 1;
                state.settle_frames = 0;
                state.requested = false;
                state.step_started = None;
            }
        }

        if let Some((_, page, theme_mode)) = state.targets.get(state.index).copied() {
            if state.demo_mode {
                let ready = self.prepare_demo_step(&mut state, page);
                if !state.requested && ready {
                    state.requested = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
                }
                ctx.request_repaint();
            } else {
                if state.settle_frames == 0 {
                    self.snap_theme(theme_mode, false);
                    self.navigate(page);
                }
                if state.settle_frames < 5 {
                    if page == Page::Dashboard {
                        self.refresh_stats();
                    } else if page == Page::Monitor {
                        self.refresh_monitor_snapshot();
                    }
                    state.settle_frames += 1;
                    ctx.request_repaint();
                } else if !state.requested {
                    state.requested = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
                    ctx.request_repaint();
                } else {
                    ctx.request_repaint();
                }
            }
            self.screenshot_capture = Some(state);
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn prepare_demo_step(&mut self, state: &mut ScreenshotCaptureState, page: Page) -> bool {
        if state.settle_frames == 0 {
            state.step_started = Some(Instant::now());
            match state.index {
                0 => {
                    self.snap_theme(ThemeMode::Dark, false);
                    self.navigate(Page::Dashboard);
                }
                1 => {
                    self.open_command_palette();
                }
                2 => {
                    self.palette_query = "pr".to_string();
                }
                3 => {
                    self.palette_query = "proc".to_string();
                }
                4 => {
                    self.palette_query = "process".to_string();
                }
                5 => {
                    self.close_command_palette();
                    self.navigate(Page::Scan);
                    self.start_scan();
                }
                7 => {
                    self.navigate(Page::Results);
                }
                8 => {
                    self.navigate(page);
                    self.process_tree_view = false;
                }
                9 => {
                    self.process_tree_view = true;
                }
                10 => {
                    self.navigate(Page::Monitor);
                    self.refresh_monitor_snapshot();
                }
                11 => {
                    self.refresh_monitor_snapshot();
                }
                12 => {
                    self.navigate(Page::SpeedUp);
                }
                13 => {
                    self.navigate(Page::Protect);
                }
                14 => {
                    self.snap_theme(ThemeMode::Dark, false);
                    self.navigate(Page::Dashboard);
                    self.set_theme_mode(ThemeMode::Light, false);
                }
                _ => {}
            }
        }

        state.settle_frames = state.settle_frames.saturating_add(1);
        let elapsed = state
            .step_started
            .map(|t| t.elapsed())
            .unwrap_or(Duration::ZERO);
        match state.index {
            0 => {
                self.refresh_stats();
                state.settle_frames >= 5
            }
            5 => elapsed >= Duration::from_millis(220) || self.scan_state == ScanState::Done,
            6 => self.scan_state == ScanState::Done || elapsed >= Duration::from_secs(6),
            10..=11 => {
                if state.settle_frames <= 3 {
                    self.refresh_monitor_snapshot();
                }
                elapsed >= Duration::from_millis(280) && state.settle_frames >= 4
            }
            14 => elapsed >= Duration::from_millis(100),
            15 => elapsed >= Duration::from_millis(280),
            _ => state.settle_frames >= 3,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers & Preferences
// ---------------------------------------------------------------------------

pub(crate) fn kind_label(kind: ProtectKind) -> &'static str {
    match kind {
        ProtectKind::PrivacyShield => "Privacy Shield",
        ProtectKind::Browser => "Browser Protect",
        ProtectKind::Dns => "DNS Protect",
        ProtectKind::Realtime => "Real-time protection",
    }
}

pub(crate) fn viewport_width(ctx: &egui::Context) -> f32 {
    ctx.input(|input| input.viewport().inner_rect.map(|rect| rect.width()))
        .filter(|width| width.is_finite() && *width > 1.0)
        .unwrap_or_else(|| ctx.screen_rect().width())
}

fn load_gui_preferences(paths: &AppPaths) -> (bool, bool, Vec<String>, bool) {
    let ini = Ini::load_or_default(paths.main_ini());
    let turbo = ini.get_bool("Main", "TurboProfile").unwrap_or(false);
    let privacy = ini.get_bool("Protect", "PrivacyShield").unwrap_or(true);
    let start_minimized = ini.get_bool("Main", "StartMinimized").unwrap_or(false);
    let exclusions = ini
        .get("Exclude", "Paths")
        .map(|value| {
            value
                .split('|')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    (turbo, privacy, exclusions, start_minimized)
}

fn save_gui_preferences(
    paths: &AppPaths,
    turbo: bool,
    privacy_shield: bool,
    start_minimized: bool,
    exclusions: &[String],
) -> Result<(), String> {
    let mut ini = Ini::load_or_default(paths.main_ini());
    ini.set("Main", "TurboProfile", if turbo { "1" } else { "0" });
    ini.set(
        "Protect",
        "PrivacyShield",
        if privacy_shield { "1" } else { "0" },
    );
    ini.set(
        "Main",
        "StartMinimized",
        if start_minimized { "1" } else { "0" },
    );
    ini.set("Exclude", "Paths", exclusions.join("|"));
    ini.save(paths.main_ini())
        .map_err(|error| error.to_string())
}

fn default_custom_roots(paths: &AppPaths) -> Vec<PathBuf> {
    let mut roots = vec![paths.user_profile.clone()];
    let temp = paths.temp_dir.clone();
    if !roots.contains(&temp) {
        roots.push(temp);
    }
    roots
}

// ---------------------------------------------------------------------------
// Headless Driver (covers all 12 pages)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HeadlessReport {
    pub steps: Vec<String>,
    pub final_page: Page,
    pub scan_state: ScanState,
    pub problems: u64,
    pub cleaned_count: u64,
    pub optimized_count: u64,
    pub security_count: u64,
    pub fixed: u64,
    pub backups: usize,
    pub startup_items: usize,
    pub process_count: usize,
    pub update_count: usize,
}

impl HeadlessReport {
    pub fn summary(&self) -> String {
        format!(
            "AegisCare headless: {} steps, final page {}, {} item(s) found \
             (Clean({}) Optimize({}) Security({})), {} fixed, {} backup(s), {} startup item(s), {} process(es), {} update(s)",
            self.steps.len(),
            self.final_page.label(),
            self.problems,
            self.cleaned_count,
            self.optimized_count,
            self.security_count,
            self.fixed,
            self.backups,
            self.startup_items,
            self.process_count,
            self.update_count
        )
    }
}

/// Run a deterministic scripted state-machine walkthrough across all 12 pages
/// without creating an OS window.
pub fn run_headless(backend: Box<dyn Backend>, start: Page, events: usize) -> HeadlessReport {
    let mut app = AscApp::new(backend);
    app.set_dry_run(true);
    app.navigate(start);
    let mut steps = Vec::new();
    let mut problems = 0u64;
    let mut fixed = 0u64;
    let mut counts = (0u64, 0u64, 0u64);
    let scripted = events.min(15);
    for step in 0..scripted {
        let line = match step {
            0 => {
                app.navigate(start);
                format!(
                    "dashboard: health={} ({}) scanned={}",
                    app.health().level,
                    app.health().label(),
                    app.health().scanned
                )
            }
            1 => {
                app.navigate(Page::Scan);
                app.select_all_scan_modules(true);
                format!(
                    "scan: {} modules selected, deep={}",
                    app.selected_scan_modules().len(),
                    app.deep_scan
                )
            }
            2 => {
                let ok = app.scan_blocking();
                problems = app
                    .scan_summary()
                    .map(|summary| summary.total_problems)
                    .unwrap_or(0);
                counts = app.counters();
                format!(
                    "results: started={ok}, state={:?}, problems={problems}, page={}",
                    app.scan_state(),
                    app.page().label()
                )
            }
            3 => {
                app.set_active_tab(ResultTab::Clean);
                app.select_all_tab(ResultTab::Clean, true);
                app.set_active_tab(ResultTab::Optimize);
                app.select_all_tab(ResultTab::Optimize, true);
                app.set_active_tab(ResultTab::Security);
                app.select_all_tab(ResultTab::Security, true);
                format!("select all: {} item(s) selected", app.selected_ids().len())
            }
            4 => {
                let ok = app.fix_blocking();
                fixed = app.fix_results().iter().map(|result| result.fixed).sum();
                format!(
                    "fix: started={ok}, state={:?}, fixed={fixed}, remaining={}",
                    app.fix_state(),
                    app.scan_summary()
                        .map(|summary| summary.total_problems)
                        .unwrap_or(0)
                )
            }
            5 => {
                app.navigate(Page::Clean);
                let result = app.clean_junk_blocking(true);
                format!(
                    "clean: page={}, dry_run={}, junk_result={:?}",
                    app.page().label(),
                    app.is_dry_run(),
                    result.map(|result| (result.fixed, result.bytes_freed))
                )
            }
            6 => {
                app.navigate(Page::Process);
                app.refresh_processes();
                format!("process: {} process(es)", app.processes().len())
            }
            7 => {
                app.navigate(Page::Monitor);
                app.refresh_monitor_snapshot();
                format!(
                    "monitor: cpu={:.1}%, cores={}",
                    app.monitor_snapshot().cpu_percent,
                    app.monitor_snapshot().per_core_cpu.len()
                )
            }
            8 => {
                app.navigate(Page::SpeedUp);
                app.refresh_startup();
                format!(
                    "speedup: startup_items={}, turbo={}",
                    app.startup_items().len(),
                    app.turbo_enabled()
                )
            }
            9 => {
                app.navigate(Page::Protect);
                let next = !app.protect_value(ProtectKind::Dns);
                let _ = app.set_protect(ProtectKind::Dns, next);
                format!(
                    "protect: {} of 4 on, dns={}",
                    app.protection_on_count(),
                    app.protect_value(ProtectKind::Dns)
                )
            }
            10 => {
                app.navigate(Page::Updates);
                app.refresh_updates();
                format!("updates: {} item(s)", app.update_check().items.len())
            }
            11 => {
                app.navigate(Page::Rescue);
                app.refresh_rescue();
                format!("rescue: {} backup(s)", app.rescue_entries().len())
            }
            12 => {
                app.navigate(Page::Settings);
                app.config_mut().auto_care = !app.config().auto_care;
                let _ = app.save_settings();
                format!(
                    "settings: language={}, theme={}, autosave={:?}",
                    app.config().language,
                    app.theme_mode().as_str(),
                    app.settings_status().map(|status| status.0)
                )
            }
            13 => {
                app.navigate(Page::About);
                format!(
                    "about: {} {}, offline, MIT",
                    theme::APP_NAME,
                    theme::VERSION
                )
            }
            14 => {
                app.navigate(Page::Dashboard);
                format!(
                    "dashboard: {} notification(s), page={}",
                    app.notification_texts().len(),
                    app.page().label()
                )
            }
            _ => break,
        };
        steps.push(line);
    }
    HeadlessReport {
        steps,
        final_page: app.page(),
        scan_state: app.scan_state(),
        problems,
        cleaned_count: counts.0,
        optimized_count: counts.1,
        security_count: counts.2,
        fixed,
        backups: app.rescue_entries().len(),
        startup_items: app.startup_items().len(),
        process_count: app.processes().len(),
        update_count: app.update_check().items.len(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{make_paths, MockBackend};

    fn app_with_mock() -> (tempfile::TempDir, AscApp) {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        (dir, AscApp::new(Box::new(MockBackend::new(paths))))
    }

    #[test]
    fn twelve_pages_round_trip_and_removed_pages_are_gone() {
        assert_eq!(Page::ALL.len(), 12);
        for page in Page::ALL {
            assert_eq!(Page::parse(page.key()), Some(page));
            assert_eq!(Page::parse(page.label()), Some(page));
            assert!(!page.label().contains("PRO"));
        }
        assert_eq!(Page::parse("home"), Some(Page::Dashboard));
        assert_eq!(Page::parse("process"), Some(Page::Process));
        assert_eq!(Page::parse("monitor"), Some(Page::Monitor));
        assert_eq!(Page::parse("updates"), Some(Page::Updates));
        assert_eq!(Page::parse("toolbox"), None);
        assert_eq!(Page::parse("actioncenter"), None);
        assert_eq!(Page::parse("register"), None);
        assert_eq!(Page::parse("fix"), Some(Page::Results));
    }

    #[test]
    fn default_scan_selects_all_sixteen_standard_modules() {
        let (_dir, app) = app_with_mock();
        assert_eq!(app.selected_scan_modules().len(), 16);
        assert_eq!(app.selected_scan_modules(), ModuleId::ALL.to_vec());
    }

    #[test]
    fn fresh_profile_is_not_scanned() {
        let (_dir, app) = app_with_mock();
        assert!(!app.health().scanned);
        assert_eq!(app.health().label(), "Not scanned");
        assert!(app.scan_summary().is_none());
    }

    #[test]
    fn blocking_scan_transitions_ready_running_done_results() {
        let (_dir, mut app) = app_with_mock();
        assert_eq!(app.scan_state(), ScanState::Ready);
        assert!(app.scan_blocking());
        assert_eq!(app.scan_state(), ScanState::Done);
        assert_eq!(app.page(), Page::Results);
        let summary = app.scan_summary().expect("summary");
        assert!(summary.total_problems > 0);
        assert_eq!(app.counters(), summary.counts());
        assert!(!app.selected_ids().is_empty());
        assert_eq!(app.scan_fraction(), 1.0);
    }

    #[test]
    fn dual_theme_dark_light_system_persists_in_config() {
        let (dir, mut app) = app_with_mock();
        assert_eq!(app.theme_mode(), ThemeMode::Dark);
        app.set_theme_mode(ThemeMode::Light, false);
        assert_eq!(app.theme_mode(), ThemeMode::Light);
        assert_eq!(app.config().skin, "light");

        let cfg = AppConfig::load(&make_paths(dir.path()));
        assert_eq!(cfg.skin, "light");

        let reloaded = AscApp::new(Box::new(MockBackend::new(make_paths(dir.path()))));
        assert_eq!(reloaded.theme_mode(), ThemeMode::Light);
    }

    #[test]
    fn ctrl_k_command_palette_fuzzy_search_and_execution() {
        let (_dir, mut app) = app_with_mock();
        app.open_command_palette();
        assert!(app.is_command_palette_open());
        let results = app.command_palette_results("proc");
        assert!(results
            .iter()
            .any(|e| e.command == PaletteCommand::Navigate(Page::Process)));
        let theme_results = app.command_palette_results("dark light");
        assert!(theme_results
            .iter()
            .any(|e| e.command == PaletteCommand::ToggleTheme));

        app.execute_palette_command(PaletteCommand::Navigate(Page::Monitor), false);
        assert!(!app.is_command_palette_open());
        assert_eq!(app.page(), Page::Monitor);

        app.execute_palette_command(PaletteCommand::ToggleTheme, false);
        assert_eq!(app.theme_mode(), ThemeMode::Light);
    }

    #[test]
    fn process_updates_vault_quarantine_and_dns_benchmark_work() {
        let (_dir, mut app) = app_with_mock();
        app.navigate(Page::Process);
        assert!(!app.processes().is_empty());
        let protected = app.run_process_action(1, ProcessActionKind::ForceKill);
        assert!(!protected.success, "PID 1 must be protected");
        let stopped = app.run_process_action(1290, ProcessActionKind::Stop);
        assert!(stopped.success);

        app.navigate(Page::Updates);
        assert!(!app.update_check().items.is_empty());
        let dry = app.apply_update_action("upd:firefox", true);
        assert!(dry.success);

        app.navigate(Page::Protect);
        assert!(!app.quarantine_entries.is_empty());
        let unlock = app.vault_unlock_action("secret-pass");
        assert!(unlock.success);
        assert!(app.vault_status.unlocked);
        let lock = app.vault_lock_action();
        assert!(lock.success);
        assert!(!app.vault_status.unlocked);

        let surf = app.set_surfing_enabled(false);
        assert!(surf.success);
        assert!(!app.surfing_status.enabled);

        app.run_dns_benchmark();
        assert!(!app.dns_benchmark.is_empty());
    }

    #[test]
    fn every_screen_renders_in_both_dark_and_light_themes_and_compact_sidebar() {
        let (_dir, mut app) = app_with_mock();
        assert!(app.scan_blocking());
        app.select_all_tab(ResultTab::Clean, true);
        assert!(app.fix_blocking());
        app.request_fix();
        app.open_command_palette();

        for (mode, collapsed, size) in [
            (ThemeMode::Dark, false, egui::vec2(1280.0, 800.0)),
            (ThemeMode::Light, false, egui::vec2(1280.0, 800.0)),
            (ThemeMode::Dark, true, egui::vec2(960.0, 640.0)),
            (ThemeMode::Light, true, egui::vec2(960.0, 640.0)),
        ] {
            app.snap_theme(mode, false);
            app.sidebar_collapsed = collapsed;
            let ctx = egui::Context::default();
            for page in Page::ALL {
                app.navigate(page);
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::pos2(0.0, 0.0), size)),
                    ..Default::default()
                };
                let _ = ctx.run(input, |ctx| app.draw(ctx));
            }
        }
    }

    #[test]
    fn headless_script_covers_all_twelve_pages() {
        let (_dir, mut app) = app_with_mock();
        let backend = app.backend.take().unwrap();
        let report = run_headless(backend, Page::Dashboard, 15);
        assert_eq!(report.steps.len(), 15);
        assert_eq!(report.final_page, Page::Dashboard);
        assert_eq!(report.scan_state, ScanState::Done);
        assert!(report.problems > 0);
        assert!(report.fixed > 0);
        assert!(report.process_count > 0);
        assert!(report.update_count > 0);
        for prefix in [
            "dashboard:",
            "scan:",
            "results:",
            "fix:",
            "clean:",
            "process:",
            "monitor:",
            "speedup:",
            "protect:",
            "updates:",
            "rescue:",
            "settings:",
            "about:",
        ] {
            assert!(
                report.steps.iter().any(|step| step.starts_with(prefix)),
                "missing headless step {prefix}"
            );
        }
        assert!(report.summary().contains("AegisCare headless"));
    }

    #[test]
    fn responsive_metrics_support_expanded_and_collapsed_sidebar() {
        let expanded = ShellMetrics::for_width(1280.0, false);
        assert_eq!(expanded.sidebar_width, SIDEBAR_EXPANDED);
        assert_eq!(expanded.stat_columns, 4);
        assert_eq!(expanded.module_columns, 4);

        let collapsed = ShellMetrics::for_width(960.0, true);
        assert_eq!(collapsed.sidebar_width, SIDEBAR_COLLAPSED);
        assert!(!collapsed.hero_stacked);
    }

    #[test]
    fn exclusions_use_canonical_cross_platform_matcher() {
        let (_dir, mut app) = app_with_mock();
        assert!(app.add_exclusion(r"C:\Users\Alice\Keep"));
        assert!(app.is_excluded_path(Path::new("C:/Users/Alice/Keep/file.tmp")));
        assert!(!app.is_excluded_path(Path::new("C:/Users/Alice/KeepOther/file.tmp")));
    }
}
