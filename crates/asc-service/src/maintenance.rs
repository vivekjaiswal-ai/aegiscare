//! Real maintenance work behind the scheduled service jobs.
//!
//! The scheduler in [`crate::scheduler`] only knows *when* a job runs. This
//! module owns *what* it does and wires the service host to the engines of the
//! rebuild:
//!
//! * [`run_auto_sweep`] — bounded `AutoSweep.exe /SvcAutoClean` equivalent
//!   built on [`asc_clean::JunkScanner`] and [`asc_clean::Cleaner`].
//! * [`run_health`] — `Monitor.exe`/`Timer_DisplayTimer` equivalent that writes
//!   `HealthLevel.ini` (`By_Service`) and appends `ASCServiceLog/history.ini`.
//! * [`run_auto_care`] — `AutoCare.exe /autorun /AdvanceScan` equivalent that
//!   runs the registered [`asc_scan::ScanEngine`] pipeline without fixing.
//! * [`run_auto_ram_clean`] — `AutoRamClean.exe` equivalent built on
//!   [`asc_optimize::RamCleaner`].
//! * [`run_startup_info`] — local-only `startupInfo.exe /auto` weekly snapshot.
//!
//! Every job takes the ambient [`JobContext`](crate::scheduler::JobContext)
//! clock; nothing in this module calls `Utc::now()` for scheduling decisions.
//! That keeps the scheduler deterministic in tests while the product
//! artefacts still carry the injected timestamp.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use asc_clean::{Cleaner, JunkScanOptions, JunkScanner};
use asc_core::config::AppConfig;
use asc_core::model::{FixContext, ModuleId, ProblemItem, ScanContext, ScanModule};
use asc_core::paths::AppPaths;
use asc_core::{AscError, Result};
use asc_monitor::{HealthLevel, HealthWriter, Monitor};
use asc_optimize::RamCleaner;
use asc_scan::ScanEngine;
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};

use crate::config::ServiceConfig;
use crate::history::HealthHistory;
use crate::job::AUTO_CARE;
use crate::scheduler::JobOutcome;
use crate::state::atomic_write;

/// Job key of the health sample.
pub const HEALTH_JOB: &str = "Health";
/// Observed cadence of `Timer_DisplayTimer` / `history.ini` rows.
pub const HEALTH_INTERVAL_SECS: u64 = 30 * 60;

/// Product log written by the AutoSweep job inside the writable data dir.
pub const AUTO_SWEEP_LOG: &str = "AutoSweep.log";
/// Product log written by the startupInfo job inside the writable data dir.
pub const STARTUP_INFO_LOG: &str = "startupInfo.log";
/// Machine-readable weekly startupInfo state.
pub const STARTUP_INFO_STATE: &str = "startup-info.json";
/// Machine-readable AutoCare summary.
pub const AUTO_CARE_SUMMARY: &str = "auto-care-summary.json";

/// `startupInfo.log` always reports a seven day submit window.
pub const STARTUP_INFO_DAYS: i64 = 7;

/// How many files the bounded junk scan may inspect. The default mirrors
/// `JunkScanOptions`, but the AutoSweep scan is also limited by the configured
/// item / size thresholds.
const DEFAULT_SWEEP_MAX_FILES: usize = 25_000;

/// Consent and simulation switches for the maintenance jobs.
///
/// Automatic fixes are opt-in. `allow_auto_sweep` is derived from
/// `ServiceConfig::auto_clean` and `AppConfig::auto_sweep`; RAM fixes require
/// both RAM toggles. AutoCare itself never fixes: the shipped `AutoCare.exe`
/// is a scan/advice pipeline and the rebuild keeps that behaviour until an
/// explicit user consent surface exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaintenancePolicy {
    /// Permit `Cleaner` to delete junk selected by the AutoSweep job.
    pub allow_auto_sweep: bool,
    /// Permit `RamCleaner` to apply working-set trims.
    pub allow_ram_fix: bool,
    /// Reserved for a future explicit AutoCare fix consent. Always false in
    /// the shipped service path; the AutoCare job only scans.
    pub allow_autocare_fix: bool,
    /// Permit network submission from `startupInfo`. Defaults to `false`; no
    /// network transport is implemented and the job is local-only.
    pub allow_network: bool,
    /// True when the job runs against the `ASC_ROOT` simulation on a
    /// non-Windows host.
    pub portable: bool,
}

impl Default for MaintenancePolicy {
    fn default() -> Self {
        Self {
            allow_auto_sweep: true,
            allow_ram_fix: false,
            allow_autocare_fix: false,
            allow_network: false,
            portable: cfg!(not(windows)),
        }
    }
}

impl MaintenancePolicy {
    /// Derive the effective consent from the service toggles and the user's
    /// `Main.ini`. Scheduled jobs are also gated by [`crate::job::default_jobs`]
    /// so a disabled job is never registered at all.
    pub fn for_service(cfg: &ServiceConfig, app: &AppConfig) -> Self {
        Self {
            allow_auto_sweep: cfg.auto_clean && app.auto_sweep,
            allow_ram_fix: cfg.auto_ram_clean && app.auto_ram_clean,
            allow_autocare_fix: false,
            allow_network: false,
            portable: cfg!(not(windows)),
        }
    }
}

/// Everything the maintenance jobs need: resolved paths, the user's
/// `AppConfig` thresholds and the operation policy.
#[derive(Debug, Clone)]
pub struct MaintenanceContext {
    pub paths: AppPaths,
    pub config: AppConfig,
    pub policy: MaintenancePolicy,
    /// Writable state directory (`ServiceConfig::data_dir`).
    pub data_dir: PathBuf,
    /// Backup directory used when a fix honours `backup_before_fix`.
    pub backup_dir: PathBuf,
    /// Service maintenance tick (30 minutes by default).
    pub interval_secs: u64,
}

impl MaintenanceContext {
    /// Resolve paths for the current host.
    ///
    /// On non-Windows hosts the junk roots are forced below `ASC_ROOT` (the
    /// same root [`AppPaths::discover`] already uses) so a service test or a
    /// portable install can never walk the developer's real home directory.
    pub fn for_service(cfg: &ServiceConfig) -> Self {
        let mut paths = maintenance_paths();
        if cfg.data_dir != paths.data_dir {
            paths.data_dir = cfg.data_dir.clone();
        }
        let config = AppConfig::load(&paths);
        let policy = MaintenancePolicy::for_service(cfg, &config);
        let backup_dir = if cfg!(windows) {
            paths.backup_dir()
        } else {
            cfg.data_dir.join("Backup")
        };
        Self {
            paths,
            config,
            policy,
            data_dir: cfg.data_dir.clone(),
            backup_dir,
            interval_secs: cfg.tick_interval_secs(),
        }
    }

    /// Isolated `ASC_ROOT`-style layout for tests and portable mode. Every
    /// path lives below `root`.
    pub fn simulated(root: impl AsRef<Path>, config: AppConfig) -> Self {
        let root = root.as_ref();
        let paths = simulated_paths(root);
        ensure_simulated_layout(&paths);
        let data_dir = paths.data_dir.clone();
        let backup_dir = data_dir.join("Backup");
        Self {
            paths,
            config,
            policy: MaintenancePolicy {
                portable: true,
                ..MaintenancePolicy::default()
            },
            data_dir,
            backup_dir,
            interval_secs: crate::config::DEFAULT_INTERVAL_SECS,
        }
    }

    pub fn with_policy(mut self, policy: MaintenancePolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_interval(mut self, interval_secs: u64) -> Self {
        self.interval_secs = interval_secs.max(1);
        self
    }

    /// `ASCServiceLog/history.ini` below the writable service data dir.
    pub fn history_path(&self) -> PathBuf {
        self.data_dir.join("ASCServiceLog").join("history.ini")
    }

    /// Create the directories every job writes to.
    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            self.data_dir.clone(),
            self.data_dir.join("ASCServiceLog"),
            self.paths.local_low_dir.clone(),
            self.backup_dir.clone(),
        ] {
            std::fs::create_dir_all(&dir).map_err(|e| AscError::io(&dir, e))?;
        }
        Ok(())
    }
}

/// [`AppPaths::native`] with portable roots constrained to `ASC_ROOT`.
pub fn maintenance_paths() -> AppPaths {
    #[cfg_attr(windows, allow(unused_mut))]
    let mut paths = AppPaths::native();
    #[cfg(not(windows))]
    {
        if !paths.is_native() {
            if let Some(root) = paths.windows_dir.parent().map(Path::to_path_buf) {
                // The simulation keeps `temp_dir` at the host temp dir and
                // `user_profile` at `$HOME`. The service only operates on that
                // isolated tree in portable mode, so both are redirected
                // below it.
                paths.temp_dir = root.join("temp");
                paths.user_profile = root.join("Users").join("Default");
            }
        }
    }
    paths
}

/// Build the full simulated Windows layout used by tests and portable mode.
pub fn simulated_paths(root: impl AsRef<Path>) -> AppPaths {
    let root = root.as_ref();
    AppPaths {
        install_dir: root.join("install"),
        data_dir: root.join("appdata"),
        local_low_dir: root.join("locallow"),
        common_app_data: root.join("programdata"),
        program_files: root.join("program-files"),
        program_files_x86: root.join("program-files-x86"),
        windows_dir: root.join("windows"),
        temp_dir: root.join("temp"),
        user_profile: root.join("profile"),
    }
}

fn ensure_simulated_layout(paths: &AppPaths) {
    for dir in [
        &paths.install_dir,
        &paths.data_dir,
        &paths.local_low_dir,
        &paths.common_app_data,
        &paths.program_files,
        &paths.program_files_x86,
        &paths.windows_dir,
        &paths.temp_dir,
        &paths.user_profile,
    ] {
        let _ = std::fs::create_dir_all(dir);
    }
}

/// Receives the observed health level after the `HealthLevel.ini` write.
/// The service installs a publisher that pushes [`IpcCommand::HealthChanged`]
/// to every connected IPC client; tests install a capture closure.
///
/// [`IpcCommand::HealthChanged`]: asc_core::ipc::IpcCommand::HealthChanged
#[derive(Clone)]
pub struct HealthEventPublisher {
    callback: Arc<dyn Fn(u8) + Send + Sync>,
}

impl HealthEventPublisher {
    pub fn new(callback: impl Fn(u8) + Send + Sync + 'static) -> Self {
        Self {
            callback: Arc::new(callback),
        }
    }

    /// Publisher used by helper/unit tests that do not observe events.
    pub fn noop() -> Self {
        Self::new(|_level| {})
    }

    pub fn publish(&self, level: u8) {
        (self.callback)(level);
    }
}

impl Default for HealthEventPublisher {
    fn default() -> Self {
        Self::noop()
    }
}

impl fmt::Debug for HealthEventPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthEventPublisher")
            .finish_non_exhaustive()
    }
}

/// One health observation, split from [`Monitor`] so tests can inject a
/// deterministic sample without touching sysinfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthObservation {
    pub mem_used: u64,
    pub level: u8,
}

/// Take a live sample with the same monitor the tray/GUI use.
pub fn live_health(interval_secs: u64) -> Result<HealthObservation> {
    let mut monitor = Monitor::new(Duration::from_secs(interval_secs.max(1)));
    let sample = monitor.sample();
    let level = monitor.health_level(&sample);
    Ok(HealthObservation {
        mem_used: sample.mem_used,
        level,
    })
}

/// Write `HealthLevel.ini` (`By_Service`), append the observed
/// `HH:MM:SS=<size>` row to `history.ini` and publish `HealthChanged`.
pub fn run_health(
    maintenance: &MaintenanceContext,
    now: DateTime<Utc>,
    observation: HealthObservation,
    publisher: &HealthEventPublisher,
) -> Result<JobOutcome> {
    maintenance.ensure_dirs()?;

    let level = observation.level.min(100);
    let state = HealthLevel {
        level,
        last_update: Some(now),
        by: HealthWriter::Service.by_name().to_string(),
    };
    state.save_to(maintenance.paths.health_ini())?;

    let mut history = HealthHistory::open(maintenance.history_path())?;
    history.append(now.with_timezone(&Local), observation.mem_used)?;

    publisher.publish(level);

    Ok(JobOutcome::new(format!(
        "By_Service health level={level} memory={} (history.ini appended)",
        crate::history::format_size(observation.mem_used)
    ))
    .with_counts(0, observation.mem_used))
}

/// Item-selection limits derived from `AutoSweep.log` and `Main.ini`:
/// `AutoCleanTime=3, AutoCleanNum=150, AutoCleanSize=524288000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepThresholds {
    /// Only clean files at least this old. `None` disables the age gate.
    pub min_age: Option<Duration>,
    /// Maximum number of items to hand to the cleaner.
    pub max_items: usize,
    /// Maximum cumulative bytes to hand to the cleaner.
    pub max_bytes: u64,
    /// Bound on filesystem entries inspected by the scanner.
    pub scan_max_files: usize,
}

impl SweepThresholds {
    pub fn from_app_config(config: &AppConfig) -> Self {
        let min_age = (config.auto_clean_time > 0)
            .then(|| Duration::from_secs(u64::from(config.auto_clean_time) * 60));
        let max_items = if config.auto_clean_num == 0 {
            usize::MAX
        } else {
            usize::try_from(config.auto_clean_num).unwrap_or(usize::MAX)
        };
        let max_bytes = if config.auto_clean_size == 0 {
            u64::MAX
        } else {
            config.auto_clean_size
        };
        let scan_max_files = config
            .auto_clean_num
            .saturating_mul(20)
            .max(5_000)
            .min(DEFAULT_SWEEP_MAX_FILES as u64) as usize;
        Self {
            min_age,
            max_items,
            max_bytes,
            scan_max_files,
        }
    }
}

/// Apply the AutoSweep limits to a scan result.
///
/// Ordering is by descending size so the configured byte budget is used for
/// the largest wins first; ties use the stable item id. Items without an
/// `age_secs` metadata entry (recycle-bin aggregates and directory rules) are
/// not age-filtered because a directory may legitimately contain fresh files
/// that the cleaner will not touch as separate items.
pub fn select_sweep_items(
    items: Vec<ProblemItem>,
    thresholds: &SweepThresholds,
) -> Vec<ProblemItem> {
    let mut candidates: Vec<ProblemItem> = items
        .into_iter()
        .filter(|item| match thresholds.min_age {
            None => true,
            Some(min_age) => item
                .metadata
                .get("age_secs")
                .and_then(|value| value.parse::<u64>().ok())
                .map(|age| Duration::from_secs(age) >= min_age)
                // Unknown age is not evidence of staleness. Scheduled
                // cleaning must never delete a file it cannot prove is old
                // enough; manual cleaning still offers it to the user.
                .unwrap_or(false),
        })
        .collect();
    candidates.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.id.cmp(&b.id)));

    let mut selected = Vec::new();
    let mut bytes = 0u64;
    for item in candidates {
        if selected.len() >= thresholds.max_items {
            break;
        }
        if bytes.saturating_add(item.size) > thresholds.max_bytes {
            continue;
        }
        bytes = bytes.saturating_add(item.size);
        selected.push(item);
    }
    selected
}

/// Bounded junk scan + clean, the `/SvcAutoClean` equivalent.
pub fn run_auto_sweep(maintenance: &MaintenanceContext, now: DateTime<Utc>) -> Result<JobOutcome> {
    maintenance.ensure_dirs()?;
    let thresholds = SweepThresholds::from_app_config(&maintenance.config);
    append_maintenance_log(
        &maintenance.data_dir.join(AUTO_SWEEP_LOG),
        now,
        &[
            "SvcAutoClean Start 1".to_string(),
            format!(
                "AutoCleanTime={}, AutoCleanNum={}, AutoCleanSize={}",
                maintenance.config.auto_clean_time,
                maintenance.config.auto_clean_num,
                maintenance.config.auto_clean_size
            ),
        ],
    )?;

    if !maintenance.policy.allow_auto_sweep {
        append_maintenance_log(
            &maintenance.data_dir.join(AUTO_SWEEP_LOG),
            now,
            &["SvcAutoClean End skipped (AutoSweep disabled by configuration)".to_string()],
        )?;
        return Ok(JobOutcome::new(
            "SvcAutoClean skipped: AutoSweep disabled by configuration",
        ));
    }

    let mut scan_ctx = ScanContext::new(
        maintenance.paths.clone(),
        maintenance.config.clone(),
        maintenance.config.edition.clone(),
    );
    scan_ctx.dry_run = false;
    scan_ctx.modules = vec![ModuleId::JunkFilesClean];
    let options = JunkScanOptions::default()
        .with_max_files(thresholds.scan_max_files)
        .without_recycle_bin();
    // The scanner's age filter uses the system clock; the scheduler's injected
    // clock must win, so the age gate is applied by `select_sweep_items`
    // instead of `JunkScanOptions::min_age`.
    let scanner = JunkScanner::new(maintenance.paths.clone(), maintenance.config.clone())
        .with_options(options);
    let mut engine = ScanEngine::new(scan_ctx);
    engine.register(Box::new(scanner));
    let summary = engine.scan_all();
    let scan = summary
        .results
        .into_iter()
        .find(|result| result.module == ModuleId::JunkFilesClean)
        .ok_or_else(|| AscError::Scan("AutoSweep junk module produced no result".into()))?;
    if let Some(error) = &scan.error {
        return Err(AscError::Scan(format!(
            "AutoSweep junk scan failed: {error}"
        )));
    }
    let selected = select_sweep_items(scan.items, &thresholds);

    let mut fix_ctx = FixContext::new(
        maintenance.paths.clone(),
        maintenance.config.clone(),
        maintenance.config.edition.clone(),
    );
    fix_ctx.dry_run = false;
    fix_ctx.backup = maintenance.config.backup_before_fix;
    fix_ctx.backup_dir = maintenance.backup_dir.clone();
    let fix = Cleaner::clean(&selected, &fix_ctx)?;
    let freed = fix.bytes_freed;

    append_maintenance_log(
        &maintenance.data_dir.join(AUTO_SWEEP_LOG),
        now,
        &[format!(
            "SvcAutoClean End found={} selected={} fixed={} failed={} bytes={}",
            scan.problems,
            selected.len(),
            fix.fixed,
            fix.failed,
            freed
        )],
    )?;

    let errors = if fix.errors.is_empty() {
        String::new()
    } else {
        format!(" errors={}", fix.errors.len())
    };
    Ok(JobOutcome::new(format!(
        "SvcAutoClean junk sweep: found={} selected={} fixed={} freed={}{errors}",
        scan.problems,
        selected.len(),
        fix.fixed,
        crate::history::format_size(freed)
    ))
    .with_counts(selected.len() as u64, freed))
}

/// Full registered-module scan, stored as a summary. Never fixes: the job
/// returns before any `FixContext` is constructed.
pub fn run_auto_care(maintenance: &MaintenanceContext, now: DateTime<Utc>) -> Result<JobOutcome> {
    maintenance.ensure_dirs()?;

    let app = asc_app::AegisApp::new(
        maintenance.paths.clone(),
        maintenance.config.clone(),
        asc_app::SafetyPolicy::from_config(&maintenance.config).with_dry_run(true),
    );
    let mut scan_ctx = ScanContext::new(
        maintenance.paths.clone(),
        maintenance.config.clone(),
        maintenance.config.edition.clone(),
    );
    scan_ctx.dry_run = true;
    let mut engine = app.build_scan_engine(scan_ctx, false);
    let mut summary = engine.scan_all();
    app.filter_excluded(&mut summary);

    let modules: Vec<serde_json::Value> = summary
        .results
        .iter()
        .map(|result| {
            serde_json::json!({
                "module": result.module.key(),
                "problems": result.problems,
                "bytes": result.bytes,
                "duration_ms": result.duration_ms,
                "error": result.error,
            })
        })
        .collect();
    let body = serde_json::json!({
        "generated_at": now.to_rfc3339(),
        "product": asc_core::APP_NAME,
        "version": asc_core::APP_VERSION,
        "job": AUTO_CARE,
        "module_count": summary.results.len(),
        "total_problems": summary.total_problems,
        "total_bytes": summary.total_bytes,
        "fixes_applied": 0,
        "fix_consent": maintenance.policy.allow_autocare_fix,
        "modules": modules,
    });
    let mut bytes = serde_json::to_vec_pretty(&body)
        .map_err(|e| AscError::InvalidData(format!("serialize AutoCare summary: {e}")))?;
    bytes.push(b'\n');
    atomic_write(maintenance.data_dir.join(AUTO_CARE_SUMMARY), &bytes)?;

    Ok(JobOutcome::new(format!(
        "AutoCare advanced scan: modules={} problems={} bytes={} (scan only)",
        summary.results.len(),
        summary.total_problems,
        crate::history::format_size(summary.total_bytes)
    ))
    .with_counts(summary.total_problems, summary.total_bytes))
}

/// `AutoRamClean.exe` equivalent.
///
/// [`RamCleaner`] is always available in this build. When RAM fixes are not
/// enabled the job performs the same pass with `dry_run = true`, which records
/// the planned trims without touching a process. On non-Windows hosts the
/// optimizer itself reports simulated metrics, so the outcome says
/// `simulated`.
pub fn run_auto_ram_clean(
    maintenance: &MaintenanceContext,
    now: DateTime<Utc>,
) -> Result<JobOutcome> {
    maintenance.ensure_dirs()?;
    let cleaner = RamCleaner::new();
    let scan_ctx = ScanContext::new(
        maintenance.paths.clone(),
        maintenance.config.clone(),
        maintenance.config.edition.clone(),
    );
    let scan = cleaner.scan(&scan_ctx)?;

    let selected: Vec<ProblemItem> = scan
        .items
        .iter()
        .filter(|item| item.fixable)
        .cloned()
        .collect();
    let mut fix_ctx = FixContext::new(
        maintenance.paths.clone(),
        maintenance.config.clone(),
        maintenance.config.edition.clone(),
    );
    fix_ctx.dry_run = !maintenance.policy.allow_ram_fix;
    fix_ctx.backup = maintenance.config.backup_before_fix;
    fix_ctx.backup_dir = maintenance.backup_dir.clone();
    let fix = cleaner.fix(&selected, &fix_ctx)?;

    let simulated = !maintenance.policy.allow_ram_fix || cfg!(not(windows));
    let bytes = if fix.bytes_freed > 0 {
        fix.bytes_freed
    } else {
        scan.bytes
    };
    let mode = if simulated { "simulated" } else { "applied" };
    let report = serde_json::json!({
        "generated_at": now.to_rfc3339(),
        "mode": mode,
        "candidates": scan.problems,
        "fixed": fix.fixed,
        "failed": fix.failed,
        "bytes": bytes,
    });
    let mut encoded = serde_json::to_vec_pretty(&report)
        .map_err(|e| AscError::InvalidData(format!("serialize RAM clean report: {e}")))?;
    encoded.push(b'\n');
    atomic_write(maintenance.data_dir.join("ram-clean.json"), &encoded)?;

    Ok(JobOutcome::new(format!(
        "AutoRamClean {mode}: candidates={} fixed={} failed={} bytes={}",
        scan.problems,
        fix.fixed,
        fix.failed,
        crate::history::format_size(bytes)
    ))
    .with_counts(scan.problems, bytes))
}

/// Persisted `startupInfo.exe /auto` state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupInfoState {
    #[serde(default)]
    pub first_install: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_submit: Option<DateTime<Utc>>,
    #[serde(default)]
    pub submit_count: u64,
    /// Observed `ADays=7`.
    #[serde(default)]
    pub interval_days: u32,
    /// Always false in this build: the job is local-only.
    #[serde(default)]
    pub network: bool,
}

impl StartupInfoState {
    pub fn path(data_dir: impl AsRef<Path>) -> PathBuf {
        data_dir.as_ref().join(STARTUP_INFO_STATE)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
        serde_json::from_slice(&bytes).map_err(|e| {
            AscError::InvalidData(format!("invalid startup info {}: {e}", path.display()))
        })
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| AscError::InvalidData(format!("serialize startup info: {e}")))?;
        bytes.push(b'\n');
        atomic_write(path, &bytes)
    }
}

/// Weekly `startupInfo.exe /auto` equivalent.
///
/// The first run records the first-install instant; later runs update the
/// last-submit instant. The product log lines are reproduced verbatim for the
/// parts that matter (`ADays=7, days_between=7`,
/// `LastSubmitTimeExists GetFirstInstallTime=...`). No network request is made.
pub fn run_startup_info(
    maintenance: &MaintenanceContext,
    now: DateTime<Utc>,
) -> Result<JobOutcome> {
    maintenance.ensure_dirs()?;
    let path = StartupInfoState::path(&maintenance.data_dir);
    let mut state = StartupInfoState::load(&path)?;
    // `Main.ini` may already carry the installation timestamp written by the
    // setup; prefer it over the first service run.
    let first_install = state
        .first_install
        .or(maintenance.config.first_install)
        .unwrap_or(now);
    state.first_install = Some(first_install);
    let days_between = state
        .last_submit
        .map(|last| {
            now.signed_duration_since(last)
                .num_days()
                .clamp(0, STARTUP_INFO_DAYS)
        })
        .unwrap_or(STARTUP_INFO_DAYS);
    state.last_submit = Some(now);
    state.submit_count = state.submit_count.saturating_add(1);
    state.interval_days = STARTUP_INFO_DAYS as u32;
    state.network = false;
    state.save(&path)?;

    let first = first_install
        .with_timezone(&Local)
        .format("%d-%m-%Y %H:%M:%S")
        .to_string();
    append_maintenance_log(
        &maintenance.data_dir.join(STARTUP_INFO_LOG),
        now,
        &[
            "*************** Begin SubmitStarupInfo: startupInfo.exe /auto".to_string(),
            format!("ADays={STARTUP_INFO_DAYS}, days_between={days_between}"),
            format!("LastSubmitTimeExists GetFirstInstallTime={first}"),
            "SubmitStarupInfo local-only, network=disabled".to_string(),
        ],
    )?;

    Ok(JobOutcome::new(format!(
        "startupInfo weekly snapshot: first_install={}, last_submit={}, network=disabled",
        first_install.to_rfc3339(),
        now.to_rfc3339()
    )))
}

fn append_maintenance_log(path: &Path, now: DateTime<Utc>, lines: &[String]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
    }
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| AscError::io(path, e))?;
    let stamp = now.format("%Y-%m-%d %H:%M:%S%.3f");
    for line in lines {
        writeln!(file, "{stamp}  {line}").map_err(|e| AscError::io(path, e))?;
    }
    file.flush().map_err(|e| AscError::io(path, e))?;
    Ok(())
}

/// A convenience alias used by the scheduler tests and the service host.
pub fn health_job_spec(interval_secs: u64) -> crate::scheduler::JobSpec {
    crate::scheduler::JobSpec::every(HEALTH_JOB, interval_secs.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::{Job, Scheduler};
    use std::sync::{Arc, Mutex};

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .unwrap()
            .with_timezone(&Utc)
    }

    fn test_context() -> (tempfile::TempDir, MaintenanceContext) {
        let dir = tempfile::tempdir().unwrap();
        // Tests usually want every candidate eligible; age filtering has its
        // own pure-function test.
        let config = AppConfig {
            auto_clean_time: 0,
            auto_clean_num: 150,
            auto_clean_size: 10 * 1024 * 1024,
            backup_before_fix: false,
            ..AppConfig::default()
        };
        let maintenance = MaintenanceContext::simulated(dir.path(), config);
        (dir, maintenance)
    }

    fn write(root: &Path, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn item(id: &str, size: u64, age_secs: Option<u64>) -> ProblemItem {
        let mut item = ProblemItem::new(ModuleId::JunkFilesClean, id).with_size(size);
        item.id = id.to_string();
        if let Some(age) = age_secs {
            item.metadata.insert("age_secs".into(), age.to_string());
        }
        item
    }

    #[test]
    fn sweep_thresholds_apply_age_count_and_size() {
        let thresholds = SweepThresholds {
            min_age: Some(Duration::from_secs(180)),
            max_items: 2,
            max_bytes: 1_000,
            scan_max_files: 100,
        };
        let items = vec![
            item("recent", 500, Some(10)),
            item("unknown-age", 900, None),
            item("old-small", 200, Some(400)),
            item("old-mid", 300, Some(300)),
            item("old-big", 600, Some(200)),
        ];
        let selected = select_sweep_items(items.clone(), &thresholds);
        let ids: Vec<_> = selected.iter().map(|item| item.id.as_str()).collect();
        // Newest item is filtered; the remainder is ordered large-first and
        // stops when the byte budget would be exceeded (600 + 300 = 900).
        assert_eq!(ids, ["old-big", "old-mid"]);

        let one = SweepThresholds {
            max_items: 1,
            ..thresholds
        };
        let selected = select_sweep_items(items, &one);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "old-big");

        // Automatic defaults are the observed AutoSweep.log values.
        let config = AppConfig::default();
        let defaults = SweepThresholds::from_app_config(&config);
        assert_eq!(defaults.min_age, Some(Duration::from_secs(3 * 60)));
        assert_eq!(defaults.max_items, 150);
        assert_eq!(defaults.max_bytes, 524_288_000);
    }

    #[test]
    fn auto_sweep_cleans_portable_root_and_logs_product_lines() {
        let (_dir, maintenance) = test_context();
        let junk = write(&maintenance.paths.temp_dir, "old.tmp", &[7u8; 4096]);
        let now = at("2026-11-26T10:42:21Z");

        let outcome = run_auto_sweep(&maintenance, now).unwrap();
        assert!(!junk.exists(), "portable junk file should be removed");
        assert_eq!(outcome.problems, 1);
        assert_eq!(outcome.bytes, 4096);

        let log = std::fs::read_to_string(maintenance.data_dir.join(AUTO_SWEEP_LOG)).unwrap();
        assert!(log.contains("SvcAutoClean Start 1"), "{log}");
        assert!(
            log.contains("AutoCleanTime=0, AutoCleanNum=150, AutoCleanSize=10485760"),
            "{log}"
        );
        assert!(log.contains("SvcAutoClean End found=1 selected=1 fixed=1"));
    }

    #[test]
    fn auto_sweep_respects_the_disabled_policy() {
        let (_dir, mut maintenance) = test_context();
        maintenance.policy.allow_auto_sweep = false;
        let junk = write(&maintenance.paths.temp_dir, "keep.tmp", b"data");
        let outcome = run_auto_sweep(&maintenance, at("2026-11-26T10:42:21Z")).unwrap();
        assert!(junk.exists());
        assert!(outcome.summary.contains("skipped"));
        let log = std::fs::read_to_string(maintenance.data_dir.join(AUTO_SWEEP_LOG)).unwrap();
        assert!(log.contains("SvcAutoClean Start 1"));
        assert!(log.contains("skipped"));
    }

    #[test]
    fn health_job_writes_level_history_and_publishes() {
        let (_dir, maintenance) = test_context();
        let now = at("2026-11-26T10:41:14Z");
        let published = Arc::new(Mutex::new(Vec::new()));
        let capture = published.clone();
        let publisher = HealthEventPublisher::new(move |level| {
            capture.lock().unwrap().push(level);
        });

        let outcome = run_health(
            &maintenance,
            now,
            HealthObservation {
                mem_used: 2 * 1024 * 1024 * 1024,
                level: 87,
            },
            &publisher,
        )
        .unwrap();
        assert!(outcome.summary.contains("By_Service"));

        let level = HealthLevel::load(maintenance.paths.health_ini()).unwrap();
        assert_eq!(level.level, 87);
        assert_eq!(level.by, "By_Service");
        assert_eq!(level.last_update, Some(now));

        let history = HealthHistory::open(maintenance.history_path()).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history.samples()[0].bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(*published.lock().unwrap(), vec![87]);
    }

    #[test]
    fn health_history_follows_the_30_minute_schedule() {
        let (dir, maintenance) = test_context();
        let t0 = at("2026-11-26T10:41:14Z");
        let mut scheduler = Scheduler::new(dir.path().join("scheduler-state.json"), t0).unwrap();
        let job = crate::job::HealthJob::new(maintenance.clone(), HealthEventPublisher::noop());
        assert_eq!(
            job.spec().schedule,
            crate::scheduler::Schedule::every(30 * 60)
        );
        scheduler.add_job(Box::new(job));

        assert_eq!(scheduler.tick(t0).unwrap().len(), 1);
        assert!(scheduler
            .tick(t0 + chrono::Duration::seconds(29 * 60))
            .unwrap()
            .is_empty());
        assert_eq!(
            scheduler
                .tick(t0 + chrono::Duration::seconds(30 * 60))
                .unwrap()
                .len(),
            1
        );

        let history = HealthHistory::open(maintenance.history_path()).unwrap();
        assert_eq!(history.len(), 2, "one row per 30-minute tick");
    }

    #[test]
    fn startup_info_tracks_first_install_and_weekly_submit() {
        let (_dir, maintenance) = test_context();
        let t0 = at("2026-11-24T01:29:16Z");
        let first = run_startup_info(&maintenance, t0).unwrap();
        assert!(first.summary.contains("network=disabled"));

        let t1 = t0 + chrono::Duration::days(STARTUP_INFO_DAYS);
        run_startup_info(&maintenance, t1).unwrap();

        let state = StartupInfoState::load(StartupInfoState::path(&maintenance.data_dir)).unwrap();
        assert_eq!(state.first_install, Some(t0));
        assert_eq!(state.last_submit, Some(t1));
        assert_eq!(state.submit_count, 2);
        assert_eq!(state.interval_days, 7);
        assert!(!state.network);

        let log = std::fs::read_to_string(maintenance.data_dir.join(STARTUP_INFO_LOG)).unwrap();
        assert_eq!(log.matches("ADays=7, days_between=7").count(), 2, "{log}");
        assert!(log.contains("LastSubmitTimeExists GetFirstInstallTime="));
    }

    #[test]
    fn auto_care_scans_without_fixing() {
        let (_dir, maintenance) = test_context();
        let junk = write(&maintenance.paths.temp_dir, "leave.tmp", &[1u8; 2048]);
        let outcome = run_auto_care(&maintenance, at("2026-11-26T10:42:21Z")).unwrap();
        assert!(junk.exists(), "AutoCare must not fix without consent");

        let summary: serde_json::Value = serde_json::from_slice(
            &std::fs::read(maintenance.data_dir.join(AUTO_CARE_SUMMARY)).unwrap(),
        )
        .unwrap();
        assert_eq!(summary["fixes_applied"], 0);
        assert_eq!(summary["fix_consent"], false);
        assert_eq!(summary["module_count"].as_u64().unwrap(), 22);
        assert!(summary["total_problems"].as_u64().unwrap() >= 1);
        assert!(outcome.summary.contains("scan only"));
    }

    #[test]
    fn auto_ram_clean_uses_the_optimizer_and_records_mode() {
        let (_dir, mut maintenance) = test_context();
        maintenance.policy.allow_ram_fix = false;
        let outcome = run_auto_ram_clean(&maintenance, at("2026-11-26T10:42:21Z")).unwrap();
        assert!(outcome.summary.contains("AutoRamClean"));
        let report: serde_json::Value = serde_json::from_slice(
            &std::fs::read(maintenance.data_dir.join("ram-clean.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(report["mode"], "simulated");
    }
}
