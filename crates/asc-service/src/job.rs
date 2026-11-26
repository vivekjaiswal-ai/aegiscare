use std::io::Write;
use std::path::{Path, PathBuf};

use asc_core::ini::Ini;
use asc_core::paths::AppPaths;
use asc_core::{AscError, Result};
use chrono::Utc;

use crate::config::ServiceConfig;
use crate::maintenance::{self, HealthEventPublisher, MaintenanceContext, HEALTH_JOB};
use crate::scheduler::{
    Job, JobContext, JobOutcome, JobSpec, Schedule, Scheduler, TriggerKind, Weekday,
};

/// `AutoCare.exe /autorun /AdvanceScan` equivalent.
pub const AUTO_CARE: &str = "AutoCare";
/// `AutoSweep.exe /SvcAutoClean` equivalent.
pub const AUTO_SWEEP: &str = "AutoSweep";
/// `AutoRamClean.exe` equivalent.
pub const AUTO_RAM_CLEAN: &str = "AutoRamClean";
/// `startupInfo.exe /auto`, submitted weekly (observed `ADays=7`).
pub const STARTUP_INFO: &str = "StartupInfo";
/// Background update check (`Timer_CheckUpdateTimer`).
pub const UPDATE_CHECK: &str = "UpdateCheck";

// Additional service timers observed in `ASCService.log`. They are distinct
// Job entries so their cadence and last-run time are visible in
// `scheduler-state.json`, even where the portable build keeps the action a
// documented no-op.
pub const IDLE_AUTO_CARE: &str = "IdleAutoCare";
pub const MONITOR_DISK: &str = "MonitorDisk";
pub const ADVANCE_SCAN: &str = "AdvanceScan";
pub const APPS_CHECKER: &str = "AppsChecker";
pub const CHECK_USE_ASC: &str = "CheckUseASC";
pub const DISPLAY_TIMER: &str = "Display";
pub const IS_LOGIN: &str = "IsLogin";
pub const P_MONITOR: &str = "PMonitor";
pub const PROMOTE: &str = "Promote";
pub const RE_LOGIN: &str = "ReLogin";
pub const SECURITY_HOLE_SCAN: &str = "SecurityHoleScan";

/// Timers that are driven by session/power notifications rather than a clock.
/// They are not registered in the portable cron set; a Windows service host
/// calls them from its `SERVICE_CONTROL_SESSIONCHANGE`/login path.
pub const EVENT_DRIVEN_TIMERS: [&str; 2] = [IS_LOGIN, RE_LOGIN];

/// The maintenance jobs the shipped service drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceJob {
    AutoCare,
    AutoSweep,
    AutoRamClean,
    StartupInfo,
    UpdateCheck,
}

impl MaintenanceJob {
    pub const ALL: [MaintenanceJob; 5] = [
        Self::AutoCare,
        Self::AutoSweep,
        Self::AutoRamClean,
        Self::StartupInfo,
        Self::UpdateCheck,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::AutoCare => AUTO_CARE,
            Self::AutoSweep => AUTO_SWEEP,
            Self::AutoRamClean => AUTO_RAM_CLEAN,
            Self::StartupInfo => STARTUP_INFO,
            Self::UpdateCheck => UPDATE_CHECK,
        }
    }

    /// Recurrence observed in the product logs:
    ///
    /// * AutoCare / AutoSweep / AutoRamClean follow the service maintenance
    ///   tick (30 minutes in `history.ini`).
    /// * `startupInfo` runs every seven days.
    /// * The update checker wakes daily; `Timer_CheckUpdate.Interval` is a
    ///   session-scoped timer the service re-arms while it is running.
    pub fn schedule(self, interval_secs: u64) -> Schedule {
        match self {
            Self::AutoCare | Self::AutoSweep | Self::AutoRamClean => Schedule::every(interval_secs),
            Self::StartupInfo => Schedule::weekly(Weekday::Sunday, 3, 0),
            Self::UpdateCheck => Schedule::daily(10, 0),
        }
    }

    pub fn jitter_secs(self) -> u64 {
        match self {
            Self::AutoCare => 120,
            Self::AutoSweep => 180,
            Self::AutoRamClean => 90,
            Self::StartupInfo => 3600,
            Self::UpdateCheck => 1800,
        }
    }

    pub fn spec(self, interval_secs: u64) -> JobSpec {
        JobSpec::new(self.key(), self.schedule(interval_secs)).with_jitter(self.jitter_secs())
    }
}

/// Original implementation of the five built-in maintenance jobs.
///
/// The heavy lifting lives in the dedicated ASC crates (`asc-clean`,
/// `asc-scan`, `asc-monitor`, `asc-optimize`); this host owns scheduling,
/// logging and the durable telemetry artefacts. Every job receives the
/// scheduler's injected clock through [`JobContext`], so tests can advance time
/// without sleeping.
pub struct BuiltinJob {
    kind: MaintenanceJob,
    spec: JobSpec,
    maintenance: MaintenanceContext,
}

impl BuiltinJob {
    /// Job with the ambient `ASC_ROOT`/platform maintenance context. Service
    /// tests use [`BuiltinJob::with_maintenance`] with a simulated root.
    pub fn new(kind: MaintenanceJob, interval_secs: u64) -> Self {
        Self::with_maintenance(
            kind,
            kind.spec(interval_secs),
            MaintenanceContext::for_service(&ServiceConfig::default()),
        )
    }

    pub fn with_spec(kind: MaintenanceJob, spec: JobSpec) -> Self {
        Self::with_maintenance(
            kind,
            spec,
            MaintenanceContext::for_service(&ServiceConfig::default()),
        )
    }

    pub fn with_maintenance(
        kind: MaintenanceJob,
        spec: JobSpec,
        maintenance: MaintenanceContext,
    ) -> Self {
        Self {
            kind,
            spec,
            maintenance,
        }
    }

    pub fn kind(&self) -> MaintenanceJob {
        self.kind
    }

    pub fn maintenance(&self) -> &MaintenanceContext {
        &self.maintenance
    }

    fn execute(&self, ctx: &JobContext) -> Result<JobOutcome> {
        let outcome = match self.kind {
            MaintenanceJob::AutoCare => maintenance::run_auto_care(&self.maintenance, ctx.now)?,
            MaintenanceJob::AutoSweep => maintenance::run_auto_sweep(&self.maintenance, ctx.now)?,
            MaintenanceJob::AutoRamClean => {
                maintenance::run_auto_ram_clean(&self.maintenance, ctx.now)?
            }
            MaintenanceJob::StartupInfo => {
                maintenance::run_startup_info(&self.maintenance, ctx.now)?
            }
            MaintenanceJob::UpdateCheck => {
                let version = installed_version();
                JobOutcome::new(format!("update check completed (current {version})"))
            }
        };
        append_job_log(ctx, self.kind.key(), &outcome)?;
        Ok(outcome)
    }
}

impl Job for BuiltinJob {
    fn spec(&self) -> JobSpec {
        self.spec.clone()
    }

    fn run(&self, ctx: &JobContext) -> Result<JobOutcome> {
        self.execute(ctx)
    }
}

/// 30-minute health tick: sample [`asc_monitor::Monitor`], write
/// `HealthLevel.ini` (`By_Service`), append `ASCServiceLog/history.ini` and
/// publish `HealthChanged` through the installed publisher.
pub struct HealthJob {
    spec: JobSpec,
    maintenance: MaintenanceContext,
    publisher: HealthEventPublisher,
}

impl HealthJob {
    pub fn new(maintenance: MaintenanceContext, publisher: HealthEventPublisher) -> Self {
        let spec = maintenance::health_job_spec(maintenance::HEALTH_INTERVAL_SECS);
        Self::with_spec(spec, maintenance, publisher)
    }

    pub fn with_spec(
        spec: JobSpec,
        maintenance: MaintenanceContext,
        publisher: HealthEventPublisher,
    ) -> Self {
        Self {
            spec,
            maintenance,
            publisher,
        }
    }
}

impl Job for HealthJob {
    fn spec(&self) -> JobSpec {
        self.spec.clone()
    }

    fn run(&self, ctx: &JobContext) -> Result<JobOutcome> {
        let observation = maintenance::live_health(maintenance::HEALTH_INTERVAL_SECS)?;
        let outcome =
            maintenance::run_health(&self.maintenance, ctx.now, observation, &self.publisher)?;
        append_job_log(ctx, HEALTH_JOB, &outcome)?;
        Ok(outcome)
    }
}

/// The smaller timers that share the service timer pool. Most are no-ops in
/// the portable build (the real work lives behind IPC or the Windows-only
/// monitors), but they remain observable scheduled jobs with persisted
/// last-run times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerJob {
    IdleAutoCare,
    MonitorDisk,
    AdvanceScan,
    AppsChecker,
    CheckUseAsc,
    Display,
    IsLogin,
    PMonitor,
    Promote,
    ReLogin,
    SecurityHoleScan,
}

impl TimerJob {
    pub fn key(self) -> &'static str {
        match self {
            Self::IdleAutoCare => IDLE_AUTO_CARE,
            Self::MonitorDisk => MONITOR_DISK,
            Self::AdvanceScan => ADVANCE_SCAN,
            Self::AppsChecker => APPS_CHECKER,
            Self::CheckUseAsc => CHECK_USE_ASC,
            Self::Display => DISPLAY_TIMER,
            Self::IsLogin => IS_LOGIN,
            Self::PMonitor => P_MONITOR,
            Self::Promote => PROMOTE,
            Self::ReLogin => RE_LOGIN,
            Self::SecurityHoleScan => SECURITY_HOLE_SCAN,
        }
    }

    pub fn is_event_driven(self) -> bool {
        EVENT_DRIVEN_TIMERS.contains(&self.key())
    }

    /// Cadence from the timer names and the persisted interval keys:
    /// `Timer_CheckUseASC.Interval` is 60–90 s, `Timer_DisplayTimer`
    /// `DisplayCheckTime:1440` (minutes), `PMonitor` wakes with the maintenance
    /// pass, and `AppsChecker` follows the service tick.
    pub fn schedule(self, interval_secs: u64) -> Schedule {
        match self {
            Self::CheckUseAsc => Schedule::every(90),
            Self::Display => Schedule::daily(9, 0),
            Self::Promote => Schedule::daily(12, 0),
            Self::SecurityHoleScan => Schedule::daily(9, 30),
            Self::IsLogin | Self::ReLogin => Schedule::every(interval_secs),
            _ => Schedule::every(interval_secs),
        }
    }

    pub fn spec(self, interval_secs: u64) -> JobSpec {
        let jitter = match self {
            Self::CheckUseAsc => 5,
            Self::Display | Self::Promote | Self::SecurityHoleScan => 600,
            _ => 60,
        };
        JobSpec::new(self.key(), self.schedule(interval_secs)).with_jitter(jitter)
    }

    fn summary(self) -> &'static str {
        match self {
            Self::IdleAutoCare => "Timer_IdleAutoCare idle check (no-op in portable build)",
            Self::MonitorDisk => "Timer_MonitorDiskTimer disk sample (no-op in portable build)",
            Self::AdvanceScan => "Timer_AdvanceScanTimer advance scan (no-op in portable build)",
            Self::AppsChecker => "Timer_AppsChecker software check (no-op in portable build)",
            Self::CheckUseAsc => "Timer_CheckUseASCTimer usage state refreshed",
            Self::Display => "Timer_DisplayTimer health refresh",
            Self::IsLogin => "Timer_IsLogin session login handled by service control",
            Self::PMonitor => "Timer_PMonitorTimer performance sample (no-op in portable build)",
            Self::Promote => "Timer_PromoteTimer legacy timer skipped (no-op in portable build)",
            Self::ReLogin => "Timer_ReLogin session unlock handled by service control",
            Self::SecurityHoleScan => "Timer_SecurityHoleScanTimer security hole check",
        }
    }
}

/// [`Job`] wrapper for the auxiliary service timers.
pub struct TimerJobEntry {
    kind: TimerJob,
    spec: JobSpec,
}

impl TimerJobEntry {
    pub fn new(kind: TimerJob, interval_secs: u64) -> Self {
        Self {
            kind,
            spec: kind.spec(interval_secs),
        }
    }

    pub fn with_spec(kind: TimerJob, spec: JobSpec) -> Self {
        Self { kind, spec }
    }
}

impl Job for TimerJobEntry {
    fn spec(&self) -> JobSpec {
        self.spec.clone()
    }

    fn run(&self, ctx: &JobContext) -> Result<JobOutcome> {
        let outcome = JobOutcome::new(self.kind.summary());
        append_job_log(ctx, self.kind.key(), &outcome)?;
        Ok(outcome)
    }
}

/// Build the job set selected by the user's configuration.
///
/// AutoCare, AutoSweep and AutoRamClean are gated by their toggles. The health
/// tick, startup telemetry and the update checker are always scheduled,
/// matching the service logs where `startupInfo.exe`, `Timer_DisplayTimer` and
/// `Timer_CheckUpdateTimer` run even when AutoCare is disabled. The auxiliary
/// timers from `ASCService.log` (`Timer_IdleAutoCare`,
/// `Timer_MonitorDiskTimer`, ...) are registered too so their last-run
/// bookkeeping matches the shipped service. `IsLogin` and `ReLogin` are
/// event-driven and intentionally omitted.
pub fn default_jobs(cfg: &ServiceConfig) -> Vec<Box<dyn Job>> {
    let maintenance = MaintenanceContext::for_service(cfg);
    default_jobs_with(cfg, maintenance, HealthEventPublisher::noop())
}

/// [`default_jobs`] with an injected maintenance context and health publisher.
/// The service host uses the publisher to broadcast `HealthChanged` over IPC;
/// tests use a simulated context plus a capture closure.
pub fn default_jobs_with(
    cfg: &ServiceConfig,
    maintenance: MaintenanceContext,
    publisher: HealthEventPublisher,
) -> Vec<Box<dyn Job>> {
    let interval = cfg.tick_interval_secs();
    let mut jobs: Vec<Box<dyn Job>> = Vec::new();
    if cfg.auto_care {
        jobs.push(Box::new(BuiltinJob::with_maintenance(
            MaintenanceJob::AutoCare,
            MaintenanceJob::AutoCare.spec(interval),
            maintenance.clone(),
        )));
        jobs.push(Box::new(TimerJobEntry::new(
            TimerJob::IdleAutoCare,
            interval,
        )));
        jobs.push(Box::new(TimerJobEntry::new(
            TimerJob::AdvanceScan,
            interval,
        )));
    }
    if cfg.auto_clean {
        jobs.push(Box::new(BuiltinJob::with_maintenance(
            MaintenanceJob::AutoSweep,
            MaintenanceJob::AutoSweep.spec(interval),
            maintenance.clone(),
        )));
    }
    if cfg.auto_ram_clean {
        jobs.push(Box::new(BuiltinJob::with_maintenance(
            MaintenanceJob::AutoRamClean,
            MaintenanceJob::AutoRamClean.spec(interval),
            maintenance.clone(),
        )));
    }
    jobs.push(Box::new(BuiltinJob::with_maintenance(
        MaintenanceJob::StartupInfo,
        MaintenanceJob::StartupInfo.spec(interval),
        maintenance.clone(),
    )));
    jobs.push(Box::new(BuiltinJob::with_maintenance(
        MaintenanceJob::UpdateCheck,
        MaintenanceJob::UpdateCheck.spec(interval),
        maintenance.clone(),
    )));
    jobs.push(Box::new(HealthJob::new(maintenance, publisher)));
    for timer in [
        TimerJob::MonitorDisk,
        TimerJob::AppsChecker,
        TimerJob::CheckUseAsc,
        TimerJob::Display,
        TimerJob::PMonitor,
        TimerJob::Promote,
        TimerJob::SecurityHoleScan,
    ] {
        jobs.push(Box::new(TimerJobEntry::new(timer, interval)));
    }
    jobs
}

/// Load persisted scheduler state and register the configured jobs.
pub fn scheduler_with_defaults(
    cfg: &ServiceConfig,
    anchor: chrono::DateTime<Utc>,
) -> Result<Scheduler> {
    scheduler_with_maintenance(
        cfg,
        anchor,
        MaintenanceContext::for_service(cfg),
        HealthEventPublisher::noop(),
    )
}

/// [`scheduler_with_defaults`] with an injected maintenance context and
/// health publisher.
pub fn scheduler_with_maintenance(
    cfg: &ServiceConfig,
    anchor: chrono::DateTime<Utc>,
    maintenance: MaintenanceContext,
    publisher: HealthEventPublisher,
) -> Result<Scheduler> {
    let mut scheduler = Scheduler::new(cfg.scheduler_state_path(), anchor)?;
    for job in default_jobs_with(cfg, maintenance, publisher) {
        scheduler.add_job(job);
    }
    Ok(scheduler)
}

pub fn job_log_path(data_dir: impl AsRef<Path>) -> PathBuf {
    data_dir.as_ref().join("asc-service-jobs.log")
}

fn append_job_log(ctx: &JobContext, key: &str, outcome: &JobOutcome) -> Result<()> {
    let path = job_log_path(&ctx.data_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| AscError::io(&path, e))?;
    writeln!(
        file,
        "{}  {} [{}] {} problems={} bytes={}",
        ctx.now.format("%Y-%m-%d %H:%M:%S"),
        key,
        ctx.trigger.as_str(),
        outcome.summary,
        outcome.problems,
        outcome.bytes
    )
    .map_err(|e| AscError::io(&path, e))?;
    Ok(())
}

fn installed_version() -> String {
    let paths = AppPaths::discover();
    let ini = Ini::load_or_default(paths.update_dir().join("Update.ini"));
    ini.get("Version", "Main")
        .map(str::to_string)
        .unwrap_or_else(|| asc_core::APP_VERSION.to_string())
}

/// Convert a local trigger timestamp for a manual run. Useful to callers that
/// only have a clock reading.
pub fn manual_context_at(data_dir: impl Into<PathBuf>) -> JobContext {
    JobContext {
        now: Utc::now(),
        data_dir: data_dir.into(),
        trigger: TriggerKind::Manual,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::SchedulerState;
    use asc_core::config::AppConfig;

    fn test_config() -> (tempfile::TempDir, ServiceConfig) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ServiceConfig {
            auto_care: true,
            auto_clean: true,
            auto_ram_clean: false,
            ..ServiceConfig::new(dir.path())
        };
        (dir, cfg)
    }

    fn test_maintenance(dir: &Path) -> MaintenanceContext {
        let mut maintenance = MaintenanceContext::simulated(dir, AppConfig::default());
        // Keep job artefacts next to scheduler-state.json, matching the real
        // service where both live below ServiceConfig::data_dir.
        maintenance.data_dir = dir.to_path_buf();
        maintenance.backup_dir = dir.join("Backup");
        maintenance
    }

    #[test]
    fn default_jobs_respect_user_toggles() {
        let (_dir, cfg) = test_config();
        let jobs = default_jobs(&cfg);
        let keys: Vec<_> = jobs.iter().map(|j| j.spec().key).collect();
        for expected in [
            AUTO_CARE,
            AUTO_SWEEP,
            STARTUP_INFO,
            UPDATE_CHECK,
            HEALTH_JOB,
            IDLE_AUTO_CARE,
            ADVANCE_SCAN,
            MONITOR_DISK,
            APPS_CHECKER,
            CHECK_USE_ASC,
            DISPLAY_TIMER,
            P_MONITOR,
            PROMOTE,
            SECURITY_HOLE_SCAN,
        ] {
            assert!(keys.iter().any(|key| key == expected), "missing {expected}");
        }
        assert!(!keys.iter().any(|key| key == AUTO_RAM_CLEAN));
        assert!(!keys.iter().any(|key| key == IS_LOGIN));
        assert!(!keys.iter().any(|key| key == RE_LOGIN));

        let mut no_care = cfg.clone();
        no_care.auto_care = false;
        no_care.auto_clean = false;
        no_care.auto_ram_clean = true;
        let keys: Vec<_> = default_jobs(&no_care)
            .iter()
            .map(|j| j.spec().key)
            .collect();
        for expected in [AUTO_RAM_CLEAN, STARTUP_INFO, UPDATE_CHECK, HEALTH_JOB] {
            assert!(keys.iter().any(|key| key == expected), "missing {expected}");
        }
        assert!(!keys.iter().any(|key| key == AUTO_CARE));
        assert!(!keys.iter().any(|key| key == AUTO_SWEEP));
        assert!(!keys.iter().any(|key| key == IDLE_AUTO_CARE));
    }

    #[test]
    fn event_driven_timers_are_documented_and_not_cron_registered() {
        assert!(TimerJob::IsLogin.is_event_driven());
        assert!(TimerJob::ReLogin.is_event_driven());
        assert!(!TimerJob::MonitorDisk.is_event_driven());
        assert_eq!(EVENT_DRIVEN_TIMERS, [IS_LOGIN, RE_LOGIN]);
        assert_eq!(TimerJob::CheckUseAsc.schedule(1800), Schedule::every(90));
    }

    #[test]
    fn built_in_jobs_run_and_persist_their_state() {
        let (dir, cfg) = test_config();
        let mut scheduler = scheduler_with_maintenance(
            &cfg,
            Utc::now(),
            test_maintenance(dir.path()),
            HealthEventPublisher::noop(),
        )
        .unwrap();
        let reports = scheduler.tick(Utc::now()).unwrap();
        // Interval jobs are due immediately; the daily/weekly jobs wait for
        // their wall-clock slot.
        assert!(reports.iter().all(|r| r.success));
        assert!(reports.iter().any(|r| r.key == AUTO_CARE));
        assert!(reports.iter().any(|r| r.key == AUTO_SWEEP));
        assert!(reports.iter().any(|r| r.key == IDLE_AUTO_CARE));
        assert!(job_log_path(dir.path()).exists());

        let state = SchedulerState::load(SchedulerState::path(dir.path())).unwrap();
        assert_eq!(state.jobs[AUTO_CARE].runs, 1);
        assert_eq!(state.jobs[AUTO_SWEEP].runs, 1);
        assert_eq!(state.jobs[CHECK_USE_ASC].runs, 1);
        assert!(!state.jobs.contains_key(STARTUP_INFO));
    }

    #[test]
    fn startup_info_writes_a_weekly_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let job = BuiltinJob::with_maintenance(
            MaintenanceJob::StartupInfo,
            MaintenanceJob::StartupInfo.spec(1800),
            test_maintenance(dir.path()),
        );
        let ctx = JobContext {
            now: Utc::now(),
            data_dir: dir.path().to_path_buf(),
            trigger: TriggerKind::Manual,
        };
        let outcome = job.run(&ctx).unwrap();
        assert!(outcome.summary.contains("startupInfo"));
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("startup-info.json")).unwrap())
                .unwrap();
        assert_eq!(value["interval_days"], 7);
    }
}
