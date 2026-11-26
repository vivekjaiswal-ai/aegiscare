//! `asc-service` — the AegisService host, maintenance scheduler and IPC
//! server of the AegisCare clean-room rebuild.
//!
//! The original product ships a SYSTEM service that:
//!
//! * wakes on a ~30 minute maintenance tick (see
//!   `reference/asc/ASCServiceLog/history.ini`),
//! * launches `AutoCare.exe`, `AutoSweep.exe /SvcAutoClean`,
//!   `AutoRamClean.exe`, `startupInfo.exe /auto` and the update checker,
//! * writes a health/memory sample to `ASCServiceLog\history.ini`
//!   (`[YYYY-MM-DD]` + `HH:MM:SS=2 GB`),
//! * runs the auxiliary timer pool (`Timer_IdleAutoCare`,
//!   `Timer_MonitorDiskTimer`, `Timer_AppsChecker`, `Timer_DisplayTimer`, ...;
//!   see [`job::TimerJob`]), and
//! * acts as the message bus between the tray, the monitor and the main UI
//!   (`PostMessage A13`, `NC_DELMSG`, `Work SubCmd: 10/13/12/14`).
//!
//! This crate keeps the same observable responsibilities but uses an original
//! implementation. On Windows it is a real service through the
//! [`windows-service`](https://docs.rs/windows-service) crate and a named-pipe
//! server. On other platforms the service runs in the foreground so the whole
//! pipeline (including IPC, scheduling and state) is testable on CI.

pub mod cli;
pub mod config;
pub mod control;
pub mod history;
pub mod ipc;
pub mod job;
pub mod maintenance;
pub mod scheduler;
pub mod service;
pub mod state;

#[cfg(windows)]
mod winpipe;

pub use cli::{CliArgs, CliCommand};
pub use config::{
    ServiceConfig, ServiceSettings, DEFAULT_DISPLAY_NAME, DEFAULT_INTERVAL_SECS,
    DEFAULT_SERVICE_NAME, DEFAULT_UNIX_SERVICE_NAME, LEGACY_SERVICE_CONFIG_FILE,
    SCHEDULER_STATE_FILE, SERVICE_CONFIG_FILE, SERVICE_LOG_FILE, SERVICE_STATE_FILE,
};
pub use control::StopHandle;
pub use history::{format_size, parse_size, HealthHistory, HealthSample};
pub use ipc::{
    duplex, read_message, write_message, BroadcastBus, DuplexEnd, IpcAction, IpcHandler, IpcServer,
    ServeStats, ServiceIpcHandler, DEFAULT_PIPE_NAME,
};
pub use job::{
    default_jobs, default_jobs_with, scheduler_with_defaults, scheduler_with_maintenance,
    BuiltinJob, HealthJob, MaintenanceJob, TimerJob, TimerJobEntry, ADVANCE_SCAN, APPS_CHECKER,
    AUTO_CARE, AUTO_RAM_CLEAN, AUTO_SWEEP, CHECK_USE_ASC, DISPLAY_TIMER, EVENT_DRIVEN_TIMERS,
    IDLE_AUTO_CARE, IS_LOGIN, MONITOR_DISK, PROMOTE, P_MONITOR, RE_LOGIN, SECURITY_HOLE_SCAN,
    STARTUP_INFO, UPDATE_CHECK,
};
pub use maintenance::{
    health_job_spec, live_health, maintenance_paths, run_auto_care, run_auto_ram_clean,
    run_auto_sweep, run_health, run_startup_info, select_sweep_items, simulated_paths,
    HealthEventPublisher, HealthObservation, MaintenanceContext, MaintenancePolicy,
    StartupInfoState, SweepThresholds, AUTO_CARE_SUMMARY, AUTO_SWEEP_LOG, HEALTH_INTERVAL_SECS,
    HEALTH_JOB, STARTUP_INFO_DAYS, STARTUP_INFO_LOG, STARTUP_INFO_STATE,
};
pub use scheduler::{
    FnJob, Job, JobContext, JobOutcome, JobReport, JobRunState, JobSpec, JobStatus, Schedule,
    Scheduler, SchedulerState, TriggerKind, Weekday,
};
pub use service::{
    install_service, run_cli, run_console, run_foreground, run_foreground_with_maintenance,
    run_once, run_service, run_service_with_options, run_service_with_stop, uninstall_service,
    RunOptions,
};
pub use state::{atomic_write, ServiceState};
