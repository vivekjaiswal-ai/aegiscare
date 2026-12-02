use std::path::Path;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use asc_core::logging::AscLogger;
use asc_core::paths::AppPaths;
use asc_core::{AscError, Result};
use chrono::{DateTime, Duration as ChronoDuration, Local, Utc};

use crate::cli::{CliArgs, CliCommand};
use crate::config::{ServiceConfig, ServiceSettings};
use crate::control::StopHandle;
use crate::history::HealthHistory;
use crate::ipc::{BroadcastBus, IpcServer, ServiceIpcHandler};
use crate::job::{scheduler_with_maintenance, AUTO_SWEEP};
use crate::maintenance::{
    HealthEventPublisher, MaintenanceContext, HEALTH_INTERVAL_SECS, HEALTH_JOB,
};
use crate::scheduler::JobReport;
use crate::state::ServiceState;

/// Runtime knobs for the service loop. [`RunOptions::default`] is the real
/// daemon configuration; tests use `--max-ticks`, `--once` and a smaller poll
/// interval.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// Stop after this many scheduler evaluations.
    pub max_ticks: Option<u64>,
    /// Evaluate the scheduler once and exit (`--once`).
    pub once: bool,
    /// Bind the named pipe / Unix socket.
    pub install_ipc: bool,
    /// Install a Ctrl-C handler (`run_service`/`--console`).
    pub handle_ctrlc: bool,
    /// Upper bound for one sleep between scheduler evaluations.
    pub poll_interval: Duration,
    /// Seed for deterministic schedule jitter.
    pub jitter_seed: u64,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            max_ticks: None,
            once: false,
            install_ipc: true,
            handle_ctrlc: true,
            poll_interval: Duration::from_secs(1),
            jitter_seed: 0x4153_432d_5253,
        }
    }
}

impl RunOptions {
    pub fn once() -> Self {
        Self {
            max_ticks: Some(1),
            once: true,
            install_ipc: false,
            handle_ctrlc: false,
            ..Self::default()
        }
    }

    pub fn max_ticks(ticks: u64) -> Self {
        Self {
            max_ticks: Some(ticks),
            install_ipc: false,
            handle_ctrlc: false,
            ..Self::default()
        }
    }

    pub fn without_ctrlc(mut self) -> Self {
        self.handle_ctrlc = false;
        self
    }

    pub fn with_ipc(mut self, install: bool) -> Self {
        self.install_ipc = install;
        self
    }

    pub fn with_poll_interval(mut self, poll: Duration) -> Self {
        self.poll_interval = poll.max(Duration::from_millis(1));
        self
    }
}

impl From<&CliArgs> for RunOptions {
    fn from(args: &CliArgs) -> Self {
        let foreground = args.console || args.once || args.max_ticks.is_some();
        Self {
            max_ticks: args.max_ticks,
            once: args.once,
            install_ipc: !args.once,
            handle_ctrlc: foreground,
            ..Self::default()
        }
    }
}

/// Entry point used by the installed service. On Windows this starts the SCM
/// dispatcher; on other platforms it runs the scheduler in the foreground
/// until Ctrl-C.
pub fn run_service(cfg: ServiceConfig) -> Result<()> {
    #[cfg(windows)]
    {
        windows::run_as_service(cfg)
    }
    #[cfg(not(windows))]
    {
        run_service_with_options(cfg, RunOptions::default())
    }
}

/// Run the service loop in the current process. Used by `--console` and by the
/// non-Windows implementation of [`run_service`].
pub fn run_service_with_options(cfg: ServiceConfig, options: RunOptions) -> Result<()> {
    run_foreground(cfg, options, StopHandle::new())
}

/// Same as [`run_service_with_options`] but with a caller-owned stop signal.
/// This is the testable control path: an SCM StopEvent, Ctrl-C, IPC `Exit` and
/// tests all converge on [`StopHandle`].
pub fn run_service_with_stop(
    cfg: ServiceConfig,
    options: RunOptions,
    stop: StopHandle,
) -> Result<()> {
    run_foreground(cfg, options, stop)
}

/// Explicit foreground/console mode.
pub fn run_console(cfg: ServiceConfig, options: RunOptions) -> Result<()> {
    run_service_with_options(cfg, options)
}

/// Run one due maintenance tick and exit.
pub fn run_once(cfg: ServiceConfig) -> Result<()> {
    run_service_with_options(cfg, RunOptions::once())
}

/// Core service loop shared by the Windows service, `--console` and tests.
pub fn run_foreground(cfg: ServiceConfig, options: RunOptions, stop: StopHandle) -> Result<()> {
    let maintenance = MaintenanceContext::for_service(&cfg);
    run_foreground_with_maintenance(cfg, options, stop, maintenance)
}

/// [`run_foreground`] with an injected maintenance context.
///
/// The production entry points resolve `ASC_ROOT`/platform paths themselves;
/// tests pass [`MaintenanceContext::simulated`] so a scheduler tick can never
/// scan or clean a real user directory.
pub fn run_foreground_with_maintenance(
    cfg: ServiceConfig,
    options: RunOptions,
    stop: StopHandle,
    maintenance: MaintenanceContext,
) -> Result<()> {
    cfg.validate()?;
    cfg.ensure_dirs()?;

    let logger = AscLogger::open(cfg.service_log_path())
        .map_err(|e| AscError::io(cfg.service_log_path(), e))?;
    logger.info(format!(
        "ServiceCreate, User:SYSTEM, Exe:{}, Interval:{}, AutoCare:{}, AutoSweep:{}, AutoRamClean:{}",
        asc_core::APP_VERSION,
        cfg.tick_interval_secs(),
        cfg.auto_care,
        cfg.auto_clean,
        cfg.auto_ram_clean
    ));
    // AegisService.ini lives in the shared application-data folder and carries
    // the timer intervals plus the WinHTTP upload credentials. Log the values
    // without forcing the file to exist; an old AscService.ini is read as a
    // fallback during upgrades.
    let service_settings = ServiceSettings::load_for(&AppPaths::native());
    logger.info(format!(
        "Timer_CheckUpdate.Interval={}",
        service_settings.timer_check_update_interval_ms
    ));
    logger.info(format!(
        "Timer_CheckUseASC.Interval={}",
        service_settings.timer_check_use_asc_interval_ms
    ));
    logger.info(format!(
        "AutoCleanTime={}",
        service_settings.auto_clean_time_ms
    ));

    let now = Utc::now();
    let mut state = ServiceState::load(&cfg.data_dir)?;
    state.name = cfg.name.clone();
    state.mark_started(now);
    state.save(&cfg.data_dir)?;

    let (auto_clean_tx, auto_clean_rx) = mpsc::channel::<String>();
    let bus = BroadcastBus::new();
    let handler = ServiceIpcHandler::new(stop.clone())
        .with_logger(logger.clone())
        .with_broadcast(bus.clone())
        .with_paths(maintenance.paths.clone())
        .with_auto_clean_hook(Arc::new(move |reason: &str| {
            let _ = auto_clean_tx.send(reason.to_string());
        }));

    #[cfg(unix)]
    let ipc_socket_path = cfg.ipc_socket_path_for(&maintenance.paths);

    // The health job publishes the observed level (`PostMessage A13`) to every
    // connected IPC client and keeps it in the handler so the persisted
    // ServiceState agrees with the HealthLevel.ini written by the job.
    let health_handler = handler.clone();
    let health_publisher = HealthEventPublisher::new(move |level| {
        health_handler.publish_health(level);
    });
    let mut scheduler = scheduler_with_maintenance(&cfg, now, maintenance, health_publisher)?;
    scheduler.set_jitter_seed(options.jitter_seed);

    let ipc_worker = if options.install_ipc {
        let server = IpcServer::with_bus(Arc::new(handler.clone()), bus);
        let ipc_stop = stop.clone();
        let ipc_logger = logger.clone();
        #[cfg(unix)]
        {
            let path = ipc_socket_path;
            Some(std::thread::spawn(move || {
                if let Err(e) = server.run_unix(&path, &ipc_stop) {
                    ipc_logger.error(format!("IPC server stopped: {e}"));
                }
            }))
        }
        #[cfg(windows)]
        {
            Some(std::thread::spawn(move || {
                if let Err(e) = server.run_pipe(asc_core::ipc::PIPE_NAME, &ipc_stop) {
                    ipc_logger.error(format!("named pipe server stopped: {e}"));
                }
            }))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (server, ipc_stop, ipc_logger);
            None
        }
    } else {
        None
    };

    if options.handle_ctrlc {
        let ctrlc_stop = stop.clone();
        if let Err(e) = ctrlc::set_handler(move || {
            ctrlc_stop.request_stop();
        }) {
            logger.warn(format!("cannot install Ctrl-C handler: {e}"));
        }
    }

    let max_ticks = if options.once {
        Some(options.max_ticks.unwrap_or(1).min(1))
    } else {
        options.max_ticks
    };
    let poll_interval = options.poll_interval.max(Duration::from_millis(1));
    let health_interval = ChronoDuration::seconds(HEALTH_INTERVAL_SECS as i64);
    let mut last_health: Option<DateTime<Utc>> = None;
    let mut ticks = 0u64;

    loop {
        if stop.is_stopped() {
            break;
        }
        if let Some(max) = max_ticks {
            if ticks >= max {
                break;
            }
        }

        let tick_now = Utc::now();
        let mut reports: Vec<JobReport> = Vec::new();

        // IPC `AutoClean` is an explicit request to run the sweep now.
        while let Ok(reason) = auto_clean_rx.try_recv() {
            if scheduler.job_spec(AUTO_SWEEP).is_some() {
                match scheduler.run_named(AUTO_SWEEP, tick_now) {
                    Ok(report) => {
                        logger.line(format!("SvcAutoClean IPC run: {reason}"));
                        reports.push(report);
                    }
                    Err(e) => logger.warn(format!("SvcAutoClean failed: {e}")),
                }
            }
        }

        match scheduler.tick(tick_now) {
            Ok(due) => reports.extend(due),
            Err(e) => logger.error(format!("scheduler tick failed: {e}")),
        }

        for report in &reports {
            state.record_job(&report.key, tick_now, report.success);
            if report.success {
                logger.line(format!(
                    "Timer_{} [{}] {} ({}ms)",
                    report.key,
                    report.trigger.as_str(),
                    report.summary,
                    report.duration_ms
                ));
            } else {
                logger.error(format!(
                    "Timer_{} [{}] failed: {}",
                    report.key,
                    report.trigger.as_str(),
                    report.error.as_deref().unwrap_or("unknown error")
                ));
            }
        }

        let health_due = last_health
            .map(|last| tick_now.signed_duration_since(last) >= health_interval)
            .unwrap_or(true);
        if health_due {
            let health_handled = reports
                .iter()
                .any(|report| report.key == HEALTH_JOB && report.success);
            if health_handled {
                logger.line("Timer_DisplayTimer 1, By_Service, HealthJob");
            } else {
                // The health job is always registered, but keep a direct
                // history fallback so `history.ini` survives a monitor error.
                match current_memory_bytes() {
                    Some(bytes) => {
                        // Re-open instead of keeping an in-memory copy: the
                        // HealthJob rewrites history.ini with a fresh snapshot,
                        // and a stale instance would drop those rows.
                        let appended = HealthHistory::open(cfg.history_path())
                            .and_then(|mut history| history.append(Local::now(), bytes));
                        match appended {
                            Ok(()) => {
                                logger.line(format!(
                                    "Timer_DisplayTimer 1, By_Service, history={}",
                                    crate::history::format_size(bytes)
                                ));
                            }
                            Err(e) => logger.warn(format!("cannot write history.ini: {e}")),
                        }
                    }
                    None => logger.warn("memory sample unavailable; history.ini not updated"),
                }
            }
            last_health = Some(tick_now);
        }

        state.record_tick(tick_now);
        if !reports.is_empty() || health_due {
            if let Err(e) = state.save(&cfg.data_dir) {
                logger.error(format!("cannot persist service state: {e}"));
            }
        }

        ticks += 1;
        if options.once {
            break;
        }
        let wait = scheduler.time_until_next(Utc::now()).min(poll_interval);
        if stop.wait_timeout(wait) {
            break;
        }
    }

    stop.request_stop();
    if let Some(level) = handler.health_level() {
        state.record_health(Some(level));
    }
    if let Err(e) = scheduler.save() {
        logger.error(format!("cannot persist scheduler state: {e}"));
    }
    state.mark_stopped(Utc::now());
    if let Err(e) = state.save(&cfg.data_dir) {
        logger.error(format!("cannot persist final service state: {e}"));
    }
    logger.info("ServiceShutdown");

    #[cfg(unix)]
    if let Some(worker) = ipc_worker {
        let _ = worker.join();
    }
    #[cfg(not(unix))]
    drop(ipc_worker);

    Ok(())
}

/// Current resident memory use, used for `history.ini`.
pub fn current_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        let mut total = None;
        let mut available = None;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("MemTotal:") {
                total = value
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb.saturating_mul(1024));
            } else if let Some(value) = line.strip_prefix("MemAvailable:") {
                available = value
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb.saturating_mul(1024));
            }
        }
        Some(total?.saturating_sub(available?))
    }
    #[cfg(windows)]
    {
        use ::windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        unsafe {
            GlobalMemoryStatusEx(&mut status).ok()?;
        }
        Some(status.ullTotalPhys.saturating_sub(status.ullAvailPhys))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

/// Install the service.
///
/// Windows uses `sc.exe` (the SCM command line) so no additional dependency is
/// needed in the service crate; other platforms write a systemd unit into the
/// data directory for packaging scripts to install.
pub fn install_service(cfg: &ServiceConfig) -> Result<()> {
    cfg.validate()?;
    cfg.ensure_dirs()?;
    let mut state = ServiceState::load(&cfg.data_dir)?;
    state.name = cfg.name.clone();
    state.mark_installed(Utc::now());
    state.save(&cfg.data_dir)?;

    #[cfg(windows)]
    {
        windows::install(cfg)
    }
    #[cfg(not(windows))]
    {
        let unit_path = cfg.systemd_unit_path();
        let exe = std::env::current_exe().map_err(|e| AscError::io("<current_exe>", e))?;
        let unit = format!(
            "[Unit]\nDescription={display}\nAfter=network.target\n\n\
             [Service]\nType=simple\nExecStart=\"{exe}\" --console\nRestart=on-failure\n\
             RestartSec=5\n\n[Install]\nWantedBy=default.target\n",
            display = cfg.display_name,
            exe = exe.display()
        );
        crate::state::atomic_write(&unit_path, unit.as_bytes())?;
        eprintln!(
            "wrote {}; enable it with: systemctl --user enable --now {}",
            unit_path.display(),
            unit_path.display()
        );
        Ok(())
    }
}

pub fn uninstall_service(cfg: &ServiceConfig) -> Result<()> {
    #[cfg(windows)]
    {
        windows::uninstall(cfg)
    }
    #[cfg(not(windows))]
    {
        let unit_path = cfg.systemd_unit_path();
        if unit_path.exists() {
            std::fs::remove_file(&unit_path).map_err(|e| AscError::io(&unit_path, e))?;
        }
        Ok(())
    }
}

/// Dispatch the parsed command line.
pub fn run_cli(args: CliArgs, cfg: ServiceConfig) -> Result<()> {
    match args.command() {
        CliCommand::Install => install_service(&cfg),
        CliCommand::Uninstall => uninstall_service(&cfg),
        CliCommand::Console | CliCommand::Run => {
            let options = RunOptions::from(&args);
            if args.console || args.once || args.max_ticks.is_some() {
                run_service_with_options(cfg, options)
            } else {
                run_service(cfg)
            }
        }
    }
}

/// Small helper for packaging: the systemd unit content without touching disk.
pub fn portable_unit_text(cfg: &ServiceConfig, exe: impl AsRef<Path>) -> String {
    format!(
        "[Unit]\nDescription={}\nAfter=network.target\n\n\
         [Service]\nType=simple\nExecStart=\"{}\" --console\nRestart=on-failure\n\
         RestartSec=5\n\n[Install]\nWantedBy=default.target\n",
        cfg.display_name,
        exe.as_ref().display()
    )
}

#[cfg(windows)]
mod windows {
    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;

    use ::windows::core::PCWSTR;
    use ::windows::Win32::System::EventLog::{
        DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
        EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
    };
    use asc_core::{AscError, Result};
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState as ScmState,
        ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    use super::{run_foreground, RunOptions};
    use crate::config::ServiceConfig;
    use crate::control::StopHandle;

    static CONFIG: OnceLock<ServiceConfig> = OnceLock::new();

    windows_service::define_windows_service!(ffi_service_main, service_main);

    pub fn run_as_service(cfg: ServiceConfig) -> Result<()> {
        cfg.validate()?;
        CONFIG
            .set(cfg.clone())
            .map_err(|_| AscError::Other("service config already initialised".into()))?;
        windows_service::service_dispatcher::start(cfg.name.as_str(), ffi_service_main)
            .map_err(|e| AscError::Other(format!("StartServiceCtrlDispatcher failed: {e}")))
    }

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(error) = service_main_inner() {
            report(
                &CONFIG
                    .get()
                    .map(|c| c.display_name.clone())
                    .unwrap_or_else(|| "AegisCare Service".to_string()),
                EVENTLOG_ERROR_TYPE,
                &format!("service failed: {error}"),
            );
        }
    }

    fn service_main_inner() -> Result<()> {
        let cfg = CONFIG
            .get()
            .cloned()
            .ok_or_else(|| AscError::Other("service config missing".into()))?;
        let stop = StopHandle::new();
        let handler_stop = stop.clone();

        let event_handler = move |control| -> ServiceControlHandlerResult {
            match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    handler_stop.request_stop();
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };
        let status_handle = service_control_handler::register(cfg.name.as_str(), event_handler)
            .map_err(|e| AscError::Other(format!("RegisterServiceCtrlHandler failed: {e}")))?;

        let running_controls = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
        status_handle
            .set_service_status(status(
                ScmState::StartPending,
                running_controls,
                1,
                Duration::from_secs(10),
            ))
            .map_err(|e| AscError::Other(format!("SetServiceStatus(StartPending): {e}")))?;

        report(
            &cfg.display_name,
            EVENTLOG_INFORMATION_TYPE,
            "service starting (maintenance interval 1800s)",
        );
        status_handle
            .set_service_status(status(
                ScmState::Running,
                running_controls,
                0,
                Duration::ZERO,
            ))
            .map_err(|e| AscError::Other(format!("SetServiceStatus(Running): {e}")))?;

        let result = run_foreground(cfg.clone(), RunOptions::default(), stop.clone());

        let _ = status_handle.set_service_status(status(
            ScmState::StopPending,
            ServiceControlAccept::empty(),
            2,
            Duration::from_secs(10),
        ));

        if let Err(error) = &result {
            report(
                &cfg.display_name,
                EVENTLOG_ERROR_TYPE,
                &format!("service loop ended with error: {error}"),
            );
        }
        report(
            &cfg.display_name,
            EVENTLOG_INFORMATION_TYPE,
            "service stopped",
        );

        status_handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ScmState::Stopped,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: if result.is_ok() {
                    ServiceExitCode::NO_ERROR
                } else {
                    ServiceExitCode::ServiceSpecific(1)
                },
                checkpoint: 0,
                wait_hint: Duration::ZERO,
                process_id: None,
            })
            .map_err(|e| AscError::Other(format!("SetServiceStatus(Stopped): {e}")))?;

        result
    }

    fn status(
        state: ScmState,
        controls: ServiceControlAccept,
        checkpoint: u32,
        wait_hint: Duration,
    ) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: controls,
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint,
            wait_hint,
            process_id: None,
        }
    }

    fn report(source: &str, level: REPORT_EVENT_TYPE, message: &str) {
        let source_wide: Vec<u16> = source.encode_utf16().chain(std::iter::once(0)).collect();
        let message_wide: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let Ok(handle) = RegisterEventSourceW(PCWSTR::null(), PCWSTR(source_wide.as_ptr()))
            else {
                return;
            };
            let strings = [PCWSTR(message_wide.as_ptr())];
            let _ = ReportEventW(
                handle,
                level,
                0,
                1,
                Option::<&::windows::Win32::Security::PSID>::None,
                0,
                Some(&strings),
                None,
            );
            let _ = DeregisterEventSource(handle);
        }
    }

    fn sc(args: &[OsString], allow_failure: bool) -> Result<()> {
        let output = std::process::Command::new("sc.exe")
            .args(args)
            .output()
            .map_err(|e| AscError::io("sc.exe", e))?;
        if !output.status.success() && !allow_failure {
            return Err(AscError::Other(format!(
                "sc.exe {} failed ({}): {}{}",
                args.first()
                    .map(|a| a.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    }

    pub fn install(cfg: &ServiceConfig) -> Result<()> {
        let exe = std::env::var_os("ASC_SERVICE_BIN")
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::current_exe().ok())
            .ok_or_else(|| AscError::Other("cannot determine service executable".into()))?;
        let bin_path = format!("\"{}\"", exe.display());

        sc(
            &[
                "create".into(),
                cfg.name.clone().into(),
                "binPath=".into(),
                bin_path.into(),
                "start=".into(),
                "auto".into(),
                "DisplayName=".into(),
                cfg.display_name.clone().into(),
            ],
            false,
        )?;
        let _ = sc(
            &[
                "description".into(),
                cfg.name.clone().into(),
                "AegisCare maintenance service".into(),
            ],
            true,
        );
        let _ = sc(
            &[
                "failure".into(),
                cfg.name.clone().into(),
                "reset=".into(),
                "86400".into(),
                "actions=".into(),
                "restart/60000/restart/60000/none/0".into(),
            ],
            true,
        );
        report(
            &cfg.display_name,
            EVENTLOG_INFORMATION_TYPE,
            "service installed",
        );
        Ok(())
    }

    pub fn uninstall(cfg: &ServiceConfig) -> Result<()> {
        let _ = sc(&["stop".into(), cfg.name.clone().into()], true);
        sc(&["delete".into(), cfg.name.clone().into()], false)?;
        report(
            &cfg.display_name,
            EVENTLOG_INFORMATION_TYPE,
            "service removed",
        );
        Ok(())
    }

    // Keep the warning event constant referenced even though only start/stop
    // paths currently emit informational events.
    #[allow(dead_code)]
    fn warning_event() -> REPORT_EVENT_TYPE {
        EVENTLOG_WARNING_TYPE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::config::AppConfig;
    use std::time::Instant;

    fn test_config(dir: &Path) -> ServiceConfig {
        ServiceConfig {
            auto_care: true,
            auto_clean: true,
            auto_ram_clean: false,
            ..ServiceConfig::new(dir)
        }
    }

    fn test_options() -> RunOptions {
        RunOptions {
            install_ipc: false,
            handle_ctrlc: false,
            poll_interval: Duration::from_millis(10),
            ..RunOptions::default()
        }
    }

    /// Isolated `ASC_ROOT` simulation so service-loop tests never scan or
    /// clean the developer's real home directory. Artefacts stay next to
    /// `service-state.json`, as the real service does for its data dir.
    fn test_maintenance(dir: &Path) -> MaintenanceContext {
        let mut maintenance = MaintenanceContext::simulated(dir, AppConfig::default());
        maintenance.data_dir = dir.to_path_buf();
        maintenance.backup_dir = dir.join("Backup");
        maintenance
    }

    #[test]
    fn once_runs_due_jobs_and_persists_state() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        run_foreground_with_maintenance(
            cfg.clone(),
            RunOptions {
                max_ticks: Some(1),
                ..test_options()
            },
            StopHandle::new(),
            test_maintenance(dir.path()),
        )
        .unwrap();

        let state = ServiceState::load(dir.path()).unwrap();
        assert_eq!(state.name, cfg.name);
        assert_eq!(state.start_count, 1);
        assert_eq!(state.tick_count, 1);
        assert!(state.last_stopped_at.is_some());
        assert!(state.last_job.is_some());
        assert!(
            state.last_health_level.is_some(),
            "the health job must publish a level into ServiceState"
        );

        let scheduler = crate::scheduler::SchedulerState::load(
            crate::scheduler::SchedulerState::path(dir.path()),
        )
        .unwrap();
        assert_eq!(scheduler.jobs[crate::job::AUTO_CARE].runs, 1);
        assert!(dir.path().join("ASCServiceLog/history.ini").exists());
        assert!(dir.path().join("AegisService.log").exists());
    }

    #[test]
    fn foreground_loop_stops_when_the_control_signal_is_requested() {
        use crate::scheduler::{JobRunState, SchedulerState};

        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let maintenance = test_maintenance(dir.path());

        // Test stopping the loop, not the speed of the first maintenance scan.
        // Seed recent job runs so the loop reaches its idle wait promptly.
        let now = Utc::now();
        let state = SchedulerState {
            jobs: crate::job::default_jobs_with(
                &cfg,
                maintenance.clone(),
                HealthEventPublisher::noop(),
            )
            .into_iter()
            .map(|job| {
                (
                    job.spec().key,
                    JobRunState {
                        last_run: Some(now),
                        ..JobRunState::default()
                    },
                )
            })
            .collect(),
            ..SchedulerState::default()
        };
        state.save_to(cfg.scheduler_state_path()).unwrap();

        let options = RunOptions {
            poll_interval: Duration::from_secs(60),
            ..test_options()
        };
        let stop = StopHandle::new();
        let worker_stop = stop.clone();
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = run_foreground_with_maintenance(cfg, options, worker_stop, maintenance);
            let _ = tx.send(result);
        });

        // Wait for the persisted first tick rather than sleeping for a fixed
        // startup delay. A stop request must wake the loop before the next poll.
        let start_deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_tick = false;
        while Instant::now() < start_deadline {
            if ServiceState::load(dir.path()).is_ok_and(|state| state.tick_count > 0) {
                saw_tick = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        stop.request_stop();
        rx.recv_timeout(Duration::from_secs(5))
            .expect("foreground loop did not stop promptly")
            .unwrap();
        worker.join().unwrap();

        assert!(saw_tick, "foreground loop did not persist its first tick");
        assert!(stop.is_stopped());
        let state = ServiceState::load(dir.path()).unwrap();
        assert!(state.last_stopped_at.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn ipc_exit_stops_the_service_loop() {
        use asc_core::ipc::{FrameDecoder, IpcCommand, IpcMessage};
        use std::io::Write as _;
        use std::os::unix::net::UnixStream;

        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let socket = cfg.ipc_socket_path();
        let stop = StopHandle::new();
        let worker_stop = stop.clone();
        let (tx, rx) = mpsc::channel();
        let options = RunOptions {
            install_ipc: true,
            ..test_options()
        };
        let maintenance = test_maintenance(dir.path());
        let worker = std::thread::spawn(move || {
            let result = run_foreground_with_maintenance(cfg, options, worker_stop, maintenance);
            let _ = tx.send(result);
        });

        let mut stream = None;
        for _ in 0..200 {
            if let Ok(connected) = UnixStream::connect(&socket) {
                stream = Some(connected);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut stream = stream.expect("service IPC socket was not created");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        stream
            .write_all(&IpcMessage::new(1, IpcCommand::Ping).encode().unwrap())
            .unwrap();
        let mut decoder = FrameDecoder::default();
        let mut buffer = [0u8; 1024];
        // The health job may broadcast an unsolicited `HealthChanged` before
        // the Pong; skip service events until the reply arrives.
        let reply = loop {
            let message = crate::ipc::read_message(&mut stream, &mut decoder, &mut buffer)
                .unwrap()
                .expect("service closed before Pong");
            if matches!(message.command, IpcCommand::Pong { .. }) {
                break message;
            }
        };
        assert_eq!(
            reply.command,
            IpcCommand::Pong {
                version: asc_core::ipc::PROTOCOL_VERSION
            }
        );

        stream
            .write_all(&IpcMessage::new(2, IpcCommand::Exit).encode().unwrap())
            .unwrap();

        let result = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        worker.join().unwrap();
        result.unwrap();
        assert!(stop.is_stopped());
        assert!(!socket.exists());
    }

    #[cfg(unix)]
    #[test]
    fn portable_install_writes_a_systemd_unit() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        install_service(&cfg).unwrap();
        let unit = std::fs::read_to_string(cfg.systemd_unit_path()).unwrap();
        assert!(unit.contains("ExecStart="));
        assert!(unit.contains("--console"));
        assert!(unit.contains(&cfg.display_name));
        uninstall_service(&cfg).unwrap();
        assert!(!cfg.systemd_unit_path().exists());
    }

    #[test]
    fn memory_sample_is_available_or_reported() {
        // On Linux this reads /proc/meminfo; on unsupported platforms it is
        // documented as unavailable rather than fabricated.
        if let Some(bytes) = current_memory_bytes() {
            assert!(bytes > 0);
        }
    }
}
