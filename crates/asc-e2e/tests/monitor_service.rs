use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use asc_core::ipc::FrameDecoder;
use asc_core::ipc::{IpcCommand, IpcMessage};
use asc_core::Edition;
use asc_monitor::{HealthLevel, HealthWriter, Monitor, ServiceHistory};
#[cfg(unix)]
use asc_service::{read_message, IpcServer, ServiceIpcHandler};
use asc_service::{
    run_foreground, FnJob, HealthHistory, JobOutcome, RunOptions, Schedule, Scheduler,
    SchedulerState, ServiceConfig, ServiceState, StopHandle, TriggerKind, AUTO_CARE, AUTO_SWEEP,
    CHECK_USE_ASC,
};
use asc_tray::{
    parse_script, run_scripted, run_tray_with_events, MenuId, TrayAction, TrayController,
    TrayEvent, TrayOptions,
};
use chrono::{DateTime, NaiveDate, Utc};

fn anchor() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-26T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

#[test]
fn monitor_samples_health_history_and_service_history_interoperate() {
    let temp = tempfile::tempdir().unwrap();
    let mut monitor = Monitor::with_history(Duration::from_millis(1), 8);
    let first = monitor.sample();
    let second = monitor.sample();

    for sample in [&first, &second] {
        assert!(sample.cpu_percent.is_finite());
        assert!((0.0..=100.0).contains(&sample.cpu_percent));
        assert!((0.0..=100.0).contains(&sample.mem_percent));
        assert!(sample.health <= 100);
        assert_eq!(monitor.health_level(sample), sample.health);
    }
    assert_eq!(monitor.len(), 2);
    let history = monitor.history(10);
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].timestamp, second.timestamp);

    let json = monitor.history_json_pretty(10).expect("monitor JSON");
    let decoded: Vec<asc_monitor::MonitorSample> =
        serde_json::from_str(&json).expect("decode monitor JSON");
    assert_eq!(decoded.len(), 2);
    let average = monitor.average_over(2).expect("average");
    assert!(average.health <= 100);
    assert_eq!(monitor.history(0).len(), 0);

    // HealthLevel.ini is UTF-16LE with the documented writer marker.
    let health_path = temp
        .path()
        .join("LocalLow/IObit/Advanced SystemCare/HealthLevel.ini");
    let written = HealthWriter::Service
        .write_to(82, &health_path)
        .expect("write health level");
    assert_eq!(written.level, 82);
    assert_eq!(written.by, "By_Service");
    let raw = std::fs::read(&health_path).unwrap();
    assert_eq!(&raw[..2], &[0xFF, 0xFE]);
    let loaded = HealthLevel::load(&health_path).expect("load health level");
    assert_eq!(loaded.level, 82);
    assert_eq!(loaded.by, "By_Service");
    assert!(loaded.last_update.is_some());
    assert_eq!(
        HealthLevel::load(temp.path().join("missing.ini"))
            .unwrap()
            .level,
        100
    );

    // The service writes history.ini; the monitor crate reads the same file.
    let history_path = temp.path().join("ASCServiceLog/history.ini");
    let mut service_history = HealthHistory::open(&history_path).expect("open service history");
    let day = NaiveDate::from_ymd_opt(2026, 11, 26).unwrap();
    service_history
        .append_naive(day.and_hms_opt(10, 41, 14).unwrap(), 2 * 1024 * 1024 * 1024)
        .expect("append 2 GB");
    service_history
        .append_naive(day.and_hms_opt(11, 11, 20).unwrap(), 881 * 1024 * 1024)
        .expect("append 881 MB");
    assert_eq!(&std::fs::read(&history_path).unwrap()[..2], &[0xFF, 0xFE]);
    let parsed = ServiceHistory::load(&history_path).expect("monitor reads service history");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed.entries()[0].size_text(), "2 GB");
    assert_eq!(parsed.latest().unwrap().size_text(), "881 MB");
}

#[test]
fn scheduler_runs_due_jobs_once_and_persists_state() {
    let temp = tempfile::tempdir().unwrap();
    let counter = Arc::new(AtomicU64::new(0));
    let job_counter = counter.clone();
    let mut scheduler = Scheduler::from_data_dir(temp.path(), anchor()).expect("scheduler");
    scheduler.add_job(Box::new(FnJob::new(
        AUTO_SWEEP,
        Schedule::every(60),
        move |_ctx| {
            job_counter.fetch_add(1, Ordering::SeqCst);
            Ok(JobOutcome::new("synthetic junk sweep").with_counts(2, 1024))
        },
    )));

    assert_eq!(
        scheduler.due_jobs(anchor()),
        vec![AUTO_SWEEP.to_string()],
        "an interval job with no last run is due at the anchor"
    );
    let reports = scheduler.tick(anchor()).expect("tick");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].key, AUTO_SWEEP);
    assert_eq!(reports[0].trigger, TriggerKind::Scheduled);
    assert!(reports[0].success);
    assert_eq!(reports[0].problems, 2);
    assert_eq!(reports[0].bytes, 1024);
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    assert!(scheduler
        .due_jobs(anchor() + chrono::Duration::seconds(30))
        .is_empty());
    assert_eq!(
        scheduler.next_due(AUTO_SWEEP),
        Some(anchor() + chrono::Duration::seconds(60))
    );
    let state_path = SchedulerState::path(temp.path());
    assert!(state_path.is_file());
    let state = SchedulerState::load(&state_path).expect("scheduler state");
    assert_eq!(state.jobs[AUTO_SWEEP].runs, 1);
    assert_eq!(state.jobs[AUTO_SWEEP].last_run, Some(anchor()));
}

#[test]
fn service_foreground_tick_writes_state_jobs_and_history() {
    let temp = tempfile::tempdir().unwrap();
    let config = ServiceConfig {
        auto_care: true,
        auto_clean: true,
        auto_ram_clean: false,
        ..ServiceConfig::new(temp.path())
    };
    run_foreground(config.clone(), RunOptions::max_ticks(1), StopHandle::new())
        .expect("one foreground service tick");

    let state = ServiceState::load(temp.path()).expect("service state");
    assert_eq!(state.name, config.name);
    assert_eq!(state.start_count, 1);
    assert_eq!(state.tick_count, 1);
    assert!(state.last_stopped_at.is_some());
    assert!(state.last_job.is_some());

    let scheduler =
        SchedulerState::load(SchedulerState::path(temp.path())).expect("scheduler state");
    assert_eq!(scheduler.jobs[AUTO_CARE].runs, 1);
    assert_eq!(scheduler.jobs[AUTO_SWEEP].runs, 1);
    assert_eq!(scheduler.jobs[CHECK_USE_ASC].runs, 1);

    for path in [
        temp.path().join("scheduler-state.json"),
        temp.path().join("service-state.json"),
        temp.path().join("AegisService.log"),
        temp.path().join("ASCServiceLog/history.ini"),
        temp.path().join("asc-service-jobs.log"),
    ] {
        assert!(path.is_file(), "service did not write {}", path.display());
    }
    let log =
        asc_core::ini::decode_text(&std::fs::read(temp.path().join("AegisService.log")).unwrap());
    assert!(log.contains("ServiceCreate"));
    assert!(log.contains("ServiceShutdown"));
    let job_log = asc_core::ini::decode_text(
        &std::fs::read(temp.path().join("asc-service-jobs.log")).unwrap(),
    );
    assert!(job_log.contains(AUTO_CARE));
    let history = ServiceHistory::load(temp.path().join("ASCServiceLog/history.ini"))
        .expect("service history parses");
    assert!(history.len() <= 2, "one service tick wrote too many rows");
}

#[cfg(unix)]
#[test]
fn ipc_frames_round_trip_over_a_unix_socket() {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    // Fixture tests in this binary can temporarily point TMPDIR at a deep
    // directory. Unix-domain socket paths have a small OS-specific limit.
    // Keep this socket in a short, private directory independent of TMPDIR.
    let temp = tempfile::Builder::new()
        .prefix("aegis-ipc-")
        .tempdir_in("/tmp")
        .unwrap();
    let socket = temp.path().join("service.sock");
    let stop = StopHandle::new();
    let handler = ServiceIpcHandler::new(stop.clone());
    let server = IpcServer::with_handler(handler.clone());
    let worker = {
        let socket = socket.clone();
        let stop = stop.clone();
        std::thread::spawn(move || server.run_unix(&socket, &stop))
    };

    let mut stream = None;
    for _ in 0..200 {
        if let Ok(connected) = UnixStream::connect(&socket) {
            stream = Some(connected);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut stream = stream.expect("IPC socket was not created");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();

    let mut decoder = FrameDecoder::default();
    let mut buffer = [0u8; 2048];
    fn send(stream: &mut UnixStream, id: u64, command: IpcCommand) {
        stream
            .write_all(&IpcMessage::new(id, command).encode().unwrap())
            .unwrap();
    }

    send(&mut stream, 1, IpcCommand::HealthChanged { level: 88 });
    send(
        &mut stream,
        2,
        IpcCommand::DataState {
            key: "HealthLevel".into(),
            value: "88".into(),
        },
    );
    send(
        &mut stream,
        3,
        IpcCommand::AutoClean {
            reason: "/SvcAutoClean".into(),
        },
    );
    send(&mut stream, 4, IpcCommand::Ping);
    let reply = read_message(&mut stream, &mut decoder, &mut buffer)
        .unwrap()
        .expect("Pong reply");
    assert_eq!(reply.id, 4);
    assert_eq!(
        reply.command,
        IpcCommand::Pong {
            version: asc_core::ipc::PROTOCOL_VERSION
        }
    );
    assert_eq!(handler.health_level(), Some(88));
    assert_eq!(
        handler.data_state().get("HealthLevel").map(String::as_str),
        Some("88")
    );
    assert_eq!(handler.auto_clean_requests(), 1);
    let events = handler.events();
    assert!(events
        .iter()
        .any(|event| event.contains("PostMessage A13 HealthChanged")));
    assert!(events.iter().any(|event| event.contains("NC_DELMSG")));
    assert!(events.iter().any(|event| event.contains("SvcAutoClean")));

    send(&mut stream, 5, IpcCommand::Exit);
    let result = worker.join().expect("IPC server thread");
    result.expect("IPC server result");
    assert!(stop.is_stopped());
    assert!(!socket.exists(), "socket file was not removed");
}

#[test]
fn tray_headless_script_and_notifications() {
    let report = run_tray_with_events(
        &TrayOptions::headless(),
        vec![
            TrayEvent::menu(MenuId::Scan),
            TrayEvent::menu(MenuId::Settings),
            TrayEvent::menu(MenuId::Exit),
        ],
    )
    .expect("headless tray");
    assert_eq!(
        report.actions,
        vec![TrayAction::Scan, TrayAction::Settings, TrayAction::Exit]
    );
    assert!(report.exit_requested);
    assert!(report.tooltip.starts_with("AegisCare · PC Health "));

    let events = parse_script("scan, 4;tick\nquit");
    assert_eq!(events.len(), 4);
    let report = run_scripted(&TrayOptions::headless(), events).expect("scripted tray");
    assert_eq!(
        report.actions,
        vec![TrayAction::Scan, TrayAction::TurboBoost { enabled: true }]
    );
    assert!(report.exit_requested);

    let paths = asc_core::AppPaths::discover();
    let mut controller = TrayController::new(TrayOptions::headless(), paths, Edition::Pro);
    controller
        .handle_ipc(IpcMessage::new(10, IpcCommand::HealthChanged { level: 91 }))
        .unwrap();
    assert_eq!(controller.health(), 91);
    assert_eq!(controller.tooltip(), "AegisCare · PC Health 91%");
    controller
        .handle_ipc(IpcMessage::new(
            11,
            IpcCommand::ScanEnd {
                problems: 3,
                bytes: 1_048_576,
            },
        ))
        .unwrap();
    let notifications = controller.take_notifications();
    assert_eq!(notifications.len(), 1);
    assert!(notifications[0].body.contains("3 issues"));
}
