use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use asc_core::config::AppConfig;
use asc_core::ipc::{FrameDecoder, IpcCommand, IpcMessage, PIPE_NAME, PROTOCOL_VERSION};
use asc_core::logging::AscLogger;
use asc_core::model::{ModuleId, ScanContext};
use asc_core::paths::AppPaths;
#[cfg(unix)]
use asc_core::AscError;
use asc_core::Result;

use crate::control::StopHandle;

/// What the server should do after dispatching one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcAction {
    /// Consume the command without a response.
    None,
    /// Send this command back, using the request's message id.
    Reply(IpcCommand),
    /// Stop the connection/server.
    Stop,
    /// Send a response and then stop.
    ReplyAndStop(IpcCommand),
}

impl IpcAction {
    pub fn reply(command: IpcCommand) -> Self {
        Self::Reply(command)
    }

    pub fn is_stop(&self) -> bool {
        matches!(self, Self::Stop | Self::ReplyAndStop(_))
    }
}

/// Application-side IPC dispatcher.
///
/// Implementations are called from the pipe/socket connection thread, so they
/// must be `Send + Sync`. Use interior mutability for counters and maps.
pub trait IpcHandler: Send + Sync {
    fn on_message(&self, command: &IpcCommand) -> IpcAction;
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServeStats {
    pub frames: u64,
    pub replies: u64,
    pub events: u64,
    pub stopped: bool,
}

/// Fan-out channel for unsolicited server events such as `HealthChanged`.
///
/// Each accepted connection owns one [`Receiver`]; the service (or a test)
/// calls [`BroadcastBus::broadcast`] from any thread. Dead subscriptions are
/// pruned on the next broadcast. The bounded, non-blocking connection loops in
/// this module poll the receiver, so a slow client can never block a job.
#[derive(Clone, Default)]
pub struct BroadcastBus {
    inner: Arc<BroadcastInner>,
}

#[derive(Default)]
struct BroadcastInner {
    subscribers: Mutex<Vec<Sender<IpcMessage>>>,
    next_id: AtomicU64,
}

impl BroadcastBus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one connection. The returned receiver is normally owned by
    /// that connection's serve loop.
    pub fn subscribe(&self) -> Receiver<IpcMessage> {
        let (tx, rx) = mpsc::channel();
        self.inner
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(tx);
        rx
    }

    /// Send `command` to every live subscriber; returns the number of
    /// connections that received it. Event ids set the high bit so they can
    /// never collide with a client's request id.
    pub fn broadcast(&self, command: IpcCommand) -> usize {
        const BROADCAST_ID_FLAG: u64 = 1 << 63;
        let id = self
            .inner
            .next_id
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
            | BROADCAST_ID_FLAG;
        let message = IpcMessage::new(id, command);
        let mut subscribers = self
            .inner
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        subscribers.retain(|sender| sender.send(message.clone()).is_ok());
        subscribers.len()
    }

    pub fn subscriber_count(&self) -> usize {
        self.inner
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

impl std::fmt::Debug for BroadcastBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BroadcastBus")
            .field("subscribers", &self.subscriber_count())
            .finish()
    }
}

/// Length-prefixed JSON server.
#[derive(Clone)]
pub struct IpcServer {
    handler: Arc<dyn IpcHandler>,
    bus: BroadcastBus,
}

impl IpcServer {
    pub fn new(handler: Arc<dyn IpcHandler>) -> Self {
        Self {
            handler,
            bus: BroadcastBus::new(),
        }
    }

    pub fn with_handler<H: IpcHandler + 'static>(handler: H) -> Self {
        Self::new(Arc::new(handler))
    }

    /// Build a server whose unsolicited events flow through a caller-owned
    /// [`BroadcastBus`]. The service uses this so the health job and the IPC
    /// connections share one bus.
    pub fn with_bus(handler: Arc<dyn IpcHandler>, bus: BroadcastBus) -> Self {
        Self { handler, bus }
    }

    pub fn handler(&self) -> &Arc<dyn IpcHandler> {
        &self.handler
    }

    pub fn bus(&self) -> BroadcastBus {
        self.bus.clone()
    }

    pub fn subscribe(&self) -> Receiver<IpcMessage> {
        self.bus.subscribe()
    }

    /// Push an unsolicited command to connected clients.
    pub fn broadcast(&self, command: IpcCommand) -> usize {
        self.bus.broadcast(command)
    }

    /// Dispatch a decoded message. Returns an optional reply and whether the
    /// peer requested shutdown.
    pub fn dispatch(&self, message: &IpcMessage) -> (Option<IpcMessage>, bool) {
        if message.version != PROTOCOL_VERSION {
            return (None, false);
        }
        let action = self.handler.on_message(&message.command);
        let stop = action.is_stop();
        let reply = match action {
            IpcAction::None | IpcAction::Stop => None,
            IpcAction::Reply(command) | IpcAction::ReplyAndStop(command) => {
                Some(IpcMessage::new(message.id, command))
            }
        };
        (reply, stop)
    }

    /// Serve a synchronous read/write stream until EOF or an `Exit` command.
    pub fn serve_stream<R: Read, W: Write>(&self, reader: R, writer: W) -> io::Result<ServeStats> {
        self.serve_stream_with_events(reader, writer, None)
    }

    /// Serve a stream and additionally write unsolicited events received on
    /// `events` (for example `HealthChanged`). Used by the service transports.
    pub fn serve_stream_subscribed<R: Read, W: Write>(
        &self,
        reader: R,
        writer: W,
        events: Receiver<IpcMessage>,
    ) -> io::Result<ServeStats> {
        self.serve_stream_with_events(reader, writer, Some(events))
    }

    fn serve_stream_with_events<R: Read, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
        events: Option<Receiver<IpcMessage>>,
    ) -> io::Result<ServeStats> {
        let mut decoder = FrameDecoder::default();
        let mut stats = ServeStats::default();
        let mut buffer = [0u8; 8192];
        loop {
            Self::write_pending_events(events.as_ref(), &mut writer, &mut stats)?;
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            decoder.push(&buffer[..read]);
            if self.process_frames(&mut decoder, &mut writer, &mut stats)? {
                break;
            }
            Self::write_pending_events(events.as_ref(), &mut writer, &mut stats)?;
        }
        Ok(stats)
    }

    /// Serve one end of an in-memory [`duplex`] pair. Tests use this without
    /// touching the filesystem or the Windows named-pipe API. A dedicated
    /// writer thread drains this server's [`BroadcastBus`] so events reach an
    /// idle client without needing a request to wake the reader.
    pub fn serve_duplex(&self, endpoint: DuplexEnd) -> io::Result<ServeStats> {
        let events = self.subscribe();
        let mut event_writer = endpoint.clone_handle();
        let done = Arc::new(AtomicBool::new(false));
        let event_done = done.clone();
        let event_count = Arc::new(AtomicU64::new(0));
        let count = event_count.clone();
        let event_thread = std::thread::spawn(move || {
            while !event_done.load(Ordering::Acquire) {
                match events.recv_timeout(Duration::from_millis(50)) {
                    Ok(message) => {
                        if event_writer.write_all(&message.encode()?).is_err()
                            || event_writer.flush().is_err()
                        {
                            break;
                        }
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            Ok::<(), io::Error>(())
        });

        let result = self.serve_stream(&endpoint, &endpoint);
        done.store(true, Ordering::Release);
        let _ = event_thread.join();
        result.map(|mut stats| {
            stats.events = stats
                .events
                .saturating_add(event_count.load(Ordering::Relaxed));
            stats
        })
    }

    fn process_frames<W: Write>(
        &self,
        decoder: &mut FrameDecoder,
        writer: &mut W,
        stats: &mut ServeStats,
    ) -> io::Result<bool> {
        self.process_frames_with_auth(decoder, writer, stats, true)
    }

    fn process_frames_with_auth<W: Write>(
        &self,
        decoder: &mut FrameDecoder,
        writer: &mut W,
        stats: &mut ServeStats,
        peer_authorized: bool,
    ) -> io::Result<bool> {
        while let Some(body) = decoder.pop_frame() {
            stats.frames += 1;
            let message = IpcMessage::decode(&body)?;
            if !peer_authorized
                && matches!(
                    message.command,
                    IpcCommand::AutoClean { .. }
                        | IpcCommand::ScanStart { .. }
                        | IpcCommand::DataState { .. }
                        | IpcCommand::FixStart { .. }
                        | IpcCommand::Exit
                )
            {
                continue;
            }
            let (reply, stop) = self.dispatch(&message);
            if let Some(reply) = reply {
                writer.write_all(&reply.encode()?)?;
                writer.flush()?;
                stats.replies += 1;
            }
            if stop {
                stats.stopped = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Drain all queued unsolicited events to one connection.
    fn write_pending_events<W: Write>(
        events: Option<&Receiver<IpcMessage>>,
        writer: &mut W,
        stats: &mut ServeStats,
    ) -> io::Result<()> {
        let Some(events) = events else {
            return Ok(());
        };
        while let Ok(message) = events.try_recv() {
            writer.write_all(&message.encode()?)?;
            writer.flush()?;
            stats.events += 1;
        }
        Ok(())
    }

    /// Bind a Unix domain socket and serve clients until `stop` is requested.
    ///
    /// A stale socket file is removed only after confirming nobody is
    /// listening; a second daemon therefore fails instead of stealing clients.
    #[cfg(unix)]
    pub fn run_unix(&self, path: &Path, stop: &StopHandle) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener, UnixStream};

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
        }
        if path.exists() {
            match UnixStream::connect(path) {
                Ok(_) => {
                    return Err(AscError::Other(format!(
                        "IPC socket {} is already in use",
                        path.display()
                    )))
                }
                Err(_) => {
                    std::fs::remove_file(path).map_err(|e| AscError::io(path, e))?;
                }
            }
        }

        let listener = UnixListener::bind(path).map_err(|e| AscError::io(path, e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| AscError::io(path, e))?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));

        let mut workers = Vec::new();
        while !stop.is_stopped() {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                    let server = self.clone();
                    let worker_stop = stop.clone();
                    let events = self.subscribe();
                    workers.push(std::thread::spawn(move || {
                        serve_unix_connection(&server, stream, &worker_stop, events);
                    }));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    let _ = std::fs::remove_file(path);
                    return Err(AscError::io(path, e));
                }
            }
        }

        for worker in workers {
            let _ = worker.join();
        }
        let _ = std::fs::remove_file(path);
        Ok(())
    }

    /// Serve the Windows named pipe until `stop` is requested.
    #[cfg(windows)]
    pub fn run_pipe(&self, pipe_name: &str, stop: &StopHandle) -> Result<()> {
        crate::winpipe::run(self, pipe_name, stop)
    }
}

#[cfg(unix)]
fn unix_current_euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

#[cfg(target_os = "linux")]
fn unix_peer_uid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;

    #[repr(C)]
    struct UCred {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    extern "C" {
        fn getsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *mut core::ffi::c_void,
            optlen: *mut u32,
        ) -> i32;
    }
    // Linux asm-generic/socket.h constants (x86/arm/aarch64/riscv64/powerpc/s390x).
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;

    let mut cred = UCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<UCred>() as u32;
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred).cast(),
            &mut len,
        )
    };
    if rc == 0 && (len as usize) >= std::mem::size_of::<UCred>() {
        Some(cred.uid)
    } else {
        None
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn unix_peer_uid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;

    extern "C" {
        fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
    }
    let mut euid = u32::MAX;
    let mut egid = u32::MAX;
    let rc = unsafe { getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc == 0 {
        Some(euid)
    } else {
        None
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))
))]
fn unix_peer_uid(_stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    None
}

#[cfg(unix)]
fn peer_is_authorized(stream: &std::os::unix::net::UnixStream) -> bool {
    let Some(peer_uid) = unix_peer_uid(stream) else {
        return false;
    };
    peer_uid == 0 || peer_uid == unix_current_euid()
}

#[cfg(unix)]
fn serve_unix_connection(
    server: &IpcServer,
    mut stream: std::os::unix::net::UnixStream,
    stop: &StopHandle,
    events: Receiver<IpcMessage>,
) {
    use std::io::ErrorKind;

    let peer_authorized = peer_is_authorized(&stream);
    let mut decoder = FrameDecoder::default();
    let mut stats = ServeStats::default();
    let mut buffer = [0u8; 8192];
    loop {
        if stop.is_stopped() {
            break;
        }
        if IpcServer::write_pending_events(Some(&events), &mut stream, &mut stats).is_err() {
            break;
        }
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                decoder.push(&buffer[..read]);
                match server.process_frames_with_auth(
                    &mut decoder,
                    &mut &stream,
                    &mut stats,
                    peer_authorized,
                ) {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    // One final drain so a broadcast queued while the peer was closing is not
    // silently dropped.
    let _ = IpcServer::write_pending_events(Some(&events), &mut stream, &mut stats);
}

/// Built-in service-side handler for the commands in [`IpcCommand`].
///
/// It owns no UI state: the tray/GUI read the counters and the service loop
/// polls `Exit` through the shared [`StopHandle`]. `AutoClean` can additionally
/// wake the scheduler through an optional hook (the service installs one that
/// runs the `AutoSweep` job).
type AutoCleanHook = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub struct ServiceIpcHandler {
    inner: Arc<HandlerInner>,
}

struct HandlerInner {
    stop: StopHandle,
    auto_clean_requests: AtomicU64,
    health_level: AtomicU8,
    data_state: Mutex<BTreeMap<String, String>>,
    events: Mutex<VecDeque<String>>,
    logger: Mutex<Option<AscLogger>>,
    auto_clean_hook: Mutex<Option<AutoCleanHook>>,
    bus: Mutex<Option<BroadcastBus>>,
    paths: Mutex<Option<AppPaths>>,
}

impl ServiceIpcHandler {
    pub fn new(stop: StopHandle) -> Self {
        Self {
            inner: Arc::new(HandlerInner {
                stop,
                auto_clean_requests: AtomicU64::new(0),
                health_level: AtomicU8::new(u8::MAX),
                data_state: Mutex::new(BTreeMap::new()),
                events: Mutex::new(VecDeque::new()),
                logger: Mutex::new(None),
                auto_clean_hook: Mutex::new(None),
                bus: Mutex::new(None),
                paths: Mutex::new(None),
            }),
        }
    }

    pub fn with_paths(self, paths: AppPaths) -> Self {
        *self.inner.paths.lock().unwrap_or_else(|e| e.into_inner()) = Some(paths);
        self
    }

    pub fn with_logger(self, logger: AscLogger) -> Self {
        *self.inner.logger.lock().unwrap_or_else(|e| e.into_inner()) = Some(logger);
        self
    }

    pub fn with_auto_clean_hook(self, hook: AutoCleanHook) -> Self {
        *self
            .inner
            .auto_clean_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);
        self
    }

    /// Attach the bus used to push `HealthChanged` to connected clients.
    pub fn with_broadcast(self, bus: BroadcastBus) -> Self {
        *self.inner.bus.lock().unwrap_or_else(|e| e.into_inner()) = Some(bus);
        self
    }

    pub fn stop_handle(&self) -> &StopHandle {
        &self.inner.stop
    }

    pub fn auto_clean_requests(&self) -> u64 {
        self.inner.auto_clean_requests.load(Ordering::Relaxed)
    }

    pub fn health_level(&self) -> Option<u8> {
        let level = self.inner.health_level.load(Ordering::Relaxed);
        (level != u8::MAX).then_some(level)
    }

    /// Record a health level observed by the service itself (the `HealthJob`
    /// publisher uses this; clients can also send `HealthChanged`).
    pub fn set_health_level(&self, level: u8) {
        self.inner.health_level.store(level, Ordering::Relaxed);
    }

    /// Record and broadcast a service-observed health level. Returns how many
    /// IPC clients received `HealthChanged`.
    pub fn publish_health(&self, level: u8) -> usize {
        self.set_health_level(level);
        self.record(format!("PostMessage A13 HealthChanged level={level}"));
        let bus = self
            .inner
            .bus
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        bus.map(|bus| bus.broadcast(IpcCommand::HealthChanged { level }))
            .unwrap_or(0)
    }

    pub fn data_state(&self) -> BTreeMap<String, String> {
        self.inner
            .data_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn events(&self) -> Vec<String> {
        self.inner
            .events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    fn record(&self, message: impl Into<String>) {
        let message = message.into();
        {
            let mut events = self.inner.events.lock().unwrap_or_else(|e| e.into_inner());
            if events.len() >= 256 {
                events.pop_front();
            }
            events.push_back(message.clone());
        }
        if let Some(logger) = self
            .inner
            .logger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            logger.line(message);
        }
    }
}

impl IpcHandler for ServiceIpcHandler {
    fn on_message(&self, command: &IpcCommand) -> IpcAction {
        match command {
            IpcCommand::Ping => IpcAction::Reply(IpcCommand::Pong {
                version: PROTOCOL_VERSION,
            }),
            IpcCommand::Pong { version } => {
                self.record(format!("IPC Pong version={version}"));
                IpcAction::None
            }
            IpcCommand::ScanStart { modules, deep } => {
                self.record(format!(
                    "Work SubCmd: 10 ScanStart modules={} deep={deep}",
                    modules.join(",")
                ));
                let paths = self
                    .inner
                    .paths
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                    .unwrap_or_else(AppPaths::native);
                let config = AppConfig::load(&paths);
                let app = asc_app::AegisApp::new(
                    paths.clone(),
                    config.clone(),
                    asc_app::SafetyPolicy::from_config(&config).with_dry_run(true),
                );
                let selected: Vec<ModuleId> = if modules.is_empty() {
                    ModuleId::ALL.to_vec()
                } else {
                    modules
                        .iter()
                        .filter_map(|key| {
                            ModuleId::from_key(key).or_else(|| {
                                asc_app::ALL_MODULES
                                    .iter()
                                    .copied()
                                    .find(|id| id.key().eq_ignore_ascii_case(key))
                            })
                        })
                        .collect()
                };
                if !modules.is_empty() && selected.is_empty() {
                    self.record("Work SubCmd: 13 ScanEnd problems=0 bytes=0 (no matching modules)");
                    return IpcAction::Reply(IpcCommand::ScanEnd {
                        problems: 0,
                        bytes: 0,
                    });
                }
                let mut ctx = ScanContext::new(paths, config.clone(), config.edition.clone());
                ctx.deep = *deep;
                ctx.dry_run = true;
                ctx.modules = selected;
                let mut engine = app.build_scan_engine(ctx, false);
                let mut summary = engine.scan_all();
                app.filter_excluded(&mut summary);

                let problems = summary.total_problems;
                let bytes = summary.total_bytes;
                let level = if problems == 0 {
                    100
                } else {
                    let problem_penalty = (problems as f32 * 0.4).min(45.0);
                    let gigabyte = 1024.0 * 1024.0 * 1024.0;
                    let size_penalty = ((bytes as f64 / gigabyte) as f32 * 3.0).min(20.0);
                    (100.0 - problem_penalty - size_penalty).clamp(10.0, 100.0) as u8
                };
                self.publish_health(level);
                self.record(format!(
                    "Work SubCmd: 13 ScanEnd problems={problems} bytes={bytes}"
                ));
                IpcAction::Reply(IpcCommand::ScanEnd { problems, bytes })
            }
            IpcCommand::ScanEnd { problems, bytes } => {
                self.record(format!(
                    "Work SubCmd: 13 ScanEnd problems={problems} bytes={bytes}"
                ));
                IpcAction::None
            }
            IpcCommand::ScanItems {
                module,
                offset,
                limit,
            } => {
                self.record(format!(
                    "Work SubCmd: 12 ScanItems module={module} offset={offset} limit={limit}"
                ));
                IpcAction::None
            }
            IpcCommand::FixStart { modules, item_ids } => {
                self.record(format!(
                    "Work SubCmd: 14 FixStart modules={} items={}",
                    modules.join(","),
                    item_ids.len()
                ));
                IpcAction::None
            }
            IpcCommand::FixProgress {
                module,
                fixed,
                total,
                bytes,
            } => {
                self.record(format!(
                    "FixProgress {module} {fixed}/{total} bytes={bytes}"
                ));
                IpcAction::None
            }
            IpcCommand::FixEnd {
                fixed,
                failed,
                bytes,
            } => {
                self.record(format!(
                    "FixEnd fixed={fixed} failed={failed} bytes={bytes}"
                ));
                IpcAction::None
            }
            IpcCommand::DataState { key, value } => {
                self.inner
                    .data_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key.clone(), value.clone());
                self.record(format!("NC_DELMSG DataState {key}={value}"));
                IpcAction::None
            }
            IpcCommand::HealthChanged { level } => {
                self.inner.health_level.store(*level, Ordering::Relaxed);
                self.record(format!("PostMessage A13 HealthChanged level={level}"));
                IpcAction::None
            }
            IpcCommand::ShowMain { page } => {
                self.record(format!(
                    "ShowMain page={}",
                    page.as_deref().unwrap_or("Dashboard")
                ));
                IpcAction::None
            }
            IpcCommand::HideMain => {
                self.record("HideMain");
                IpcAction::None
            }
            IpcCommand::Exit => {
                self.record("IPC Exit requested");
                self.inner.stop.request_stop();
                IpcAction::Stop
            }
            IpcCommand::AutoClean { reason } => {
                self.inner
                    .auto_clean_requests
                    .fetch_add(1, Ordering::Relaxed);
                self.record(format!("SvcAutoClean requested: {reason}"));
                let hook = self
                    .inner
                    .auto_clean_hook
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(hook) = hook {
                    hook(reason);
                }
                IpcAction::None
            }
            IpcCommand::ShutdownAfterFix => {
                self.record("ShutdownAfterFix");
                IpcAction::None
            }
        }
    }
}

/// Write one length-prefixed message to a stream.
pub fn write_message<W: Write>(writer: &mut W, message: &IpcMessage) -> io::Result<()> {
    writer.write_all(&message.encode()?)?;
    writer.flush()
}

/// Atomically read one message from a stream using an incremental decoder.
/// `Ok(None)` means the stream reached EOF before a complete frame.
pub fn read_message<R: Read>(
    reader: &mut R,
    decoder: &mut FrameDecoder,
    buffer: &mut [u8],
) -> io::Result<Option<IpcMessage>> {
    loop {
        if let Some(body) = decoder.pop_frame() {
            return IpcMessage::decode(&body).map(Some);
        }
        let read = reader.read(buffer)?;
        if read == 0 {
            return Ok(None);
        }
        decoder.push(&buffer[..read]);
    }
}

/// In-memory, blocking, full-duplex stream pair used by tests.
///
/// Each endpoint owns an inbound and an outbound queue. Reads block until data
/// arrives or the peer is dropped; writes never block (the service frames are
/// small). No OS descriptors or privileges are required.
pub struct DuplexEnd {
    incoming: Arc<Channel>,
    outgoing: Arc<Channel>,
}

struct Channel {
    queue: Mutex<VecDeque<u8>>,
    changed: Condvar,
    writer_closed: AtomicBool,
    reader_closed: AtomicBool,
}

impl Channel {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            changed: Condvar::new(),
            writer_closed: AtomicBool::new(false),
            reader_closed: AtomicBool::new(false),
        }
    }
}

impl DuplexEnd {
    /// Another handle on the same queues. Used by the duplex event writer
    /// thread; both handles share the per-direction queue mutex, so whole
    /// frames are still written atomically.
    fn clone_handle(&self) -> Self {
        Self {
            incoming: self.incoming.clone(),
            outgoing: self.outgoing.clone(),
        }
    }

    fn read_impl(&self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut queue = self
            .incoming
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loop {
            if !queue.is_empty() {
                let count = queue.len().min(buffer.len());
                for slot in buffer.iter_mut().take(count) {
                    *slot = queue.pop_front().expect("queue length checked");
                }
                return Ok(count);
            }
            if self.incoming.writer_closed.load(Ordering::Acquire) {
                return Ok(0);
            }
            let (next, _) = self
                .incoming
                .changed
                .wait_timeout(queue, Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner());
            queue = next;
        }
    }

    fn write_impl(&self, buffer: &[u8]) -> io::Result<usize> {
        if self.outgoing.reader_closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "duplex peer dropped",
            ));
        }
        let mut queue = self
            .outgoing
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        queue.extend(buffer.iter().copied());
        self.outgoing.changed.notify_all();
        Ok(buffer.len())
    }
}

impl Read for DuplexEnd {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.read_impl(buffer)
    }
}

impl Read for &DuplexEnd {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        DuplexEnd::read_impl(self, buffer)
    }
}

impl Write for DuplexEnd {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.write_impl(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for &DuplexEnd {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        DuplexEnd::write_impl(self, buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for DuplexEnd {
    fn drop(&mut self) {
        self.outgoing.writer_closed.store(true, Ordering::Release);
        self.outgoing.changed.notify_all();
        self.incoming.reader_closed.store(true, Ordering::Release);
        self.incoming.changed.notify_all();
    }
}

/// Create a connected pair of in-memory duplex endpoints.
pub fn duplex() -> (DuplexEnd, DuplexEnd) {
    let a_to_b = Arc::new(Channel::new());
    let b_to_a = Arc::new(Channel::new());
    (
        DuplexEnd {
            incoming: b_to_a.clone(),
            outgoing: a_to_b.clone(),
        },
        DuplexEnd {
            incoming: a_to_b,
            outgoing: b_to_a,
        },
    )
}

/// Default Windows pipe name, kept here for callers that only import this
/// crate.
pub const DEFAULT_PIPE_NAME: &str = PIPE_NAME;

#[cfg(test)]
mod tests {
    use super::*;

    fn read_one(endpoint: &DuplexEnd) -> IpcMessage {
        let mut decoder = FrameDecoder::default();
        let mut buffer = [0u8; 1024];
        loop {
            if let Some(body) = decoder.pop_frame() {
                return IpcMessage::decode(&body).unwrap();
            }
            let read = endpoint.read_impl(&mut buffer).unwrap();
            assert!(read > 0, "duplex closed before reply");
            decoder.push(&buffer[..read]);
        }
    }

    #[test]
    fn ping_pong_round_trips_over_an_in_memory_duplex() {
        let (server_end, mut client_end) = duplex();
        let stop = StopHandle::new();
        let handler = ServiceIpcHandler::new(stop.clone());
        let server = IpcServer::with_handler(handler.clone());
        let worker = std::thread::spawn(move || server.serve_duplex(server_end).unwrap());

        write_message(&mut client_end, &IpcMessage::new(7, IpcCommand::Ping)).unwrap();
        let reply = read_one(&client_end);
        assert_eq!(reply.id, 7);
        assert_eq!(reply.version, PROTOCOL_VERSION);
        assert_eq!(
            reply.command,
            IpcCommand::Pong {
                version: PROTOCOL_VERSION
            }
        );
        assert!(!stop.is_stopped());

        write_message(&mut client_end, &IpcMessage::new(8, IpcCommand::Exit)).unwrap();
        drop(client_end);
        let stats = worker.join().unwrap();
        assert_eq!(stats.frames, 2);
        assert_eq!(stats.replies, 1);
        assert!(stats.stopped);
        assert!(stop.is_stopped());
    }

    #[test]
    fn service_commands_are_dispatched_and_recorded() {
        let (server_end, mut client_end) = duplex();
        let stop = StopHandle::new();
        let requests = Arc::new(AtomicU64::new(0));
        let hook_requests = requests.clone();
        let handler =
            ServiceIpcHandler::new(stop.clone()).with_auto_clean_hook(Arc::new(move |_reason| {
                hook_requests.fetch_add(1, Ordering::SeqCst);
            }));
        let server = IpcServer::with_handler(handler.clone());
        let worker = std::thread::spawn(move || server.serve_duplex(server_end).unwrap());

        write_message(
            &mut client_end,
            &IpcMessage::new(1, IpcCommand::HealthChanged { level: 91 }),
        )
        .unwrap();
        write_message(
            &mut client_end,
            &IpcMessage::new(
                2,
                IpcCommand::DataState {
                    key: "HealthLevel".into(),
                    value: "91".into(),
                },
            ),
        )
        .unwrap();
        write_message(
            &mut client_end,
            &IpcMessage::new(
                3,
                IpcCommand::AutoClean {
                    reason: "/SvcAutoClean".into(),
                },
            ),
        )
        .unwrap();
        write_message(&mut client_end, &IpcMessage::new(4, IpcCommand::Ping)).unwrap();
        assert_eq!(read_one(&client_end).id, 4);

        write_message(&mut client_end, &IpcMessage::new(5, IpcCommand::Exit)).unwrap();
        drop(client_end);
        worker.join().unwrap();

        assert_eq!(handler.health_level(), Some(91));
        assert_eq!(
            handler.data_state().get("HealthLevel").map(String::as_str),
            Some("91")
        );
        assert_eq!(handler.auto_clean_requests(), 1);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert!(handler.events().iter().any(|e| e.contains("SvcAutoClean")));
        assert!(stop.is_stopped());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_round_trip_and_exit() {
        use std::io::Write as _;
        use std::os::unix::net::UnixStream;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("asc-rs-ipc.sock");
        let stop = StopHandle::new();
        let handler = ServiceIpcHandler::new(stop.clone());
        let server = IpcServer::with_handler(handler);
        let worker = {
            let path = path.clone();
            let stop = stop.clone();
            std::thread::spawn(move || server.run_unix(&path, &stop))
        };

        let mut stream = None;
        for _ in 0..100 {
            if let Ok(connected) = UnixStream::connect(&path) {
                stream = Some(connected);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut stream = stream.expect("unix socket was not created");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        stream
            .write_all(&IpcMessage::new(11, IpcCommand::Ping).encode().unwrap())
            .unwrap();
        let mut decoder = FrameDecoder::default();
        let mut buffer = [0u8; 1024];
        let reply = read_message(&mut stream, &mut decoder, &mut buffer)
            .unwrap()
            .unwrap();
        assert_eq!(
            reply.command,
            IpcCommand::Pong {
                version: PROTOCOL_VERSION
            }
        );

        stream
            .write_all(&IpcMessage::new(12, IpcCommand::Exit).encode().unwrap())
            .unwrap();
        let result = worker.join().unwrap();
        assert!(result.is_ok());
        assert!(stop.is_stopped());
        assert!(!path.exists(), "socket file must be cleaned up");
    }

    #[test]
    fn broadcast_bus_delivers_only_to_live_subscribers() {
        let bus = BroadcastBus::new();
        let events = bus.subscribe();
        assert_eq!(bus.subscriber_count(), 1);
        assert_eq!(bus.broadcast(IpcCommand::HealthChanged { level: 70 }), 1);
        let message = events
            .recv_timeout(Duration::from_secs(1))
            .expect("broadcast was queued");
        assert_eq!(message.command, IpcCommand::HealthChanged { level: 70 });

        drop(events);
        assert_eq!(bus.broadcast(IpcCommand::HealthChanged { level: 71 }), 0);
        assert_eq!(bus.subscriber_count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn health_changed_is_broadcast_to_connected_ipc_clients() {
        use std::io::Write as _;
        use std::os::unix::net::UnixStream;
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("asc-rs-ipc.sock");
        let stop = StopHandle::new();
        let bus = BroadcastBus::new();
        let handler = ServiceIpcHandler::new(stop.clone()).with_broadcast(bus.clone());
        let server = IpcServer::with_bus(Arc::new(handler.clone()), bus.clone());
        let worker = {
            let path = path.clone();
            let stop = stop.clone();
            std::thread::spawn(move || server.run_unix(&path, &stop))
        };

        let mut stream = None;
        for _ in 0..100 {
            if let Ok(connected) = UnixStream::connect(&path) {
                stream = Some(connected);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut stream = stream.expect("unix socket was not created");
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while bus.subscriber_count() == 0 {
            assert!(
                Instant::now() < deadline,
                "connection never subscribed to the broadcast bus"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        // A service-observed health sample (not a client request) must reach
        // the connected reader as an unsolicited HealthChanged frame.
        assert_eq!(handler.publish_health(73), 1);

        let mut decoder = FrameDecoder::default();
        let mut buffer = [0u8; 1024];
        let message = loop {
            match read_message(&mut stream, &mut decoder, &mut buffer) {
                Ok(Some(message)) => break message,
                Ok(None) => panic!("connection closed before HealthChanged"),
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    assert!(Instant::now() < deadline, "HealthChanged was not broadcast");
                }
                Err(e) => panic!("read failed: {e}"),
            }
        };
        assert_eq!(message.command, IpcCommand::HealthChanged { level: 73 });
        assert_eq!(handler.health_level(), Some(73));

        stream
            .write_all(&IpcMessage::new(99, IpcCommand::Exit).encode().unwrap())
            .unwrap();
        let result = worker.join().unwrap();
        assert!(result.is_ok());
        assert!(stop.is_stopped());
    }

    #[test]
    fn duplex_broadcast_reaches_an_idle_client() {
        let (server_end, client_end) = duplex();
        let stop = StopHandle::new();
        let bus = BroadcastBus::new();
        let handler = ServiceIpcHandler::new(stop).with_broadcast(bus.clone());
        let server = IpcServer::with_bus(Arc::new(handler), bus.clone());
        let worker = std::thread::spawn(move || server.serve_duplex(server_end).unwrap());

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while bus.subscriber_count() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "duplex connection never subscribed"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        assert_eq!(bus.broadcast(IpcCommand::HealthChanged { level: 64 }), 1);
        // No request was sent: the event must arrive from the writer thread.
        let message = read_one(&client_end);
        assert_eq!(message.command, IpcCommand::HealthChanged { level: 64 });

        drop(client_end);
        worker.join().unwrap();
    }

    #[test]
    fn frame_stream_handles_a_client_that_disconnects_after_one_frame() {
        let (server_end, client_end) = duplex();
        let stop = StopHandle::new();
        let handler = ServiceIpcHandler::new(stop);
        let server = IpcServer::with_handler(handler);
        let worker = std::thread::spawn(move || server.serve_duplex(server_end).unwrap());

        write_message(&mut &client_end, &IpcMessage::new(21, IpcCommand::Ping)).unwrap();
        let reply = read_one(&client_end);
        assert_eq!(
            reply.command,
            IpcCommand::Pong {
                version: PROTOCOL_VERSION
            }
        );
        drop(client_end);

        let stats = worker.join().unwrap();
        assert_eq!(stats.frames, 1);
        assert_eq!(stats.replies, 1);
        assert!(!stats.stopped);
    }

    #[cfg(unix)]
    #[test]
    fn unix_peer_credentials_authorize_same_uid_and_reject_unauthorized_privileged_cmds() {
        use std::os::unix::net::UnixStream;

        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(unix_peer_uid(&a), Some(unix_current_euid()));
        assert!(peer_is_authorized(&a));

        let stop = StopHandle::new();
        let handler = ServiceIpcHandler::new(stop.clone());
        let server = IpcServer::with_handler(handler.clone());
        let mut decoder = FrameDecoder::default();
        decoder.push(&IpcMessage::new(1, IpcCommand::Exit).encode().unwrap());
        decoder.push(
            &IpcMessage::new(
                2,
                IpcCommand::FixStart {
                    modules: vec!["wmJunkFilesClean".into()],
                    item_ids: vec!["id-1".into()],
                },
            )
            .encode()
            .unwrap(),
        );
        decoder.push(
            &IpcMessage::new(
                3,
                IpcCommand::AutoClean {
                    reason: "unauth".into(),
                },
            )
            .encode()
            .unwrap(),
        );
        decoder.push(
            &IpcMessage::new(
                4,
                IpcCommand::ScanStart {
                    modules: vec!["wmJunkFilesClean".into()],
                    deep: false,
                },
            )
            .encode()
            .unwrap(),
        );
        decoder.push(
            &IpcMessage::new(
                5,
                IpcCommand::DataState {
                    key: "k".into(),
                    value: "v".into(),
                },
            )
            .encode()
            .unwrap(),
        );
        let mut out = Vec::new();
        let mut stats = ServeStats::default();
        let stopped = server
            .process_frames_with_auth(&mut decoder, &mut out, &mut stats, false)
            .unwrap();
        assert!(!stopped);
        assert!(!stop.is_stopped());
        assert_eq!(handler.auto_clean_requests(), 0);
        assert!(handler.data_state().is_empty());
        assert!(handler.events().is_empty());
        assert!(out.is_empty());
    }

    #[test]
    fn scan_start_runs_aegis_app_and_broadcasts_health() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::maintenance::simulated_paths(dir.path());
        std::fs::create_dir_all(&paths.temp_dir).unwrap();
        std::fs::write(paths.temp_dir.join("ipc-scan.tmp"), vec![b'z'; 512]).unwrap();

        let (server_end, mut client_end) = duplex();
        let stop = StopHandle::new();
        let bus = BroadcastBus::new();
        let events = bus.subscribe();
        let handler = ServiceIpcHandler::new(stop)
            .with_broadcast(bus.clone())
            .with_paths(paths);
        let server = IpcServer::with_bus(Arc::new(handler), bus);
        let worker = std::thread::spawn(move || server.serve_duplex(server_end).unwrap());

        write_message(
            &mut client_end,
            &IpcMessage::new(
                42,
                IpcCommand::ScanStart {
                    modules: vec!["wmJunkFilesClean".into()],
                    deep: false,
                },
            ),
        )
        .unwrap();

        let mut decoder = FrameDecoder::default();
        let mut buffer = [0u8; 2048];
        let reply = loop {
            let msg = read_message(&mut &client_end, &mut decoder, &mut buffer)
                .unwrap()
                .expect("duplex closed before ScanEnd");
            if msg.id == 42 {
                break msg;
            }
        };
        match reply.command {
            IpcCommand::ScanEnd { problems, bytes } => {
                assert!(problems >= 1, "expected junk finding");
                assert!(bytes >= 512, "expected >= 512 bytes, got {bytes}");
            }
            other => panic!("expected ScanEnd, got {other:?}"),
        }

        let health_evt = events
            .recv_timeout(Duration::from_secs(2))
            .expect("HealthChanged broadcast");
        assert!(matches!(
            health_evt.command,
            IpcCommand::HealthChanged { .. }
        ));

        drop(client_end);
        worker.join().unwrap();
    }

    #[test]
    fn scan_start_with_only_unknown_modules_returns_empty_scan_end() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::maintenance::simulated_paths(dir.path());
        std::fs::create_dir_all(&paths.temp_dir).unwrap();
        std::fs::write(paths.temp_dir.join("should-not-scan.tmp"), vec![b'x'; 256]).unwrap();

        let handler = ServiceIpcHandler::new(StopHandle::new()).with_paths(paths);
        let action = handler.on_message(&IpcCommand::ScanStart {
            modules: vec!["wmDoesNotExist".into()],
            deep: false,
        });
        assert_eq!(
            action,
            IpcAction::Reply(IpcCommand::ScanEnd {
                problems: 0,
                bytes: 0,
            })
        );
    }
}
