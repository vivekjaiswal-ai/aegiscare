//! Length-prefixed JSON IPC client for the service/main UI.
//!
//! Frames are produced by [`asc_core::ipc::IpcMessage::encode`] (4-byte
//! little-endian body length followed by JSON).  The tray is a best-effort
//! client: when the service or the main UI is not running, commands are
//! dropped, and reconnection is retried with capped exponential backoff.

use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use asc_core::ipc::{FrameDecoder, IpcCommand, IpcMessage, PROTOCOL_VERSION};
use asc_core::{AppPaths, AscError, Result};

/// Capped exponential retry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    pub initial: Duration,
    pub max: Duration,
    pub factor: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(250),
            max: Duration::from_secs(30),
            factor: 2,
        }
    }
}

impl BackoffPolicy {
    /// Delay before retry number `attempt` (1-based).  Attempt 0 means "try
    /// now" and returns zero.
    pub fn delay(&self, attempt: u32) -> Duration {
        if attempt == 0 {
            return Duration::ZERO;
        }
        let exponent = attempt.saturating_sub(1).min(16);
        let factor = self.factor.max(1).saturating_pow(exponent);
        self.initial.saturating_mul(factor).min(self.max)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    NamedPipe,
    UnixSocket,
}

/// Where the IPC endpoint lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcEndpoint {
    path: PathBuf,
    transport: Transport,
}

impl IpcEndpoint {
    pub fn named_pipe(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            transport: Transport::NamedPipe,
        }
    }

    pub fn unix_socket(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            transport: Transport::UnixSocket,
        }
    }

    /// Resolve the endpoint used by the service and UI.
    ///
    /// Windows uses the named pipe from `asc_core::ipc`; Unix uses
    /// `asc-rs-ipc.sock` under the simulated temp directory.  `ASC_IPC_PIPE`
    /// / `ASC_IPC_SOCKET` override the location for tests and portable
    /// installs.
    pub fn for_paths(paths: &AppPaths) -> Self {
        #[cfg(windows)]
        {
            if let Some(path) = std::env::var_os("ASC_IPC_PIPE") {
                return Self::named_pipe(path);
            }
            let _ = paths;
            Self::named_pipe(asc_core::ipc::PIPE_NAME)
        }
        #[cfg(unix)]
        {
            if let Some(path) = std::env::var_os("ASC_IPC_SOCKET") {
                return Self::unix_socket(path);
            }
            Self::unix_socket(asc_core::ipc::default_ipc_socket(paths))
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = paths;
            Self::unix_socket(asc_core::ipc::UNIX_SOCKET_NAME)
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn transport_name(&self) -> &'static str {
        match self.transport {
            Transport::NamedPipe => "named-pipe",
            Transport::UnixSocket => "unix-socket",
        }
    }
}

trait ReadWrite: Read + Write {
    /// Bytes ready to read without blocking, when the transport can tell us.
    /// Unix sockets use a short read timeout instead.
    fn bytes_available(&self) -> io::Result<Option<usize>> {
        Ok(None)
    }
}

#[cfg(unix)]
impl ReadWrite for std::os::unix::net::UnixStream {}

#[cfg(windows)]
struct PipeFile(std::fs::File);

#[cfg(windows)]
impl Read for PipeFile {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

#[cfg(windows)]
impl Write for PipeFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(windows)]
impl ReadWrite for PipeFile {
    fn bytes_available(&self) -> io::Result<Option<usize>> {
        use std::os::windows::io::AsRawHandle;

        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Pipes::PeekNamedPipe;

        let mut available = 0u32;
        unsafe {
            PeekNamedPipe(
                HANDLE(self.0.as_raw_handle() as _),
                None,
                0,
                None,
                Some(&mut available),
                None,
            )
        }
        .map_err(|_| io::Error::last_os_error())?;
        Ok(Some(available as usize))
    }
}

struct Connection {
    stream: Box<dyn ReadWrite + Send>,
    decoder: FrameDecoder,
}

/// Best-effort IPC client with reconnect/backoff.
pub struct IpcClient {
    endpoint: IpcEndpoint,
    policy: BackoffPolicy,
    connection: Option<Connection>,
    failed_attempts: u32,
    next_retry_at: Option<Instant>,
    next_id: u64,
    last_error: Option<String>,
}

impl fmt::Debug for IpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcClient")
            .field("endpoint", &self.endpoint)
            .field("connected", &self.connection.is_some())
            .field("failed_attempts", &self.failed_attempts)
            .field("next_retry_at", &self.next_retry_at)
            .finish_non_exhaustive()
    }
}

impl IpcClient {
    pub fn new(endpoint: IpcEndpoint) -> Self {
        Self {
            endpoint,
            policy: BackoffPolicy::default(),
            connection: None,
            failed_attempts: 0,
            next_retry_at: None,
            next_id: 1,
            last_error: None,
        }
    }

    pub fn from_paths(paths: &AppPaths) -> Self {
        Self::new(IpcEndpoint::for_paths(paths))
    }

    pub fn with_policy(mut self, policy: BackoffPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    pub fn policy(&self) -> BackoffPolicy {
        self.policy
    }

    pub fn is_connected(&self) -> bool {
        self.connection.is_some()
    }

    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    pub fn next_retry_at(&self) -> Option<Instant> {
        self.next_retry_at
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Encode a command exactly as it goes on the wire (used by tests and by
    /// callers that need to batch frames).
    pub fn encode_frame(id: u64, command: &IpcCommand) -> Result<Vec<u8>> {
        IpcMessage::new(id, command.clone())
            .encode()
            .map_err(AscError::from)
    }

    /// Open one connection, bypassing the backoff gate.
    pub fn connect(&mut self) -> Result<()> {
        match open_endpoint(&self.endpoint) {
            Ok(stream) => {
                self.connection = Some(Connection {
                    stream,
                    decoder: FrameDecoder::default(),
                });
                self.failed_attempts = 0;
                self.next_retry_at = None;
                self.last_error = None;
                Ok(())
            }
            Err(error) => {
                self.last_error = Some(format!(
                    "connect {} {}: {error}",
                    self.endpoint.transport_name(),
                    self.endpoint.path.display()
                ));
                self.record_failure();
                Err(AscError::Ipc(
                    self.last_error
                        .clone()
                        .unwrap_or_else(|| "connect failed".into()),
                ))
            }
        }
    }

    /// Blocking retry helper used by one-shot callers.  The tray itself never
    /// blocks its event loop; it relies on [`IpcClient::send`] and
    /// [`IpcClient::tick`].
    pub fn connect_with_retry(&mut self, attempts: u32) -> Result<()> {
        let attempts = attempts.max(1);
        let mut last = None;
        for attempt in 0..attempts {
            if attempt > 0 {
                std::thread::sleep(self.policy.delay(attempt));
            }
            match self.connect() {
                Ok(()) => return Ok(()),
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| AscError::Ipc("no connection attempts".into())))
    }

    /// Connect if the backoff window has elapsed.  Returns the connection
    /// state without surfacing the error to the caller.
    pub fn ensure_connected(&mut self) -> bool {
        if self.connection.is_some() {
            return true;
        }
        if let Some(at) = self.next_retry_at {
            if Instant::now() < at {
                return false;
            }
        }
        self.connect().is_ok()
    }

    /// Send a command.  Returns `Ok(true)` when the frame was written,
    /// `Ok(false)` when the peer is unavailable (the command is not queued).
    pub fn send(&mut self, command: IpcCommand) -> Result<bool> {
        let bytes = Self::encode_frame(self.next_id, &command)?;
        if !self.ensure_connected() {
            return Ok(false);
        }
        let Some(connection) = self.connection.as_mut() else {
            return Ok(false);
        };
        match connection
            .stream
            .write_all(&bytes)
            .and_then(|_| connection.stream.flush())
        {
            Ok(()) => {
                self.next_id = self.next_id.wrapping_add(1).max(1);
                Ok(true)
            }
            Err(error) => {
                self.last_error = Some(format!("write IPC frame: {error}"));
                self.connection = None;
                self.record_failure();
                Ok(false)
            }
        }
    }

    pub fn send_show_main(&mut self, page: Option<String>) -> Result<bool> {
        self.send(IpcCommand::ShowMain { page })
    }

    pub fn send_exit(&mut self) -> Result<bool> {
        self.send(IpcCommand::Exit)
    }

    pub fn send_ping(&mut self) -> Result<bool> {
        self.send(IpcCommand::Ping)
    }

    /// Drain all complete frames currently readable.  The underlying socket
    /// has a short read timeout so this does not block the event loop.
    pub fn poll(&mut self) -> Result<Vec<IpcMessage>> {
        let Some(mut connection) = self.connection.take() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut buffer = [0u8; 8192];
        let mut keep = true;
        loop {
            // Named pipes block on `ReadFile`; only read when the kernel says
            // at least one byte is waiting.  Unix sockets report `None` and
            // rely on their short read timeout.
            match connection.stream.bytes_available() {
                Ok(Some(0)) => break,
                Ok(_) => {}
                Err(error) => {
                    keep = false;
                    self.last_error = Some(format!("peek IPC pipe: {error}"));
                    break;
                }
            }
            match connection.stream.read(&mut buffer) {
                Ok(0) => {
                    keep = false;
                    self.last_error = Some("IPC peer closed the connection".into());
                    break;
                }
                Ok(read) => {
                    connection.decoder.push(&buffer[..read]);
                    while let Some(body) = connection.decoder.pop_frame() {
                        match IpcMessage::decode(&body) {
                            Ok(message) => out.push(message),
                            Err(error) => {
                                self.last_error = Some(format!("decode IPC frame: {error}"));
                            }
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(error) => {
                    keep = false;
                    self.last_error = Some(format!("read IPC frame: {error}"));
                    break;
                }
            }
        }
        if keep {
            self.connection = Some(connection);
        } else {
            self.record_failure();
        }
        Ok(out)
    }

    /// Send one command and wait for a response frame.  Used for `Ping` and
    /// health checks; the tray uses [`IpcClient::poll`] for unsolicited UI
    /// events.
    pub fn request(
        &mut self,
        command: IpcCommand,
        timeout: Duration,
    ) -> Result<Option<IpcMessage>> {
        if !self.send(command)? {
            return Ok(None);
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            for message in self.poll()? {
                if message.version == PROTOCOL_VERSION {
                    return Ok(Some(message));
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(None)
    }

    pub fn ping(&mut self) -> Result<Option<IpcMessage>> {
        self.request(IpcCommand::Ping, Duration::from_millis(250))
    }

    pub fn disconnect(&mut self) {
        self.connection = None;
    }

    fn record_failure(&mut self) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        let delay = self.policy.delay(self.failed_attempts);
        self.next_retry_at = Instant::now().checked_add(delay);
    }
}

#[cfg(unix)]
fn open_endpoint(endpoint: &IpcEndpoint) -> io::Result<Box<dyn ReadWrite + Send>> {
    use std::os::unix::net::UnixStream;

    match endpoint.transport {
        Transport::UnixSocket => {
            let stream = UnixStream::connect(&endpoint.path)?;
            stream.set_read_timeout(Some(Duration::from_millis(100)))?;
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            Ok(Box::new(stream))
        }
        Transport::NamedPipe => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "named pipes are only available on Windows",
        )),
    }
}

#[cfg(windows)]
fn open_endpoint(endpoint: &IpcEndpoint) -> io::Result<Box<dyn ReadWrite + Send>> {
    use std::fs::OpenOptions;

    match endpoint.transport {
        Transport::NamedPipe => {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&endpoint.path)?;
            Ok(Box::new(PipeFile(file)))
        }
        Transport::UnixSocket => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix sockets are not available on Windows",
        )),
    }
}

#[cfg(not(any(unix, windows)))]
fn open_endpoint(_endpoint: &IpcEndpoint) -> io::Result<Box<dyn ReadWrite + Send>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IPC is not implemented on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_length_prefixed_json_frame() {
        let frame = IpcClient::encode_frame(
            9,
            &IpcCommand::ShowMain {
                page: Some("scan".into()),
            },
        )
        .unwrap();
        assert!(frame.len() > 4);
        let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4);
        let message = IpcMessage::decode(&frame[4..]).unwrap();
        assert_eq!(message.version, PROTOCOL_VERSION);
        assert_eq!(message.id, 9);
        assert_eq!(
            message.command,
            IpcCommand::ShowMain {
                page: Some("scan".into())
            }
        );
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        let policy = BackoffPolicy {
            initial: Duration::from_millis(100),
            max: Duration::from_millis(700),
            factor: 2,
        };
        assert_eq!(policy.delay(0), Duration::ZERO);
        assert_eq!(policy.delay(1), Duration::from_millis(100));
        assert_eq!(policy.delay(2), Duration::from_millis(200));
        assert_eq!(policy.delay(3), Duration::from_millis(400));
        assert_eq!(policy.delay(4), Duration::from_millis(700));
        assert_eq!(policy.delay(12), Duration::from_millis(700));
    }

    #[test]
    fn missing_endpoint_is_reported_without_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = IpcEndpoint::unix_socket(dir.path().join("absent.sock"));
        let mut client = IpcClient::new(endpoint).with_policy(BackoffPolicy {
            initial: Duration::from_millis(5),
            max: Duration::from_millis(20),
            factor: 2,
        });
        assert!(!client.ensure_connected());
        assert!(!client.is_connected());
        assert!(client.failed_attempts() >= 1);
        assert!(client.last_error().is_some());
        // A second immediate attempt is gated by the backoff window.
        assert!(!client.ensure_connected());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_round_trip_and_poll() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("asc-test.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut decoder = FrameDecoder::default();
            let mut buffer = [0u8; 1024];
            let received = loop {
                let read = stream.read(&mut buffer).unwrap();
                decoder.push(&buffer[..read]);
                if let Some(body) = decoder.pop_frame() {
                    break IpcMessage::decode(&body).unwrap();
                }
            };
            assert_eq!(received.command, IpcCommand::Ping);
            let reply = IpcMessage::new(
                received.id,
                IpcCommand::Pong {
                    version: PROTOCOL_VERSION,
                },
            )
            .encode()
            .unwrap();
            stream.write_all(&reply).unwrap();
            stream.flush().unwrap();
            received
        });

        let mut client = IpcClient::new(IpcEndpoint::unix_socket(&path));
        assert!(client.send_ping().unwrap());
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut responses = Vec::new();
        while Instant::now() < deadline && responses.is_empty() {
            responses.extend(client.poll().unwrap());
            if responses.is_empty() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let received = server.join().unwrap();
        assert_eq!(received.command, IpcCommand::Ping);
        assert_eq!(responses.len(), 1);
        assert_eq!(
            responses[0].command,
            IpcCommand::Pong {
                version: PROTOCOL_VERSION
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn endpoint_for_paths_uses_canonical_default_ipc_socket() {
        if std::env::var_os("ASC_IPC_SOCKET").is_some() {
            return;
        }
        let paths = AppPaths::discover();
        let endpoint = IpcEndpoint::for_paths(&paths);
        assert_eq!(endpoint.path(), asc_core::ipc::default_ipc_socket(&paths));
    }
}
