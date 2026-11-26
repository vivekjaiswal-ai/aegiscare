use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::paths::AppPaths;

/// Named pipe used by the service, tray, monitor and main UI.
pub const SERVICE_NAME: &str = "AegisCareService";
pub const UNIX_SERVICE_NAME: &str = "aegiscare";
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\AegisCare";
pub const PIPE_NAME: &str = DEFAULT_PIPE_NAME;
pub const UNIX_SOCKET_NAME: &str = "asc-rs-ipc.sock";
pub const PROTOCOL_VERSION: u16 = 1;

/// Canonical local IPC socket path shared by `AegisService`, `AegisTray`,
/// `aegis-gui`, and `aegis` CLI.
///
/// In native mode on Unix, this prefers `$XDG_RUNTIME_DIR/aegiscare/ipc.sock`
/// (avoiding `/tmp` `PrivateTmp` isolation) and falls back to
/// `paths.local_low_dir/ipc.sock`. In simulation mode (`!paths.is_native()`), it
/// uses `paths.data_dir/asc-rs-ipc.sock` so isolated test runs stay hermetic.
pub fn default_ipc_socket(paths: &AppPaths) -> PathBuf {
    if !paths.is_native() {
        return paths.data_dir.join(UNIX_SOCKET_NAME);
    }
    #[cfg(unix)]
    {
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            let runtime_path = PathBuf::from(runtime_dir);
            if runtime_path.is_absolute() {
                return runtime_path.join(UNIX_SERVICE_NAME).join("ipc.sock");
            }
        }
    }
    paths.local_low_dir.join("ipc.sock")
}

/// Commands observed in the product's logs and strings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcCommand {
    /// `Work SubCmd: 10` — start a scan module.
    ScanStart {
        modules: Vec<String>,
        deep: bool,
    },
    /// `Work SubCmd: 13` — scan finished.
    ScanEnd {
        problems: u64,
        bytes: u64,
    },
    /// `Work SubCmd: 12` — item results requested by the UI.
    ScanItems {
        module: String,
        offset: u64,
        limit: u64,
    },
    /// `Work SubCmd: 14` — fix selected results.
    FixStart {
        modules: Vec<String>,
        item_ids: Vec<String>,
    },
    FixProgress {
        module: String,
        fixed: u64,
        total: u64,
        bytes: u64,
    },
    FixEnd {
        fixed: u64,
        failed: u64,
        bytes: u64,
    },
    /// `NC_DELMSG=3/4` — data-state callback used by the dashboard.
    DataState {
        key: String,
        value: String,
    },
    /// `PostMessage A13` — refresh the health ring.
    HealthChanged {
        level: u8,
    },
    ShowMain {
        page: Option<String>,
    },
    HideMain,
    Exit,
    Ping,
    Pong {
        version: u16,
    },
    /// Service-side scheduled maintenance (`/SvcAutoClean`).
    AutoClean {
        reason: String,
    },
    ShutdownAfterFix,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcMessage {
    pub version: u16,
    pub id: u64,
    pub command: IpcCommand,
}

impl IpcMessage {
    pub fn new(id: u64, command: IpcCommand) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            command,
        }
    }

    pub fn encode(&self) -> std::io::Result<Vec<u8>> {
        let body = serde_json::to_vec(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut out = Vec::with_capacity(body.len() + 4);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode(body: &[u8]) -> std::io::Result<Self> {
        serde_json::from_slice(body)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

/// Encode several messages into one buffer (used by tests and batch imports).
pub fn encode_batch(messages: &[IpcMessage]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for message in messages {
        out.extend_from_slice(&message.encode()?);
    }
    Ok(out)
}

/// Incrementally split a stream into length-prefixed message bodies.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    pub fn next_frame(&mut self) -> Option<&[u8]> {
        if self.buffer.len() < 4 {
            return None;
        }
        let len = u32::from_le_bytes(self.buffer[..4].try_into().ok()?) as usize;
        if len > 16 * 1024 * 1024 {
            // Corrupt or hostile frame; drop the buffer.
            self.buffer.clear();
            return None;
        }
        if self.buffer.len() < 4 + len {
            return None;
        }
        let body = &self.buffer[4..4 + len];
        // Cannot return a slice and mutate; callers use `pop_frame` instead.
        let _ = body;
        None
    }

    pub fn pop_frame(&mut self) -> Option<Vec<u8>> {
        if self.buffer.len() < 4 {
            return None;
        }
        let len = u32::from_le_bytes(self.buffer[..4].try_into().ok()?) as usize;
        if len > 16 * 1024 * 1024 {
            self.buffer.clear();
            return None;
        }
        if self.buffer.len() < 4 + len {
            return None;
        }
        let body = self.buffer[4..4 + len].to_vec();
        self.buffer.drain(..4 + len);
        Some(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_frames() {
        let msg = IpcMessage::new(
            7,
            IpcCommand::ScanStart {
                modules: vec!["wmJunkFilesClean".into()],
                deep: true,
            },
        );
        let bytes = msg.encode().unwrap();
        let mut decoder = FrameDecoder::default();
        decoder.push(&bytes[..2]);
        assert!(decoder.pop_frame().is_none());
        decoder.push(&bytes[2..]);
        let body = decoder.pop_frame().unwrap();
        let back = IpcMessage::decode(&body).unwrap();
        assert_eq!(back.id, 7);
        assert_eq!(back.command, msg.command);
    }
}
