//! Windows named-pipe transport for the IPC server.
//!
//! The pipe name is `\\.\pipe\AdvancedSystemCare20` (`asc_core::ipc::PIPE_NAME`).
//! Each accepted connection is a byte-mode duplex instance so
//! [`crate::ipc::IpcServer::serve_stream`] can speak the same 4-byte
//! length-prefixed JSON framing used on Unix.

use std::fs::File;
use std::os::windows::io::{FromRawHandle, RawHandle};

use asc_core::{AscError, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED};
use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows::Win32::System::Pipes::NAMED_PIPE_MODE;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::control::StopHandle;
use crate::ipc::IpcServer;

pub fn run(server: &IpcServer, pipe_name: &str, stop: &StopHandle) -> Result<()> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    // PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT are all zero-valued flags.
    let mode = NAMED_PIPE_MODE(PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0);

    while !stop.is_stopped() {
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                mode,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                None,
            )
        };
        if handle.is_invalid() {
            return Err(last_error("CreateNamedPipeW"));
        }

        match unsafe { ConnectNamedPipe(handle, None) } {
            Ok(()) => {}
            Err(error) if is_pipe_connected(&error) => {}
            Err(error) => {
                let _ = unsafe { CloseHandle(handle) };
                return Err(AscError::Other(format!(
                    "ConnectNamedPipe({pipe_name}) failed: {error}"
                )));
            }
        }

        let file = unsafe { File::from_raw_handle(handle.0 as RawHandle) };
        if stop.is_stopped() {
            break;
        }
        let reader = file.try_clone().map_err(|e| AscError::io(pipe_name, e))?;
        let events = server.subscribe();
        server
            .serve_stream_subscribed(reader, file, events)
            .map_err(|e| AscError::io(pipe_name, e))?;
    }
    Ok(())
}

fn is_pipe_connected(error: &windows::core::Error) -> bool {
    // Win32 errors are surfaced as HRESULTs whose low 16 bits are the Win32
    // error code (ERROR_PIPE_CONNECTED == 535).
    (error.code().0 as u32 & 0xffff) == ERROR_PIPE_CONNECTED.0
}

fn last_error(what: &str) -> AscError {
    AscError::Other(format!(
        "{what} failed: {}",
        std::io::Error::last_os_error()
    ))
}
