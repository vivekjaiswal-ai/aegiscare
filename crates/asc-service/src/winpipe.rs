//! Windows named-pipe transport for the IPC server.
//!
//! The pipe name is `\\.\pipe\AegisCare` (`asc_core::ipc::PIPE_NAME`).
//! Each accepted connection is a byte-mode duplex instance with an explicit
//! DACL (LocalSystem, `BUILTIN\Administrators`, and the current user SID) and
//! `PIPE_REJECT_REMOTE_CLIENTS`, handled on a dedicated worker thread so
//! [`crate::ipc::IpcServer::serve_stream_subscribed`] can serve multiple
//! concurrent local clients using the same 4-byte length-prefixed JSON framing
//! used on Unix.

use std::fs::File;
use std::mem::size_of;
use std::os::windows::io::{FromRawHandle, RawHandle};

use asc_core::{AscError, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, HANDLE};
use windows::Win32::Security::{
    AddAccessAllowedAce, AllocateAndInitializeSid, FreeSid, GetLengthSid, GetTokenInformation,
    InitializeAcl, InitializeSecurityDescriptor, SetSecurityDescriptorDacl, TokenUser,
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SECURITY_NT_AUTHORITY, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_READ, FILE_GENERIC_WRITE, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, NAMED_PIPE_MODE, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::SystemServices::{
    DOMAIN_ALIAS_RID_ADMINS, SECURITY_BUILTIN_DOMAIN_RID, SECURITY_DESCRIPTOR_REVISION,
    SECURITY_LOCAL_SYSTEM_RID,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::control::StopHandle;
use crate::ipc::IpcServer;

struct SidGuard(PSID);

impl Drop for SidGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = FreeSid(self.0);
            }
        }
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct PipeSecurity {
    _sd: Box<SECURITY_DESCRIPTOR>,
    _acl_buf: Vec<u32>,
    sa: SECURITY_ATTRIBUTES,
}

impl PipeSecurity {
    fn build() -> Result<Self> {
        let mut raw_system_sid = PSID::default();
        unsafe {
            AllocateAndInitializeSid(
                &SECURITY_NT_AUTHORITY,
                1,
                SECURITY_LOCAL_SYSTEM_RID as u32,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut raw_system_sid,
            )
            .map_err(|e| AscError::Other(format!("AllocateAndInitializeSid(SYSTEM): {e}")))?;
        }
        let system_sid = SidGuard(raw_system_sid);

        let mut raw_admins_sid = PSID::default();
        unsafe {
            AllocateAndInitializeSid(
                &SECURITY_NT_AUTHORITY,
                2,
                SECURITY_BUILTIN_DOMAIN_RID as u32,
                DOMAIN_ALIAS_RID_ADMINS as u32,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut raw_admins_sid,
            )
            .map_err(|e| AscError::Other(format!("AllocateAndInitializeSid(Admins): {e}")))?;
        }
        let admins_sid = SidGuard(raw_admins_sid);

        let mut token_handle = HANDLE::default();
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle)
                .map_err(|e| AscError::Other(format!("OpenProcessToken: {e}")))?;
        }
        let _token_guard = HandleGuard(token_handle);

        let mut needed = 0u32;
        let _ = unsafe { GetTokenInformation(token_handle, TokenUser, None, 0, &mut needed) };
        if needed == 0 {
            return Err(last_error("GetTokenInformation(size)"));
        }
        let mut token_buf = vec![0u8; needed as usize];
        unsafe {
            GetTokenInformation(
                token_handle,
                TokenUser,
                Some(token_buf.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
            .map_err(|e| AscError::Other(format!("GetTokenInformation(TokenUser): {e}")))?;
        }
        let token_user = unsafe { &*(token_buf.as_ptr().cast::<TOKEN_USER>()) };
        let user_sid = token_user.User.Sid;

        let ace_overhead = size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>();
        let acl_bytes = unsafe {
            size_of::<ACL>()
                + 3 * ace_overhead
                + GetLengthSid(system_sid.0) as usize
                + GetLengthSid(admins_sid.0) as usize
                + GetLengthSid(user_sid) as usize
        };
        let aligned_bytes = (acl_bytes + 3) & !3;
        let mut acl_buf = vec![0u32; aligned_bytes / 4];
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

        unsafe {
            InitializeAcl(acl_ptr, aligned_bytes as u32, ACL_REVISION)
                .map_err(|e| AscError::Other(format!("InitializeAcl: {e}")))?;
            AddAccessAllowedAce(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS.0, system_sid.0)
                .map_err(|e| AscError::Other(format!("AddAccessAllowedAce(SYSTEM): {e}")))?;
            AddAccessAllowedAce(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS.0, admins_sid.0)
                .map_err(|e| AscError::Other(format!("AddAccessAllowedAce(Admins): {e}")))?;
            AddAccessAllowedAce(
                acl_ptr,
                ACL_REVISION,
                FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                user_sid,
            )
            .map_err(|e| AscError::Other(format!("AddAccessAllowedAce(User): {e}")))?;
        }

        let mut sd = Box::new(SECURITY_DESCRIPTOR::default());
        let p_sd = windows::Win32::Security::PSECURITY_DESCRIPTOR(
            (&mut *sd as *mut SECURITY_DESCRIPTOR).cast(),
        );
        unsafe {
            InitializeSecurityDescriptor(p_sd, SECURITY_DESCRIPTOR_REVISION)
                .map_err(|e| AscError::Other(format!("InitializeSecurityDescriptor: {e}")))?;
            SetSecurityDescriptorDacl(p_sd, true, Some(acl_ptr.cast_const()), false)
                .map_err(|e| AscError::Other(format!("SetSecurityDescriptorDacl: {e}")))?;
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: p_sd.0,
            bInheritHandle: false.into(),
        };

        Ok(Self {
            _sd: sd,
            _acl_buf: acl_buf,
            sa,
        })
    }
}

pub fn run(server: &IpcServer, pipe_name: &str, stop: &StopHandle) -> Result<()> {
    let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mode = NAMED_PIPE_MODE(
        PIPE_TYPE_BYTE.0 | PIPE_READMODE_BYTE.0 | PIPE_WAIT.0 | PIPE_REJECT_REMOTE_CLIENTS.0,
    );
    let security = PipeSecurity::build()?;
    let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();

    while !stop.is_stopped() {
        workers.retain(|w| !w.is_finished());

        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                mode,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&security.sa as *const SECURITY_ATTRIBUTES),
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
            drop(file);
            break;
        }
        let worker_server = server.clone();
        let worker_pipe = pipe_name.to_string();
        workers.push(std::thread::spawn(move || {
            if let Ok(reader) = file.try_clone() {
                let events = worker_server.subscribe();
                let _ = worker_server
                    .serve_stream_subscribed(reader, file, events)
                    .map_err(|e| AscError::io(&worker_pipe, e));
            }
        }));
    }

    for worker in workers {
        let _ = worker.join();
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
