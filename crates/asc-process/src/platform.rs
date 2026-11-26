//! OS-specific process enrichment (Linux `/proc`) and signal/priority control
//! (POSIX `libc` / Win32 APIs).

use asc_core::{AscError, Result};

use crate::model::{PriorityLevel, ProcessInfo};

/// Enrich a collected process list with OS-specific details (open ports, I/O
/// counters, and status) on a best-effort basis.
#[cfg(target_os = "linux")]
pub fn enrich_processes(processes: &mut [ProcessInfo]) {
    let inode_ports = read_linux_socket_inodes();
    for proc in processes {
        let proc_root = format!("/proc/{}", proc.pid);

        if let Ok(io_text) = std::fs::read_to_string(format!("{proc_root}/io")) {
            let (read_bytes, write_bytes) = parse_proc_io(&io_text);
            if proc.disk_read_bytes == 0 {
                proc.disk_read_bytes = read_bytes;
            }
            if proc.disk_write_bytes == 0 {
                proc.disk_write_bytes = write_bytes;
            }
        }

        if let Ok(status_text) = std::fs::read_to_string(format!("{proc_root}/status")) {
            if let Some(state) = parse_proc_status_state(&status_text) {
                if state.starts_with('Z') {
                    proc.status = "Zombie".to_string();
                }
            }
        }

        if !inode_ports.is_empty() {
            if let Ok(fd_entries) = std::fs::read_dir(format!("{proc_root}/fd")) {
                let mut ports = Vec::new();
                for entry in fd_entries.flatten() {
                    if let Ok(target) = std::fs::read_link(entry.path()) {
                        if let Some(inode) = parse_socket_link(&target.to_string_lossy()) {
                            if let Some(&port) = inode_ports.get(&inode) {
                                ports.push(port);
                            }
                        }
                    }
                }
                ports.sort_unstable();
                ports.dedup();
                proc.open_ports = ports;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn enrich_processes(_processes: &mut [ProcessInfo]) {}

#[cfg(target_os = "linux")]
fn read_linux_socket_inodes() -> std::collections::HashMap<u64, u16> {
    let mut map = std::collections::HashMap::new();
    for path in [
        "/proc/net/tcp",
        "/proc/net/tcp6",
        "/proc/net/udp",
        "/proc/net/udp6",
    ] {
        if let Ok(text) = std::fs::read_to_string(path) {
            for (inode, port) in parse_proc_net_table(&text) {
                map.insert(inode, port);
            }
        }
    }
    map
}

/// Parse `/proc/net/{tcp,tcp6,udp,udp6}` returning `(socket_inode, local_port)` pairs.
pub fn parse_proc_net_table(content: &str) -> Vec<(u64, u16)> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((_, hex_port)) = cols[1].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(hex_port, 16) else {
            continue;
        };
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if port > 0 && inode > 0 {
            out.push((inode, port));
        }
    }
    out
}

/// Parse `/proc/<pid>/io` extracting `(read_bytes, write_bytes)`.
pub fn parse_proc_io(content: &str) -> (u64, u64) {
    let mut read_bytes = 0u64;
    let mut write_bytes = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("read_bytes:") {
            read_bytes = rest.trim().parse().unwrap_or(read_bytes);
        } else if let Some(rest) = line.strip_prefix("write_bytes:") {
            write_bytes = rest.trim().parse().unwrap_or(write_bytes);
        }
    }
    (read_bytes, write_bytes)
}

/// Extract the `State:` value from `/proc/<pid>/status`.
pub fn parse_proc_status_state(content: &str) -> Option<&str> {
    content
        .lines()
        .find_map(|line| line.strip_prefix("State:").map(str::trim))
}

/// Parse a Linux `/proc/<pid>/fd` symlink target like `socket:[12345]`.
pub fn parse_socket_link(target: &str) -> Option<u64> {
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

// ---------------------------------------------------------------------------
// OS process control primitives
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub fn os_terminate(pid: u32, force: bool) -> Result<()> {
    let signal = if force { libc::SIGKILL } else { libc::SIGTERM };
    send_unix_signal(pid, signal)
}

#[cfg(unix)]
pub fn os_suspend(pid: u32) -> Result<()> {
    send_unix_signal(pid, libc::SIGSTOP)
}

#[cfg(unix)]
pub fn os_resume(pid: u32) -> Result<()> {
    send_unix_signal(pid, libc::SIGCONT)
}

#[cfg(unix)]
fn send_unix_signal(pid: u32, signal: libc::c_int) -> Result<()> {
    if pid == 0 {
        return Err(AscError::Permission(
            "refusing to signal PID 0 (process group)".into(),
        ));
    }
    let raw_pid = libc::pid_t::try_from(pid)
        .map_err(|_| AscError::InvalidData(format!("PID {pid} out of range")))?;
    let rc = unsafe { libc::kill(raw_pid, signal) };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            Err(AscError::Permission(format!(
                "permission denied signaling PID {pid}: {err}"
            )))
        } else if err.raw_os_error() == Some(libc::ESRCH) {
            Err(AscError::NotFound(format!("process {pid} does not exist")))
        } else {
            Err(AscError::Other(format!(
                "kill({pid}, {signal}) failed: {err}"
            )))
        }
    }
}

#[cfg(unix)]
pub fn os_set_priority(pid: u32, level: PriorityLevel) -> Result<()> {
    if pid == 0 {
        return Err(AscError::Permission(
            "refusing to alter priority of PID 0 (calling process)".into(),
        ));
    }
    let _ = libc::pid_t::try_from(pid)
        .map_err(|_| AscError::InvalidData(format!("PID {pid} out of range")))?;
    let which = libc::PRIO_PROCESS;
    let who = pid as libc::id_t;
    let nice = level.unix_nice();
    let rc = unsafe { libc::setpriority(which, who, nice) };
    if rc == 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) || err.raw_os_error() == Some(libc::EACCES) {
            Err(AscError::Permission(format!(
                "permission denied setting priority on PID {pid}: {err}"
            )))
        } else if err.raw_os_error() == Some(libc::ESRCH) {
            Err(AscError::NotFound(format!("process {pid} does not exist")))
        } else {
            Err(AscError::Other(format!(
                "setpriority({pid}, {nice}) failed: {err}"
            )))
        }
    }
}

#[cfg(windows)]
pub fn os_terminate(pid: u32, _force: bool) -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }
        .map_err(|e| AscError::Permission(format!("OpenProcess({pid}) failed: {e}")))?;
    let res = unsafe { TerminateProcess(handle, 1) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    res.map_err(|e| AscError::Other(format!("TerminateProcess({pid}) failed: {e}")))
}

#[cfg(windows)]
pub fn os_suspend(pid: u32) -> Result<()> {
    Err(AscError::Unsupported(format!(
        "process suspend for PID {pid} requires undocumented NtSuspendProcess on Windows"
    )))
}

#[cfg(windows)]
pub fn os_resume(pid: u32) -> Result<()> {
    Err(AscError::Unsupported(format!(
        "process resume for PID {pid} requires undocumented NtResumeProcess on Windows"
    )))
}

#[cfg(windows)]
pub fn os_set_priority(pid: u32, level: PriorityLevel) -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, SetPriorityClass, ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS,
        HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, PROCESS_SET_INFORMATION,
    };

    let class = match level {
        PriorityLevel::Idle => IDLE_PRIORITY_CLASS,
        PriorityLevel::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
        PriorityLevel::Normal => NORMAL_PRIORITY_CLASS,
        PriorityLevel::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
        PriorityLevel::High => HIGH_PRIORITY_CLASS,
    };
    let handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, false, pid) }
        .map_err(|e| AscError::Permission(format!("OpenProcess({pid}) failed: {e}")))?;
    let res = unsafe { SetPriorityClass(handle, class) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    res.map_err(|e| AscError::Other(format!("SetPriorityClass({pid}) failed: {e}")))
}

#[cfg(not(any(unix, windows)))]
pub fn os_terminate(pid: u32, _force: bool) -> Result<()> {
    Err(AscError::Unsupported(format!(
        "terminate PID {pid} is unsupported on this platform"
    )))
}

#[cfg(not(any(unix, windows)))]
pub fn os_suspend(pid: u32) -> Result<()> {
    Err(AscError::Unsupported(format!(
        "suspend PID {pid} is unsupported on this platform"
    )))
}

#[cfg(not(any(unix, windows)))]
pub fn os_resume(pid: u32) -> Result<()> {
    Err(AscError::Unsupported(format!(
        "resume PID {pid} is unsupported on this platform"
    )))
}

#[cfg(not(any(unix, windows)))]
pub fn os_set_priority(pid: u32, _level: PriorityLevel) -> Result<()> {
    Err(AscError::Unsupported(format!(
        "set_priority PID {pid} is unsupported on this platform"
    )))
}
