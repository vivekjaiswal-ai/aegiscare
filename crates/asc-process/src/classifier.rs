//! Smart process classification and hard-protected OS / server denylists.

use asc_core::ProductProfile;

use crate::model::{ProcessClass, ProcessInfo};

/// Critical operating system processes that must NEVER be terminated or suspended
/// on any profile.
pub const CRITICAL_OS_PROCESSES: &[&str] = &[
    "systemd",
    "init",
    "kthreadd",
    "sshd",
    "dbus-daemon",
    "csrss.exe",
    "lsass.exe",
    "smss.exe",
    "wininit.exe",
    "services.exe",
    "winlogon.exe",
    "system",
    "kernel_task",
    "launchd",
    "windowserver",
];

/// Enterprise server daemons protected automatically when running under
/// [`ProductProfile::EnterpriseServer`].
pub const SERVER_DAEMON_PROCESSES: &[&str] = &[
    "postgres",
    "mysqld",
    "mariadbd",
    "mongod",
    "redis-server",
    "dockerd",
    "containerd",
    "kubelet",
    "nginx",
    "haproxy",
    "envoy",
    "caddy",
    "apache2",
    "httpd",
    "aegis-agent",
];

/// Thresholds controlling anomaly and background-idle classification.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClassifierConfig {
    pub high_cpu_percent: f32,
    pub high_memory_bytes: u64,
    pub high_memory_ratio: f32,
    pub idle_cpu_percent: f32,
    pub idle_memory_bytes: u64,
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            high_cpu_percent: 85.0,
            high_memory_bytes: 2 * 1024 * 1024 * 1024,
            high_memory_ratio: 0.40,
            idle_cpu_percent: 0.5,
            idle_memory_bytes: 32 * 1024 * 1024,
        }
    }
}

fn normalize_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

/// True when `pid`/`name` belongs to the hard-protected critical OS denylist
/// (including PID 0/1 and the current process itself).
pub fn is_critical_os(name: &str, pid: u32) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return true;
    }
    let norm = normalize_name(name);
    let stem = norm.strip_suffix(".exe").unwrap_or(&norm);
    CRITICAL_OS_PROCESSES.iter().any(|entry| {
        let entry_stem = entry.strip_suffix(".exe").unwrap_or(entry);
        norm == *entry || stem == entry_stem
    })
}

/// True when `name` matches a known infrastructure / server daemon.
pub fn is_server_daemon(name: &str) -> bool {
    let norm = normalize_name(name);
    let stem = norm.strip_suffix(".exe").unwrap_or(&norm);
    SERVER_DAEMON_PROCESSES.iter().any(|entry| {
        let entry_stem = entry.strip_suffix(".exe").unwrap_or(entry);
        norm == *entry || stem == entry_stem
    })
}

/// True when `pid`/`name` is protected from termination or suspension under `profile`.
pub fn is_protected(name: &str, pid: u32, profile: ProductProfile) -> bool {
    is_critical_os(name, pid) || (profile.is_server() && is_server_daemon(name))
}

/// Classify a single [`ProcessInfo`] in place, setting `class`, `protected`,
/// and `anomaly_reason`.
pub fn classify_process(
    info: &mut ProcessInfo,
    total_memory_bytes: u64,
    profile: ProductProfile,
    cfg: &ClassifierConfig,
) {
    info.anomaly_reason = None;

    if is_critical_os(&info.name, info.pid) {
        info.class = ProcessClass::CriticalSystem;
        info.protected = true;
        return;
    }

    if is_server_daemon(&info.name) {
        info.class = ProcessClass::ServerDaemon;
        info.protected = profile.is_server();
        // Still surface high-resource anomalies as an advisory reason while
        // preserving `ServerDaemon` classification and server protection.
        if let Some(reason) = resource_anomaly_reason(info, total_memory_bytes, cfg) {
            info.anomaly_reason = Some(reason);
        }
        return;
    }

    info.protected = false;

    if let Some(reason) = suspicious_reason(info) {
        info.class = ProcessClass::Suspicious;
        info.anomaly_reason = Some(reason);
        return;
    }

    let status_lower = info.status.to_ascii_lowercase();
    if status_lower.contains("zombie") || status_lower.contains("dead") {
        info.class = ProcessClass::ZombieOrOrphan;
        info.anomaly_reason = Some(format!("Process is in {} state", info.status));
        return;
    }

    if let Some(reason) = resource_anomaly_reason(info, total_memory_bytes, cfg) {
        info.class = ProcessClass::ResourceAnomaly;
        info.anomaly_reason = Some(reason);
        return;
    }

    if info.cpu_percent <= cfg.idle_cpu_percent && info.memory_bytes <= cfg.idle_memory_bytes {
        info.class = ProcessClass::BackgroundIdle;
    } else {
        info.class = ProcessClass::UserApplication;
    }
}

fn resource_anomaly_reason(
    info: &ProcessInfo,
    total_memory_bytes: u64,
    cfg: &ClassifierConfig,
) -> Option<String> {
    if info.cpu_percent >= cfg.high_cpu_percent {
        return Some(format!(
            "High sustained CPU usage ({:.1}% >= {:.1}%)",
            info.cpu_percent, cfg.high_cpu_percent
        ));
    }
    if info.memory_bytes >= cfg.high_memory_bytes {
        return Some(format!(
            "High memory usage ({} >= {} bytes)",
            info.memory_bytes, cfg.high_memory_bytes
        ));
    }
    if total_memory_bytes > 0 {
        let ratio = info.memory_bytes as f64 / total_memory_bytes as f64;
        if ratio >= f64::from(cfg.high_memory_ratio) {
            return Some(format!(
                "Consuming {:.1}% of total system RAM",
                ratio * 100.0
            ));
        }
    }
    None
}

fn suspicious_reason(info: &ProcessInfo) -> Option<String> {
    let exe_str = info
        .exe_path
        .as_ref()
        .map(|p| p.to_string_lossy().replace('\\', "/").to_ascii_lowercase());
    let joined_cmd = info.cmdline.join(" ").to_ascii_lowercase();

    if let Some(exe) = &exe_str {
        if exe.ends_with(" (deleted)") || exe.ends_with("(deleted)") {
            return Some(format!("Running from deleted executable ({exe})"));
        }
    }

    let in_untrusted_dir = exe_str.as_deref().is_some_and(|exe| {
        exe.contains("/tmp/")
            || exe.contains("/var/tmp/")
            || exe.contains("/dev/shm/")
            || exe.contains("/downloads/")
            || exe.contains("/appdata/local/temp/")
    });

    let has_encoded_or_staged_shell = contains_encoded_shell_indicator(&joined_cmd);

    if in_untrusted_dir && has_encoded_or_staged_shell {
        return Some(
            "Executable in temporary/downloads directory with encoded or piped shell arguments"
                .into(),
        );
    }
    if has_encoded_or_staged_shell {
        return Some("Encoded or piped remote-shell execution pattern in command line".into());
    }
    if in_untrusted_dir {
        let lower_name = normalize_name(&info.name);
        if matches!(
            lower_name.as_str(),
            "svchost.exe"
                | "rundll32.exe"
                | "powershell"
                | "powershell.exe"
                | "cmd.exe"
                | "sh"
                | "bash"
        ) || lower_name.ends_with(".scr")
        {
            return Some(format!(
                "Suspicious executable '{}' launched from temporary/downloads location",
                info.name
            ));
        }
    }

    None
}

fn contains_encoded_shell_indicator(cmd_lower: &str) -> bool {
    if cmd_lower.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = cmd_lower.split_whitespace().collect();
    if tokens
        .iter()
        .any(|t| matches!(*t, "-enc" | "-encodedcommand" | "-e"))
        && (cmd_lower.contains("powershell") || cmd_lower.contains("pwsh"))
    {
        return true;
    }
    if cmd_lower.contains(" -enc ")
        || cmd_lower.ends_with(" -enc")
        || cmd_lower.contains("-encodedcommand")
    {
        return true;
    }
    if cmd_lower.contains("base64 -d") || cmd_lower.contains("base64 --decode") {
        return true;
    }
    if (cmd_lower.contains("curl ") || cmd_lower.contains("wget "))
        && (cmd_lower.contains("| sh")
            || cmd_lower.contains("|sh")
            || cmd_lower.contains("| bash")
            || cmd_lower.contains("|bash"))
    {
        return true;
    }
    false
}
