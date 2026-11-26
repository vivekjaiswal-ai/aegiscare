//! Linux/B2B server, macOS Time Machine, and Windows DISM maintenance cleaners.
//!
//! Every mutating operation defaults to `dry_run = true` and requires explicit
//! opt-in before invoking external system utilities (`journalctl`, `docker`,
//! `podman`, `tmutil`, `dism.exe`).

use std::path::{Path, PathBuf};
use std::process::Command;

use asc_core::model::{FixAction, ModuleId, ProblemItem, Risk};
use asc_core::{AscError, Result};
use serde::{Deserialize, Serialize};

/// Mounts with inode utilization strictly above this percentage are flagged as
/// inode-exhaustion risks on Unix servers.
pub const INODE_WARNING_THRESHOLD_PERCENT: f64 = 85.0;

/// Mounts at or above this inode utilization percentage are flagged `Critical`.
pub const INODE_CRITICAL_THRESHOLD_PERCENT: f64 = 95.0;

/// Result of a command-backed clean or dry-run plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandCleanReport {
    pub program: String,
    pub args: Vec<String>,
    pub dry_run: bool,
    pub performed: bool,
    pub reclaimed_bytes: Option<u64>,
    pub stdout: String,
    pub stderr: String,
    pub message: String,
}

impl CommandCleanReport {
    pub fn command_line(&self) -> String {
        if self.args.is_empty() {
            self.program.clone()
        } else {
            format!("{} {}", self.program, self.args.join(" "))
        }
    }
}

// ---------------------------------------------------------------------------
// Human-readable size parser shared by journalctl & docker/podman df output
// ---------------------------------------------------------------------------

/// Parse sizes emitted by `journalctl --disk-usage` or `docker system df`
/// (e.g. `"1.2G"`, `"128.0M"`, `"4.25GB"`, `"512KiB"`, `"4096B"`, `"0B"`).
pub fn parse_human_bytes(token: &str) -> Option<u64> {
    let trimmed = token.trim().trim_end_matches([',', ';', '.']);
    if trimmed.is_empty() {
        return None;
    }
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let number: f64 = trimmed[..split].parse().ok()?;
    if !number.is_finite() || number < 0.0 {
        return None;
    }
    let unit = trimmed[split..].trim().to_ascii_lowercase();
    let multiplier: f64 = match unit.as_str() {
        "" | "b" | "bytes" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((number * multiplier).round() as u64)
}

// ---------------------------------------------------------------------------
// systemd journald usage & vacuum
// ---------------------------------------------------------------------------

/// Options for `journalctl --vacuum-size` / `--vacuum-time`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournaldVacuumSpec {
    /// E.g. `"500M"` or `"1G"`.
    pub max_size: Option<String>,
    /// E.g. `"14d"` or `"2weeks"`.
    pub max_age: Option<String>,
    /// Defaults to `true` so callers never truncate logs accidentally.
    pub dry_run: bool,
}

impl Default for JournaldVacuumSpec {
    fn default() -> Self {
        Self {
            max_size: Some("500M".to_string()),
            max_age: None,
            dry_run: true,
        }
    }
}

/// Parse the output of `journalctl --disk-usage`.
///
/// Example input: `"Archived and active journals take up 1.2G in the file system."`
pub fn parse_journalctl_disk_usage(output: &str) -> Option<u64> {
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("take up ") {
            let after = &line[pos + "take up ".len()..];
            if let Some(token) = after.split_whitespace().next() {
                if let Some(bytes) = parse_human_bytes(token) {
                    return Some(bytes);
                }
            }
        }
    }
    None
}

/// Query current systemd journal disk usage on Linux. Returns `Ok(None)` when
/// `journalctl` is unavailable or on non-Linux hosts.
pub fn journald_usage() -> Result<Option<u64>> {
    #[cfg(not(target_os = "linux"))]
    {
        Ok(None)
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(output) = Command::new("journalctl").arg("--disk-usage").output() else {
            return Ok(None);
        };
        if !output.status.success() {
            return Ok(None);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_journalctl_disk_usage(&stdout))
    }
}

fn validate_journald_token(value: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.')
    {
        return Err(AscError::InvalidData(format!(
            "invalid journalctl vacuum argument: {value:?}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Build validated `journalctl` vacuum arguments.
pub fn journald_vacuum_args(spec: &JournaldVacuumSpec) -> Result<Vec<String>> {
    let mut args = Vec::new();
    if let Some(size) = &spec.max_size {
        args.push(format!("--vacuum-size={}", validate_journald_token(size)?));
    }
    if let Some(age) = &spec.max_age {
        args.push(format!("--vacuum-time={}", validate_journald_token(age)?));
    }
    if args.is_empty() {
        return Err(AscError::InvalidData(
            "journalctl vacuum requires max_size or max_age".into(),
        ));
    }
    Ok(args)
}

/// Plan or execute `journalctl --vacuum-*`. Always returns a plan without
/// running external processes when `spec.dry_run` is `true`.
pub fn vacuum_journald(spec: &JournaldVacuumSpec) -> Result<CommandCleanReport> {
    let args = journald_vacuum_args(spec)?;
    if spec.dry_run {
        let cmd = format!("journalctl {}", args.join(" "));
        return Ok(CommandCleanReport {
            program: "journalctl".to_string(),
            args,
            dry_run: true,
            performed: false,
            reclaimed_bytes: None,
            stdout: String::new(),
            stderr: String::new(),
            message: format!("dry run: would execute `{cmd}`"),
        });
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(AscError::Unsupported(format!(
            "journalctl vacuum is Linux-only (host: {})",
            std::env::consts::OS
        )))
    }
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("journalctl")
            .args(&args)
            .output()
            .map_err(|e| AscError::Other(format!("failed to spawn journalctl: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(AscError::Fix(format!(
                "journalctl exited with {:?}: {}",
                output.status.code(),
                stderr.trim()
            )));
        }
        let reclaimed = parse_journalctl_freed(&stdout).or_else(|| parse_journalctl_freed(&stderr));
        Ok(CommandCleanReport {
            program: "journalctl".to_string(),
            args,
            dry_run: false,
            performed: true,
            reclaimed_bytes: reclaimed,
            stdout,
            stderr,
            message: "systemd journal vacuum completed".to_string(),
        })
    }
}

/// Parse `"Vacuuming done, freed 256.0M of archived journals from /var/log/journal."`
pub fn parse_journalctl_freed(text: &str) -> Option<u64> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("freed ") {
            let after = &line[pos + "freed ".len()..];
            if let Some(token) = after.split_whitespace().next() {
                if let Some(bytes) = parse_human_bytes(token) {
                    return Some(bytes);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Container runtime reclaimable space analyzer & dry-run prune
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntime {
    Docker,
    Podman,
    Containerd,
}

impl ContainerRuntime {
    pub fn binary(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Containerd => "ctr",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Docker => "Docker",
            Self::Podman => "Podman",
            Self::Containerd => "containerd",
        }
    }
}

/// One row from `docker system df` or `podman system df`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerDiskSummary {
    pub runtime: ContainerRuntime,
    pub resource_type: String,
    pub total_count: u64,
    pub active_count: u64,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
}

/// Parse either tabular (`docker system df`) or JSON-lines
/// (`docker system df --format '{{json .}}'`) output.
pub fn parse_container_system_df(
    runtime: ContainerRuntime,
    text: &str,
) -> Vec<ContainerDiskSummary> {
    let mut rows = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('{') {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
                let resource_type = value
                    .get("Type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if resource_type.is_empty() {
                    continue;
                }
                let total_count = json_u64(&value, "TotalCount").unwrap_or(0);
                let active_count = json_u64(&value, "Active").unwrap_or(0);
                let size_bytes = value
                    .get("Size")
                    .and_then(|v| v.as_str())
                    .and_then(parse_human_bytes)
                    .unwrap_or(0);
                let reclaimable_bytes = value
                    .get("Reclaimable")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(parse_human_bytes)
                    .unwrap_or(0);
                rows.push(ContainerDiskSummary {
                    runtime,
                    resource_type,
                    total_count,
                    active_count,
                    size_bytes,
                    reclaimable_bytes,
                });
                continue;
            }
        }
        if line.to_ascii_uppercase().starts_with("TYPE") {
            continue;
        }
        // Tabular rows separate columns with 2+ spaces (resource type may have
        // a single space, e.g. "Local Volumes", "Build Cache").
        let cols: Vec<&str> = split_columns(line);
        if cols.len() < 5 {
            continue;
        }
        let resource_type = cols[0].to_string();
        let total_count = cols[1].parse::<u64>().unwrap_or(0);
        let active_count = cols[2].parse::<u64>().unwrap_or(0);
        let size_bytes = parse_human_bytes(cols[3]).unwrap_or(0);
        let reclaimable_token = cols[4].split_whitespace().next().unwrap_or(cols[4]);
        let reclaimable_bytes = parse_human_bytes(reclaimable_token).unwrap_or(0);
        rows.push(ContainerDiskSummary {
            runtime,
            resource_type,
            total_count,
            active_count,
            size_bytes,
            reclaimable_bytes,
        });
    }
    rows
}

fn json_u64(value: &serde_json::Value, key: &str) -> Option<u64> {
    value
        .get(key)
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()))
}

fn split_columns(line: &str) -> Vec<&str> {
    let mut cols = Vec::new();
    let mut start = 0usize;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\t' || (bytes[i] == b' ' && i + 1 < bytes.len() && bytes[i + 1] == b' ') {
            let chunk = line[start..i].trim();
            if !chunk.is_empty() {
                cols.push(chunk);
            }
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        cols.push(tail);
    }
    cols
}

/// Inspect reclaimable container disk space using `docker system df` and
/// `podman system df`. Unavailable runtimes are silently skipped.
pub fn analyze_containers() -> Vec<ContainerDiskSummary> {
    let mut out = Vec::new();
    for runtime in [ContainerRuntime::Docker, ContainerRuntime::Podman] {
        let Ok(output) = Command::new(runtime.binary())
            .args(["system", "df"])
            .output()
        else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        out.extend(parse_container_system_df(runtime, &stdout));
    }
    out
}

/// Plan or run a container runtime prune (`dry_run = true` never invokes the
/// runtime). Volumes are never pruned unless `include_volumes` is explicitly set.
pub fn prune_containers(
    runtime: ContainerRuntime,
    include_volumes: bool,
    dry_run: bool,
) -> Result<CommandCleanReport> {
    if runtime == ContainerRuntime::Containerd {
        return Err(AscError::Unsupported(
            "containerd pruning must be coordinated with the container orchestrator".into(),
        ));
    }
    let mut args = vec!["system".to_string(), "prune".to_string(), "-f".to_string()];
    if include_volumes {
        args.push("--volumes".to_string());
    }
    let program = runtime.binary().to_string();
    if dry_run {
        return Ok(CommandCleanReport {
            program: program.clone(),
            args: args.clone(),
            dry_run: true,
            performed: false,
            reclaimed_bytes: None,
            stdout: String::new(),
            stderr: String::new(),
            message: format!("dry run: would execute `{} {}`", program, args.join(" ")),
        });
    }
    let output = Command::new(&program)
        .args(&args)
        .output()
        .map_err(|e| AscError::Other(format!("failed to spawn {program}: {e}")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(AscError::Fix(format!(
            "{program} prune exited with {:?}: {}",
            output.status.code(),
            stderr.trim()
        )));
    }
    let reclaimed = stdout.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        let pos = lower.find("reclaimed space:")?;
        parse_human_bytes(line[pos + "reclaimed space:".len()..].trim())
    });
    Ok(CommandCleanReport {
        program,
        args,
        dry_run: false,
        performed: true,
        reclaimed_bytes: reclaimed,
        stdout,
        stderr,
        message: format!("{} prune completed", runtime.label()),
    })
}

// ---------------------------------------------------------------------------
// Unix inode exhaustion monitor (`statvfs`)
// ---------------------------------------------------------------------------

/// Inode utilization snapshot for a mounted filesystem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InodeMountStatus {
    pub mount_point: PathBuf,
    pub file_system: String,
    pub total_inodes: u64,
    pub free_inodes: u64,
    pub used_inodes: u64,
    pub used_percent: f64,
}

impl InodeMountStatus {
    pub fn from_counts(
        mount_point: impl Into<PathBuf>,
        file_system: impl Into<String>,
        total_inodes: u64,
        free_inodes: u64,
    ) -> Self {
        let used_inodes = total_inodes.saturating_sub(free_inodes);
        let used_percent = if total_inodes == 0 {
            0.0
        } else {
            (used_inodes as f64 * 100.0) / total_inodes as f64
        };
        Self {
            mount_point: mount_point.into(),
            file_system: file_system.into(),
            total_inodes,
            free_inodes,
            used_inodes,
            used_percent,
        }
    }
}

/// Query inode counts for a single path via `libc::statvfs` on Unix.
#[cfg(unix)]
pub fn check_mount_inodes(path: &Path, file_system: &str) -> Result<InodeMountStatus> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        AscError::InvalidData(format!("mount path contains NUL: {}", path.display()))
    })?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(AscError::io(path, std::io::Error::last_os_error()));
    }
    #[allow(clippy::unnecessary_cast)]
    let total = stat.f_files as u64;
    #[allow(clippy::unnecessary_cast)]
    let free = stat.f_ffree as u64;
    Ok(InodeMountStatus::from_counts(
        path.to_path_buf(),
        file_system,
        total,
        free,
    ))
}

#[cfg(not(unix))]
pub fn check_mount_inodes(path: &Path, _file_system: &str) -> Result<InodeMountStatus> {
    Err(AscError::Unsupported(format!(
        "inode inspection via statvfs is Unix-only ({})",
        path.display()
    )))
}

/// Parse `/proc/mounts` into `(mount_point, fs_type)` pairs, filtering out
/// virtual/read-only pseudo-filesystems.
pub fn parse_proc_mounts_for_inodes(content: &str) -> Vec<(PathBuf, String)> {
    const IGNORED_FS: &[&str] = &[
        "proc",
        "sysfs",
        "devtmpfs",
        "devpts",
        "tmpfs",
        "cgroup",
        "cgroup2",
        "pstore",
        "securityfs",
        "debugfs",
        "tracefs",
        "configfs",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "autofs",
        "squashfs",
        "overlay",
        "nsfs",
        "efivarfs",
        "bpf",
        "ramfs",
        "rpc_pipefs",
    ];
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(_device) = parts.next() else {
            continue;
        };
        let Some(mount_raw) = parts.next() else {
            continue;
        };
        let Some(fs_type) = parts.next() else {
            continue;
        };
        if IGNORED_FS
            .iter()
            .any(|ignored| ignored.eq_ignore_ascii_case(fs_type))
        {
            continue;
        }
        let mount = unescape_mount_path(mount_raw);
        if seen.insert(mount.clone()) {
            out.push((PathBuf::from(mount), fs_type.to_string()));
        }
    }
    out
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Scan mounted Unix filesystems and return mounts whose inode usage exceeds
/// `threshold_percent` (e.g. [`INODE_WARNING_THRESHOLD_PERCENT`] = `85.0`).
pub fn check_inode_usage(threshold_percent: f64) -> Vec<InodeMountStatus> {
    #[cfg(not(unix))]
    {
        let _ = threshold_percent;
        Vec::new()
    }
    #[cfg(unix)]
    {
        let mounts: Vec<(PathBuf, String)> = if cfg!(target_os = "linux") {
            std::fs::read_to_string("/proc/mounts")
                .map(|text| parse_proc_mounts_for_inodes(&text))
                .unwrap_or_else(|_| vec![(PathBuf::from("/"), "rootfs".to_string())])
        } else {
            vec![(PathBuf::from("/"), "apfs".to_string())]
        };
        let mut flagged: Vec<InodeMountStatus> = mounts
            .into_iter()
            .filter_map(|(mount, fs)| check_mount_inodes(&mount, &fs).ok())
            .filter(|status| status.total_inodes > 0 && status.used_percent > threshold_percent)
            .collect();
        flagged.sort_by(|a, b| {
            b.used_percent
                .partial_cmp(&a.used_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        flagged
    }
}

/// Turn flagged high-inode mounts into advisory `ProblemItem`s.
pub fn inode_alert_items(statuses: &[InodeMountStatus]) -> Vec<ProblemItem> {
    statuses
        .iter()
        .filter(|status| status.total_inodes > 0 && status.used_percent > INODE_WARNING_THRESHOLD_PERCENT)
        .map(|status| {
            let risk = if status.used_percent >= INODE_CRITICAL_THRESHOLD_PERCENT {
                Risk::Critical
            } else {
                Risk::High
            };
            let mut item = ProblemItem::new(
                ModuleId::JunkFilesClean,
                format!(
                    "High inode usage on {} ({:.1}%)",
                    status.mount_point.display(),
                    status.used_percent
                ),
            )
            .with_path(status.mount_point.clone())
            .with_risk(risk)
            .with_action(FixAction::Noop)
            .with_description(format!(
                "Filesystem {} ({}) uses {} of {} inodes ({:.1}%). Clean small temp, spool or cache files before inode exhaustion blocks new writes.",
                status.mount_point.display(),
                status.file_system,
                status.used_inodes,
                status.total_inodes,
                status.used_percent
            ))
            .with_meta("category", crate::JunkCategory::Temp.key())
            .with_meta("kind", "inode_pressure")
            .with_meta("file_system", status.file_system.clone())
            .with_meta("total_inodes", status.total_inodes.to_string())
            .with_meta("used_inodes", status.used_inodes.to_string())
            .with_meta("free_inodes", status.free_inodes.to_string())
            .with_meta("used_percent", format!("{:.1}", status.used_percent));
            item.fixable = false;
            item.ensure_id();
            item
        })
        .collect()
}

// ---------------------------------------------------------------------------
// macOS `tmutil` local snapshot analyzer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineSnapshot {
    pub name: String,
    pub timestamp: String,
}

/// Parse output of `tmutil listlocalsnapshots /`.
pub fn parse_tmutil_snapshots(output: &str) -> Vec<TimeMachineSnapshot> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("com.apple.TimeMachine.") {
            let timestamp = rest.trim_end_matches(".local").to_string();
            if !timestamp.is_empty() {
                out.push(TimeMachineSnapshot {
                    name: trimmed.to_string(),
                    timestamp,
                });
            }
        }
    }
    out
}

/// Enumerate macOS APFS Time Machine local snapshots (read-only).
pub fn list_tmutil_snapshots(mount: &Path) -> Vec<TimeMachineSnapshot> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = mount;
        Vec::new()
    }
    #[cfg(target_os = "macos")]
    {
        let Ok(output) = Command::new("tmutil")
            .arg("listlocalsnapshots")
            .arg(mount)
            .output()
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        parse_tmutil_snapshots(&String::from_utf8_lossy(&output.stdout))
    }
}

/// Build an advisory `tmutil thinlocalsnapshots` command plan (never executes).
pub fn tmutil_thin_plan(mount: &Path, target_bytes: u64, urgency: u8) -> CommandCleanReport {
    let urgency = urgency.clamp(1, 4);
    let args = vec![
        "thinlocalsnapshots".to_string(),
        mount.display().to_string(),
        target_bytes.to_string(),
        urgency.to_string(),
    ];
    let message = format!(
        "advisory: run `tmutil {}` to reclaim up to {} from APFS local snapshots",
        args.join(" "),
        asc_core::util::human_size(target_bytes)
    );
    CommandCleanReport {
        program: "tmutil".to_string(),
        args,
        dry_run: true,
        performed: false,
        reclaimed_bytes: None,
        stdout: String::new(),
        stderr: String::new(),
        message,
    }
}

// ---------------------------------------------------------------------------
// Windows DISM `/StartComponentCleanup` consent-gated spec
// ---------------------------------------------------------------------------

/// Specification for Windows WinSxS component store cleanup via `dism.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismCleanupSpec {
    /// Include `/ResetBase` (prevents uninstalling already-applied updates).
    pub reset_base: bool,
    /// Explicit user consent is mandatory before `dism.exe` can run.
    pub consent: bool,
    /// Defaults to `true`.
    pub dry_run: bool,
}

impl Default for DismCleanupSpec {
    fn default() -> Self {
        Self {
            reset_base: false,
            consent: false,
            dry_run: true,
        }
    }
}

/// Build the `dism.exe` component cleanup plan or reject when consent is absent.
pub fn dism_cleanup_command(spec: DismCleanupSpec) -> Result<CommandCleanReport> {
    let mut args = vec![
        "/Online".to_string(),
        "/Cleanup-Image".to_string(),
        "/StartComponentCleanup".to_string(),
    ];
    if spec.reset_base {
        args.push("/ResetBase".to_string());
    }
    if spec.dry_run {
        return Ok(CommandCleanReport {
            program: "dism.exe".to_string(),
            args: args.clone(),
            dry_run: true,
            performed: false,
            reclaimed_bytes: None,
            stdout: String::new(),
            stderr: String::new(),
            message: format!("dry run: would execute `dism.exe {}`", args.join(" ")),
        });
    }
    if !spec.consent {
        return Err(AscError::Permission(
            "DISM /StartComponentCleanup requires explicit user consent".into(),
        ));
    }
    #[cfg(not(windows))]
    {
        Err(AscError::Unsupported(format!(
            "DISM component cleanup is Windows-only (host: {})",
            std::env::consts::OS
        )))
    }
    #[cfg(windows)]
    {
        let output = Command::new("dism.exe")
            .args(&args)
            .output()
            .map_err(|e| AscError::Other(format!("failed to spawn dism.exe: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if !output.status.success() {
            return Err(AscError::Fix(format!(
                "dism.exe exited with {:?}: {}",
                output.status.code(),
                stderr.trim()
            )));
        }
        Ok(CommandCleanReport {
            program: "dism.exe".to_string(),
            args,
            dry_run: false,
            performed: true,
            reclaimed_bytes: None,
            stdout,
            stderr,
            message: "Windows component store cleanup completed".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_byte_units() {
        assert_eq!(parse_human_bytes("0B"), Some(0));
        assert_eq!(parse_human_bytes("512K"), Some(512 * 1024));
        assert_eq!(parse_human_bytes("128.0M"), Some(128 * 1024 * 1024));
        assert_eq!(
            parse_human_bytes("1.5G"),
            Some((1.5 * 1024.0 * 1024.0 * 1024.0) as u64)
        );
        assert_eq!(parse_human_bytes("2.5GB"), parse_human_bytes("2.5G"));
        assert_eq!(parse_human_bytes("invalid"), None);
    }

    #[test]
    fn parses_journalctl_usage_and_freed_output() {
        let usage = "Archived and active journals take up 1.2G in the file system.\n";
        let bytes = parse_journalctl_disk_usage(usage).expect("parsed bytes");
        assert!(bytes > 1_200_000_000 && bytes < 1_400_000_000);

        let freed =
            "Vacuuming done, freed 256.0M of archived journals from /var/log/journal/abcd.\n";
        assert_eq!(parse_journalctl_freed(freed), Some(256 * 1024 * 1024));
    }

    #[test]
    fn journald_vacuum_defaults_to_dry_run_and_validates_args() {
        let report = vacuum_journald(&JournaldVacuumSpec::default()).unwrap();
        assert!(report.dry_run);
        assert!(!report.performed);
        assert_eq!(report.program, "journalctl");
        assert_eq!(report.args, vec!["--vacuum-size=500M"]);

        let bad = JournaldVacuumSpec {
            max_size: Some("500M; rm -rf /".into()),
            max_age: None,
            dry_run: true,
        };
        assert!(vacuum_journald(&bad).is_err());
    }

    #[test]
    fn parses_docker_and_podman_system_df_tables_and_json() {
        let table = "\
TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE
Images          12        4         4.25GB    2.5GB (58%)
Containers      6         2         128MB     64MB (50%)
Local Volumes   5         3         1.0GB     512MB (50%)
Build Cache     30        0         3.0GB     3.0GB
";
        let rows = parse_container_system_df(ContainerRuntime::Docker, table);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].resource_type, "Images");
        assert_eq!(rows[0].total_count, 12);
        assert_eq!(rows[0].active_count, 4);
        assert_eq!(rows[1].reclaimable_bytes, 64 * 1024 * 1024);
        assert_eq!(rows[3].resource_type, "Build Cache");
        assert_eq!(rows[3].reclaimable_bytes, 3 * 1024 * 1024 * 1024);

        let json_line = r#"{"Type":"Images","TotalCount":"8","Active":"2","Size":"2GB","Reclaimable":"1GB (50%)"}"#;
        let json_rows = parse_container_system_df(ContainerRuntime::Podman, json_line);
        assert_eq!(json_rows.len(), 1);
        assert_eq!(json_rows[0].runtime, ContainerRuntime::Podman);
        assert_eq!(json_rows[0].reclaimable_bytes, 1024 * 1024 * 1024);

        let dry = prune_containers(ContainerRuntime::Docker, false, true).unwrap();
        assert!(dry.dry_run);
        assert!(!dry.performed);
        assert_eq!(dry.args, vec!["system", "prune", "-f"]);
    }

    #[test]
    fn parses_proc_mounts_and_flags_high_inode_pressure() {
        let mounts = "\
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /run tmpfs rw,nosuid,nodev 0 0
/dev/sdb1 /var/lib/data\\040vol xfs rw 0 0
";
        let parsed = parse_proc_mounts_for_inodes(mounts);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], (PathBuf::from("/"), "ext4".to_string()));
        assert_eq!(
            parsed[1],
            (PathBuf::from("/var/lib/data vol"), "xfs".to_string())
        );

        let healthy = InodeMountStatus::from_counts("/", "ext4", 1_000_000, 500_000);
        let warning = InodeMountStatus::from_counts("/var", "ext4", 1_000_000, 100_000);
        let critical = InodeMountStatus::from_counts("/srv", "xfs", 1_000_000, 20_000);
        let alerts = inode_alert_items(&[healthy, warning, critical]);
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].risk, Risk::High);
        assert_eq!(alerts[1].risk, Risk::Critical);
        assert!(!alerts[0].fixable);
    }

    #[cfg(unix)]
    #[test]
    fn statvfs_reads_real_inodes_for_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let status = check_mount_inodes(dir.path(), "tmp").unwrap();
        assert_eq!(status.mount_point, dir.path());
        assert!((0.0..=100.0).contains(&status.used_percent));
    }

    #[test]
    fn parses_macos_tmutil_snapshots_and_builds_dism_spec() {
        let output = "\
Snapshots for disk /:
com.apple.TimeMachine.2026-11-20-120000.local
com.apple.TimeMachine.2026-11-21-091500.local
";
        let snaps = parse_tmutil_snapshots(output);
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].timestamp, "2026-11-20-120000");

        let plan = tmutil_thin_plan(Path::new("/"), 5 * 1024 * 1024 * 1024, 2);
        assert!(plan.dry_run);
        assert_eq!(plan.program, "tmutil");

        let dism_dry = dism_cleanup_command(DismCleanupSpec::default()).unwrap();
        assert!(dism_dry.dry_run);
        assert_eq!(
            dism_dry.args,
            vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"]
        );

        let no_consent = dism_cleanup_command(DismCleanupSpec {
            reset_base: false,
            consent: false,
            dry_run: false,
        })
        .unwrap_err();
        assert!(matches!(no_consent, AscError::Permission(_)));
    }
}
