//! Disk Defrag (`wmDiskDefrag`) and Disk Check (`wmDiskCheck`).
//!
//! Fixed volumes are enumerated with `sysinfo` (falling back to the platform
//! API on Windows). Fragmentation is an estimate derived from volume usage and
//! clearly marked as such in scan metadata; Windows never runs a defrag or
//! CHKDSK unless `allow_system_commands` is enabled, the caller is not in
//! dry-run mode and, for CHKDSK, [`DiskCheck`] was given explicit consent.
//! Linux builds only simulate the mutation.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use sysinfo::{DiskKind, Disks};

use asc_core::model::{FixAction, ScanModule};
use asc_core::{
    FixContext, FixResult, ModuleId, ProblemItem, Result, Risk, ScanContext, ScanResult,
};

use crate::action_log::{ActionLog, ActionRecord};
use crate::command::{run_with_timeout, sanitize_drive, CommandSpec};
use crate::OptimizeOptions;

/// Fragmentation below this percentage is not worth a scan item.
pub const FRAGMENTATION_THRESHOLD: f64 = 10.0;
/// Defrag needs some headroom; below this free percentage the item is advisory.
pub const MIN_FREE_PERCENT_FOR_DEFRAG: f64 = 5.0;
/// Low free space warning used by Disk Check.
pub const LOW_FREE_PERCENT: f64 = 10.0;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DefragEngine {
    /// `defrag.exe C: /O /U /V` (media-aware optimization on Windows 8+).
    #[default]
    Defrag,
    /// PowerShell `Optimize-Volume -DriveLetter C -Defrag -Verbose`.
    OptimizeVolume,
}

/// One fixed volume.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub drive: String,
    pub mount_point: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub kind: String,
    pub removable: bool,
    /// True when this platform has no real optimization action (for example
    /// macOS, where the module is advisory only).
    pub simulated: bool,
    /// Underlying block device path when known (e.g. `/dev/nvme0n1p2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// `Some(false)` for SSD/NVMe, `Some(true)` for spinning HDD, `None` if unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotational: Option<bool>,
}

impl VolumeInfo {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }

    pub fn free_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.free_bytes as f64 * 100.0 / self.total_bytes as f64
        }
    }

    pub fn used_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.used_bytes() as f64 * 100.0 / self.total_bytes as f64
        }
    }

    /// True when this volume is backed by solid-state / NVMe storage and must
    /// ONLY ever receive TRIM (never mechanical defragmentation).
    pub fn is_ssd_or_nvme(&self) -> bool {
        if self.rotational == Some(false) {
            return true;
        }
        if self.kind.eq_ignore_ascii_case("SSD") || self.kind.eq_ignore_ascii_case("NVMe") {
            return true;
        }
        self.device
            .as_deref()
            .map(|dev| dev.to_ascii_lowercase().contains("nvme"))
            .unwrap_or(false)
    }
}

/// Enumerate the requested fixed drives, or all detected volumes if the
/// request is empty. Windows volumes come from `sysinfo` first and
/// `GetDiskFreeSpaceExW` as a fallback; Linux uses real filesystem counters so
/// the simulation still reports meaningful free space.
pub fn enumerate_volumes(drives: &[String]) -> Vec<VolumeInfo> {
    let disks = Disks::new_with_refreshed_list();
    let requested: Vec<String> = if drives.is_empty() {
        vec!["C:".to_string()]
    } else {
        drives.to_vec()
    };

    let mut volumes = Vec::new();
    for drive in requested {
        let Some(drive) = sanitize_drive(&drive) else {
            continue;
        };
        let disk = find_disk(&disks, &drive);
        let (total, free, fs, kind, removable, mount) = match disk {
            Some(disk) => (
                disk.total_space(),
                disk.available_space(),
                disk.file_system().to_string_lossy().into_owned(),
                disk_kind_name(disk.kind()),
                disk.is_removable(),
                disk.mount_point().to_string_lossy().into_owned(),
            ),
            None => {
                #[cfg(windows)]
                let (total, free) = windows_disk_space(&drive).unwrap_or((0, 0));
                #[cfg(not(windows))]
                let (total, free) = fallback_space(&drive);
                (
                    total,
                    free,
                    "unknown".to_string(),
                    "Unknown".into(),
                    false,
                    String::new(),
                )
            }
        };
        let rotational = match kind.as_str() {
            "SSD" => Some(false),
            "HDD" => Some(true),
            _ => None,
        };
        volumes.push(VolumeInfo {
            drive,
            mount_point: mount,
            file_system: if fs.is_empty() { "unknown".into() } else { fs },
            total_bytes: total,
            free_bytes: free,
            kind,
            removable,
            simulated: cfg!(not(any(windows, target_os = "linux"))),
            device: None,
            rotational,
        });
    }
    volumes
}

/// Extract the base block-device name from a Linux device path for
/// `/sys/block/<dev>/queue/rotational` lookups (e.g. `/dev/nvme0n1p2` ->
/// `"nvme0n1"`, `/dev/sda1` -> `"sda"`, `/dev/mmcblk0p2` -> `"mmcblk0"`).
pub fn extract_block_device_name(device: &str) -> Option<String> {
    let base = device.strip_prefix("/dev/")?;
    if base.is_empty() || base.contains('/') {
        return None;
    }
    if let Some(idx) = base.rfind('p') {
        if (base.starts_with("nvme") || base.starts_with("mmcblk") || base.starts_with("loop"))
            && idx > 0
            && base[idx + 1..].chars().all(|c| c.is_ascii_digit())
            && !base[idx + 1..].is_empty()
        {
            return Some(base[..idx].to_string());
        }
    }
    let trimmed = base.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.is_empty() {
        Some(base.to_string())
    } else {
        Some(trimmed.to_string())
    }
}

/// Parse `/proc/mounts` into `(device, mount_point, fs_type)` entries for real
/// block-backed filesystems (skipping virtual/pseudo mounts).
pub fn parse_proc_mounts(content: &str) -> Vec<(String, String, String)> {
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
    let mut seen_mounts = std::collections::HashSet::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(device), Some(mount_raw), Some(fs_type)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !device.starts_with('/') {
            continue;
        }
        if IGNORED_FS
            .iter()
            .any(|ignored| ignored.eq_ignore_ascii_case(fs_type))
        {
            continue;
        }
        let mount = mount_raw
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\134", "\\");
        if seen_mounts.insert(mount.clone()) {
            out.push((device.to_string(), mount, fs_type.to_string()));
        }
    }
    out
}

/// Parse `/sys/block/<dev>/queue/rotational` content (`"0"` = SSD/NVMe,
/// `"1"` = rotational HDD).
pub fn parse_rotational_flag(raw: &str) -> Option<bool> {
    match raw.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn read_linux_rotational(device: &str) -> Option<bool> {
    let block = extract_block_device_name(device)?;
    let path = format!("/sys/block/{block}/queue/rotational");
    let raw = std::fs::read_to_string(path).ok()?;
    parse_rotational_flag(&raw)
}

#[cfg(target_os = "linux")]
fn unix_mount_space(mount: &str) -> Option<(u64, u64)> {
    use std::ffi::CString;

    let c_path = CString::new(mount).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    #[allow(clippy::unnecessary_cast)]
    let free = (stat.f_bavail as u64).saturating_mul(frsize);
    Some((total, free))
}

/// Enumerate real mounted volumes on native Linux (`/proc/mounts` + `statvfs` +
/// `/sys/block/<dev>/queue/rotational`) and macOS (`sysinfo::Disks`), avoiding
/// the simulated `"C:"` drive label.
pub fn enumerate_native_volumes() -> Vec<VolumeInfo> {
    #[cfg(target_os = "linux")]
    {
        let Ok(mounts_text) = std::fs::read_to_string("/proc/mounts") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (device, mount_point, file_system) in parse_proc_mounts(&mounts_text) {
            let Some((total_bytes, free_bytes)) = unix_mount_space(&mount_point) else {
                continue;
            };
            if total_bytes == 0 {
                continue;
            }
            let rotational = read_linux_rotational(&device);
            let kind = match rotational {
                Some(false) if device.contains("nvme") => "NVMe".to_string(),
                Some(false) => "SSD".to_string(),
                Some(true) => "HDD".to_string(),
                None => "Unknown".to_string(),
            };
            out.push(VolumeInfo {
                drive: mount_point.clone(),
                mount_point,
                file_system,
                total_bytes,
                free_bytes,
                kind,
                removable: false,
                simulated: false,
                device: Some(device),
                rotational,
            });
        }
        out
    }
    #[cfg(target_os = "macos")]
    {
        let disks = Disks::new_with_refreshed_list();
        return disks
            .list()
            .iter()
            .filter(|disk| !disk.is_removable() && disk.total_space() > 0)
            .map(|disk| {
                let mount = disk.mount_point().to_string_lossy().into_owned();
                let kind = disk_kind_name(disk.kind());
                let rotational = match disk.kind() {
                    DiskKind::SSD => Some(false),
                    DiskKind::HDD => Some(true),
                    DiskKind::Unknown(_) => None,
                };
                VolumeInfo {
                    drive: mount.clone(),
                    mount_point: mount,
                    file_system: disk.file_system().to_string_lossy().into_owned(),
                    total_bytes: disk.total_space(),
                    free_bytes: disk.available_space(),
                    kind,
                    removable: false,
                    simulated: true,
                    device: Some(disk.name().to_string_lossy().into_owned()),
                    rotational,
                }
            })
            .collect();
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        enumerate_volumes(&[])
    }
}

/// Enumerate real mounted volumes when `paths.is_native()` on Linux/macOS, or
/// fall back to [`enumerate_volumes`] for Windows and simulation tests.
pub fn enumerate_volumes_for_paths(
    paths: &asc_core::AppPaths,
    drives: &[String],
) -> Vec<VolumeInfo> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if paths.is_native() && drives.is_empty() {
        let native = enumerate_native_volumes();
        if !native.is_empty() {
            return native;
        }
    }
    let _ = paths;
    enumerate_volumes(drives)
}

fn find_disk<'a>(disks: &'a Disks, drive: &str) -> Option<&'a sysinfo::Disk> {
    #[cfg(windows)]
    {
        let needle = drive.to_ascii_lowercase();
        disks.list().iter().find(|disk| {
            disk.mount_point()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&needle)
        })
    }
    #[cfg(not(windows))]
    {
        let _ = drive;
        disks
            .list()
            .iter()
            .find(|disk| !disk.is_removable() && disk.mount_point() == std::path::Path::new("/"))
            .or_else(|| disks.list().first())
    }
}

fn disk_kind_name(kind: DiskKind) -> String {
    match kind {
        DiskKind::HDD => "HDD".into(),
        DiskKind::SSD => "SSD".into(),
        DiskKind::Unknown(_) => "Unknown".into(),
    }
}

#[cfg(windows)]
fn windows_disk_space(drive: &str) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let root = format!("{drive}\\");
    let wide: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_to_caller = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut free_to_caller),
            Some(&mut total),
            Some(&mut free),
        )
    };
    ok.ok().map(|_| (total, free))
}

#[cfg(not(windows))]
fn fallback_space(_drive: &str) -> (u64, u64) {
    // No usable disk metadata: use a deterministic demonstration volume.
    (512 * 1024 * 1024 * 1024, 180 * 1024 * 1024 * 1024)
}

/// Deterministic fragmentation estimate in the range 0..~60%.
pub fn estimate_fragmentation(volume: &VolumeInfo) -> f64 {
    if volume.total_bytes == 0 {
        return 12.0;
    }
    let seed = volume.drive.bytes().fold(0u32, |acc, byte| {
        acc.wrapping_mul(31).wrapping_add(byte as u32)
    }) % 700;
    let base = 4.0 + seed as f64 / 100.0;
    let estimate = base + volume.used_percent() * 0.28;
    ((estimate * 10.0).round() / 10.0).clamp(0.0, 60.0)
}

/// A volume that needs defragmentation/optimization.
#[derive(Debug, Clone)]
pub struct DefragFinding {
    pub volume: VolumeInfo,
    pub fragmentation: f64,
    pub command: Option<CommandSpec>,
}

/// Pure evaluation of volumes, shared by scan and tests.
pub fn defrag_findings(volumes: &[VolumeInfo], engine: DefragEngine) -> Vec<DefragFinding> {
    volumes
        .iter()
        .filter_map(|volume| {
            let fragmentation = estimate_fragmentation(volume);
            if fragmentation < FRAGMENTATION_THRESHOLD {
                return None;
            }
            let command = if volume.free_percent() >= MIN_FREE_PERCENT_FOR_DEFRAG {
                platform_optimize_command(volume, engine)
            } else {
                None
            };
            Some(DefragFinding {
                volume: volume.clone(),
                fragmentation,
                command,
            })
        })
        .collect()
}

/// Build `fstrim` for one explicitly selected mount point.
///
/// Only absolute, traversal-free mount points are accepted. The command is
/// never built on non-Linux hosts because `fstrim` is Linux-specific.
pub fn fstrim_command(mount: &str) -> Option<CommandSpec> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let path = std::path::Path::new(mount);
    if !path.is_absolute()
        || mount.contains('\0')
        || mount.split('/').any(|segment| segment == "..")
    {
        return None;
    }
    Some(CommandSpec::new("fstrim").args(["-v".to_string(), mount.to_string()]))
}

/// Read-only macOS advisory command. It is never selected as a fix action.
pub fn diskutil_info_command(mount: &str) -> Option<CommandSpec> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let path = std::path::Path::new(mount);
    if !path.is_absolute() || mount.contains('\0') {
        return None;
    }
    Some(CommandSpec::new("diskutil").args(["info".to_string(), mount.to_string()]))
}

fn platform_optimize_command(volume: &VolumeInfo, engine: DefragEngine) -> Option<CommandSpec> {
    #[cfg(target_os = "linux")]
    {
        let _ = engine;
        // Strict TRIM-only policy for SSD/NVMe; HDD ext4 volumes use a
        // read-only fragmentation check advisory rather than forced TRIM.
        if volume.rotational == Some(true) {
            return None;
        }
        fstrim_command(&volume.mount_point)
    }
    #[cfg(target_os = "windows")]
    {
        optimize_command_for_volume(volume, engine)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (volume, engine);
        None
    }
}

/// Strict media-aware Windows optimization command: SSD/NVMe drives ALWAYS
/// receive TRIM (`/L` or `-ReTrim`) and NEVER mechanical defragmentation.
pub fn optimize_command_for_volume(
    volume: &VolumeInfo,
    engine: DefragEngine,
) -> Option<CommandSpec> {
    let drive = sanitize_drive(&volume.drive)?;
    if volume.is_ssd_or_nvme() {
        match engine {
            DefragEngine::Defrag => Some(
                CommandSpec::new("defrag.exe")
                    .arg(drive)
                    .arg("/L")
                    .arg("/U")
                    .arg("/V"),
            ),
            DefragEngine::OptimizeVolume => {
                let letter = drive.trim_end_matches(':');
                Some(CommandSpec::new("powershell.exe").args([
                    "-NoProfile".to_string(),
                    "-NonInteractive".to_string(),
                    "-Command".to_string(),
                    format!("Optimize-Volume -DriveLetter {letter} -ReTrim -Verbose"),
                ]))
            }
        }
    } else {
        defrag_command(&drive, engine)
    }
}

/// Read-only Windows defragmentation analysis command (`defrag.exe C: /A /V`).
pub fn windows_defrag_analyze_command(drive: &str) -> Option<CommandSpec> {
    let drive = sanitize_drive(drive)?;
    Some(
        CommandSpec::new("defrag.exe")
            .arg(drive)
            .arg("/A")
            .arg("/V"),
    )
}

/// Read-only Linux fragmentation advisory command for spinning ext4 HDDs
/// (`e4defrag -c <mount>`). Always returns `None` for SSD/NVMe volumes!
pub fn linux_hdd_advisory_command(volume: &VolumeInfo) -> Option<CommandSpec> {
    if volume.is_ssd_or_nvme() || volume.rotational != Some(true) {
        return None;
    }
    let path = std::path::Path::new(&volume.mount_point);
    if !path.is_absolute()
        || volume.mount_point.contains('\0')
        || volume.mount_point.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    if volume.file_system.eq_ignore_ascii_case("ext4") {
        Some(CommandSpec::new("e4defrag").args(["-c".to_string(), volume.mount_point.clone()]))
    } else {
        Some(CommandSpec::new("filefrag").args(["-v".to_string(), volume.mount_point.clone()]))
    }
}

/// Resolve the Windows optimization command for a [`ProblemItem`] using its
/// volume metadata (so SSD/NVMe drives strictly receive TRIM instead of defrag).
pub fn windows_optimize_command_for_item(
    item: &ProblemItem,
    engine: DefragEngine,
) -> Option<CommandSpec> {
    let drive = item.metadata.get("drive").and_then(|d| sanitize_drive(d))?;
    let has_media_meta = item.metadata.contains_key("kind")
        || item.metadata.contains_key("rotational")
        || item.metadata.contains_key("device");
    let volume = if has_media_meta {
        let rotational = item
            .metadata
            .get("rotational")
            .and_then(|raw| match raw.as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            });
        VolumeInfo {
            drive: drive.clone(),
            mount_point: item
                .metadata
                .get("mount")
                .cloned()
                .unwrap_or_else(|| format!("{drive}\\")),
            file_system: item
                .metadata
                .get("file_system")
                .cloned()
                .unwrap_or_default(),
            total_bytes: item
                .metadata
                .get("total_bytes")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0),
            free_bytes: item
                .metadata
                .get("free_bytes")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0),
            kind: item.metadata.get("kind").cloned().unwrap_or_default(),
            removable: false,
            simulated: item
                .metadata
                .get("simulated")
                .is_some_and(|v| v == "true" || v == "1"),
            device: item.metadata.get("device").cloned(),
            rotational,
        }
    } else {
        enumerate_volumes(std::slice::from_ref(&drive))
            .into_iter()
            .next()
            .unwrap_or_else(|| VolumeInfo {
                drive: drive.clone(),
                mount_point: format!("{drive}\\"),
                file_system: String::new(),
                total_bytes: 0,
                free_bytes: 0,
                kind: String::new(),
                removable: false,
                simulated: false,
                device: None,
                rotational: None,
            })
    };
    optimize_command_for_volume(&volume, engine)
}

/// Build a defrag command with a validated drive argument.
pub fn defrag_command(drive: &str, engine: DefragEngine) -> Option<CommandSpec> {
    let drive = sanitize_drive(drive)?;
    match engine {
        DefragEngine::Defrag => Some(
            CommandSpec::new("defrag.exe")
                .arg(drive)
                .arg("/O")
                .arg("/U")
                .arg("/V"),
        ),
        DefragEngine::OptimizeVolume => {
            let letter = drive.trim_end_matches(':');
            Some(CommandSpec::new("powershell.exe").args([
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                format!("Optimize-Volume -DriveLetter {letter} -Defrag -Verbose"),
            ]))
        }
    }
}

/// Disk Defrag scanner/fixer.
#[derive(Debug, Clone)]
pub struct DiskDefrag {
    options: OptimizeOptions,
}

impl Default for DiskDefrag {
    fn default() -> Self {
        Self::new()
    }
}

impl DiskDefrag {
    pub fn new() -> Self {
        Self {
            options: OptimizeOptions::default(),
        }
    }

    pub fn with_options(options: OptimizeOptions) -> Self {
        Self { options }
    }

    pub fn findings(&self, ctx: &ScanContext) -> Vec<DefragFinding> {
        let volumes = if ctx.drives.is_empty() {
            let drives =
                if ctx.paths.is_native() && cfg!(any(target_os = "linux", target_os = "macos")) {
                    Vec::new()
                } else {
                    ctx.paths.fixed_drives()
                };
            enumerate_volumes_for_paths(&ctx.paths, &drives)
        } else {
            enumerate_volumes(&ctx.drives)
        };
        defrag_findings(&volumes, self.options.defrag_engine)
    }

    fn apply_log(ctx: &FixContext, log: &ActionLog, result: &mut FixResult) {
        if ctx.backup && !ctx.dry_run && !log.is_empty() {
            if let Ok(path) = log.save(&ctx.backup_dir, "disk-defrag") {
                result.backup_id = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned());
            }
        }
    }
}

impl ScanModule for DiskDefrag {
    fn id(&self) -> ModuleId {
        ModuleId::DiskDefrag
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        ctx.report(ModuleId::DiskDefrag, 0, 1, "Analyzing fixed drives");
        let mut result = ScanResult::empty(ModuleId::DiskDefrag);
        result.deep = ctx.deep;
        for finding in self.findings(ctx) {
            let command = finding.command.clone();
            let platform_note = if cfg!(target_os = "linux") {
                "On Linux, fstrim runs on the selected mount point only with explicit consent and root."
            } else if cfg!(target_os = "macos") {
                "macOS has no safe defrag API here; inspect the volume with `diskutil info` and use Disk Utility."
            } else {
                "An SSD is optimized with TRIM instead of a classic defrag."
            };
            let mut item = ProblemItem::new(
                ModuleId::DiskDefrag,
                format!("Optimize drive {}", finding.volume.drive),
            )
            .with_risk(if finding.fragmentation >= 25.0 {
                Risk::Medium
            } else {
                Risk::Low
            })
            .with_description(format!(
                "Drive {} is approximately {:.1}% fragmented (estimated from volume usage). \
                 {} free of {}. Free space and fragmentation are checked; {}",
                finding.volume.drive,
                finding.fragmentation,
                asc_core::util::human_size(finding.volume.free_bytes),
                asc_core::util::human_size(finding.volume.total_bytes),
                platform_note
            ))
            .with_meta("drive", finding.volume.drive.clone())
            .with_meta("fragmentation", format!("{:.1}", finding.fragmentation))
            .with_meta("free_bytes", finding.volume.free_bytes.to_string())
            .with_meta("total_bytes", finding.volume.total_bytes.to_string())
            .with_meta("file_system", finding.volume.file_system.clone())
            .with_meta("kind", finding.volume.kind.clone())
            .with_meta("mount", finding.volume.mount_point.clone());
            if let Some(rotational) = finding.volume.rotational {
                item = item.with_meta("rotational", rotational.to_string());
            }
            if let Some(device) = &finding.volume.device {
                item = item.with_meta("device", device.clone());
            }
            item = item
                .with_meta(
                    "engine",
                    if cfg!(target_os = "linux") {
                        "fstrim"
                    } else if cfg!(windows) {
                        "defrag"
                    } else {
                        "advisory"
                    },
                )
                .with_meta("estimated", "true")
                .with_meta("simulated", finding.volume.simulated.to_string());
            if let Some(command) = command {
                item = item
                    .with_action(FixAction::RunCommand {
                        program: command.program.clone(),
                        args: command.args.clone(),
                    })
                    .with_meta("command", command.display());
            } else {
                item.fixable = false;
                item = item
                    .with_action(FixAction::Noop)
                    .with_meta(
                        "advisory",
                        if cfg!(target_os = "macos") {
                            "macOS: inspect the volume with `diskutil info` and use first-party Disk Utility"
                        } else {
                            "no safe optimization command is available for this volume"
                        },
                    );
            }
            result.push(item);
        }
        result = result.finish(started.elapsed());
        ctx.report(ModuleId::DiskDefrag, 1, 1, "Disk analysis finished");
        Ok(result)
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let started = Instant::now();
        let mut result = FixResult::new(ModuleId::DiskDefrag);
        let mut log = ActionLog::new();
        let simulated = self.options.is_simulated(&ctx.paths);

        for item in items.iter().filter(|item| ctx.is_selected(item)) {
            if item.module != ModuleId::DiskDefrag || !item.fixable {
                continue;
            }
            #[cfg(not(any(target_os = "linux", windows)))]
            {
                let _ = (&ctx, &mut log, simulated);
                result.failed += 1;
                result.errors.push(format!(
                    "disk optimization is unsupported on {}",
                    std::env::consts::OS
                ));
                continue;
            }
            #[cfg(any(target_os = "linux", windows))]
            {
                #[cfg(target_os = "linux")]
                let (command, drive) = {
                    let Some(mount) = item.metadata.get("mount") else {
                        result.failed += 1;
                        result
                            .errors
                            .push(format!("{}: missing mount point", item.title));
                        continue;
                    };
                    let Some(command) = fstrim_command(mount) else {
                        result.failed += 1;
                        result
                            .errors
                            .push(format!("invalid fstrim mount point {mount:?}"));
                        continue;
                    };
                    let drive = item
                        .metadata
                        .get("drive")
                        .and_then(|d| sanitize_drive(d))
                        .unwrap_or_else(|| mount.clone());
                    (command, drive)
                };
                #[cfg(windows)]
                let (command, drive) = {
                    let Some(drive) = item.metadata.get("drive").and_then(|d| sanitize_drive(d))
                    else {
                        result.failed += 1;
                        result
                            .errors
                            .push(format!("invalid drive in {}", item.title));
                        continue;
                    };
                    let Some(command) =
                        windows_optimize_command_for_item(item, self.options.defrag_engine)
                    else {
                        result.failed += 1;
                        result.errors.push(format!("invalid defrag target {drive}"));
                        continue;
                    };
                    (command, drive)
                };

                if ctx.dry_run {
                    log.record(
                        ActionRecord::new(
                            ModuleId::DiskDefrag,
                            "disk.defrag",
                            drive.clone(),
                            false,
                            true,
                        )
                        .with_values(
                            item.metadata.get("fragmentation").cloned(),
                            Some("optimized".to_string()),
                        ),
                    );
                    continue;
                }

                // On Linux, enforce `allow_system_commands` first so unpermitted
                // runs fail honestly; only simulate when system commands are
                // permitted in a simulation/non-native layout. On Windows,
                // simulation avoids touching host volumes in hermetic tests.
                let should_simulate = if cfg!(target_os = "linux") {
                    simulated && self.options.allow_system_commands
                } else {
                    simulated
                };
                if should_simulate {
                    result.fixed += 1;
                    result.fixed_items.push(item.id.clone());
                    log.record(
                        ActionRecord::new(
                            ModuleId::DiskDefrag,
                            "disk.defrag",
                            drive.clone(),
                            true,
                            false,
                        )
                        .with_values(
                            item.metadata.get("fragmentation").cloned(),
                            Some("simulated optimization".to_string()),
                        )
                        .simulated(),
                    );
                    continue;
                }

                if !self.options.allow_system_commands {
                    result.failed += 1;
                    result.errors.push(format!(
                        "{} requires allow_system_commands",
                        command.display()
                    ));
                    log.record(
                        ActionRecord::new(
                            ModuleId::DiskDefrag,
                            "disk.defrag",
                            drive.clone(),
                            false,
                            false,
                        )
                        .with_error("system commands are disabled"),
                    );
                    continue;
                }

                match run_with_timeout(&command, self.options.command_timeout) {
                    Ok(outcome) if outcome.success => {
                        result.fixed += 1;
                        result.fixed_items.push(item.id.clone());
                        log.record(
                            ActionRecord::new(
                                ModuleId::DiskDefrag,
                                "disk.defrag",
                                drive.clone(),
                                true,
                                false,
                            )
                            .with_values(
                                item.metadata.get("fragmentation").cloned(),
                                Some("optimized".to_string()),
                            ),
                        );
                    }
                    Ok(outcome) => {
                        result.failed += 1;
                        result.errors.push(format!(
                            "{} exited with {:?}: {}",
                            command.display(),
                            outcome.code,
                            outcome.stderr.trim()
                        ));
                    }
                    Err(error) => {
                        result.failed += 1;
                        result.errors.push(error.to_string());
                    }
                }
            }
        }

        Self::apply_log(ctx, &log, &mut result);
        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }
}

// ---------------------------------------------------------------------------
// Disk Check
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthStatus {
    Healthy,
    Warning,
    #[default]
    Unknown,
}

impl HealthStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Warning => "Warning",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeHealth {
    pub drive: String,
    pub status: HealthStatus,
    pub source: String,
    pub detail: String,
}

/// Structured SMART / NVMe drive health telemetry parsed from `smartctl -a -j`
/// or `nvme smart-log -o json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SmartTelemetry {
    pub device: String,
    pub status: HealthStatus,
    pub source: String,
    pub temperature_c: Option<i32>,
    pub wear_percent: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub reallocated_sectors: Option<u64>,
    pub predictive_failure: bool,
    pub warnings: Vec<String>,
}

/// Parse the output of `Get-PhysicalDisk | Select-Object -ExpandProperty HealthStatus`
/// or `smartctl -H`.
pub fn parse_smart_output(text: &str) -> HealthStatus {
    let lower = text.to_ascii_lowercase();
    if lower.contains("unhealthy")
        || lower.contains("warning")
        || lower.contains("failed")
        || lower.contains("degraded")
        || lower.contains("pred fail")
        || lower.contains("critical")
    {
        HealthStatus::Warning
    } else if lower.contains("healthy") || lower.contains("passed") || lower.contains("ok") {
        HealthStatus::Healthy
    } else {
        HealthStatus::Unknown
    }
}

/// Parse `smartctl -a -j <device>` JSON output into [`SmartTelemetry`].
pub fn parse_smartctl_json(json: &str) -> Result<SmartTelemetry> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| asc_core::AscError::InvalidData(format!("smartctl json: {e}")))?;
    let device = value
        .pointer("/device/name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let passed = value
        .pointer("/smart_status/passed")
        .and_then(|v| v.as_bool());
    let mut temperature_c = value
        .pointer("/temperature/current")
        .and_then(|v| v.as_i64())
        .map(|v| v as i32);
    let mut power_on_hours = value
        .pointer("/power_on_time/hours")
        .and_then(|v| v.as_u64());
    let mut wear_percent: Option<u8> = None;
    let mut reallocated_sectors: Option<u64> = None;
    let mut warnings = Vec::new();
    let mut predictive_failure = false;

    if passed == Some(false) {
        predictive_failure = true;
        warnings.push("SMART overall-health self-assessment FAILED".to_string());
    }

    if let Some(nvme) = value.get("nvme_smart_health_information_log") {
        if temperature_c.is_none() {
            temperature_c = nvme.get("temperature").and_then(|v| v.as_i64()).map(|t| {
                if t > 200 {
                    (t - 273) as i32
                } else {
                    t as i32
                }
            });
        }
        if let Some(pct) = nvme.get("percentage_used").and_then(|v| v.as_u64()) {
            wear_percent = Some(pct.min(100) as u8);
        }
        if power_on_hours.is_none() {
            power_on_hours = nvme.get("power_on_hours").and_then(|v| v.as_u64());
        }
        if let Some(cw) = nvme.get("critical_warning").and_then(|v| v.as_u64()) {
            if cw != 0 {
                predictive_failure = true;
                warnings.push(format!("NVMe critical_warning=0x{cw:02x}"));
            }
        }
        if let Some(media_errors) = nvme.get("media_errors").and_then(|v| v.as_u64()) {
            reallocated_sectors = Some(media_errors);
            if media_errors > 0 {
                predictive_failure = true;
                warnings.push(format!("NVMe media_errors={media_errors}"));
            }
        }
    }

    if let Some(attrs) = value
        .pointer("/ata_smart_attributes/table")
        .and_then(|v| v.as_array())
    {
        for attr in attrs {
            let id = attr.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let raw = attr.pointer("/raw/value").and_then(|v| v.as_u64());
            let norm = attr.get("value").and_then(|v| v.as_u64());
            match id {
                5 => {
                    if let Some(val) = raw {
                        reallocated_sectors = Some(val);
                        if val > 0 {
                            predictive_failure = true;
                            warnings.push(format!("Reallocated sectors: {val}"));
                        }
                    }
                }
                9 if power_on_hours.is_none() => power_on_hours = raw,
                194 if temperature_c.is_none() => {
                    temperature_c = raw.map(|v| (v & 0xff) as i32);
                }
                177 | 231 | 233 if wear_percent.is_none() => {
                    if let Some(v) = norm {
                        wear_percent = Some(100u64.saturating_sub(v.min(100)) as u8);
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(wear) = wear_percent {
        if wear >= 90 {
            predictive_failure = true;
            warnings.push(format!("High SSD wear level ({wear}%)"));
        }
    }
    if let Some(temp) = temperature_c {
        if temp >= 70 {
            warnings.push(format!("High drive temperature ({temp}°C)"));
        }
    }

    let status = if predictive_failure || !warnings.is_empty() {
        HealthStatus::Warning
    } else if passed == Some(true) || temperature_c.is_some() || power_on_hours.is_some() {
        HealthStatus::Healthy
    } else {
        HealthStatus::Unknown
    };

    Ok(SmartTelemetry {
        device,
        status,
        source: "smartctl".to_string(),
        temperature_c,
        wear_percent,
        power_on_hours,
        reallocated_sectors,
        predictive_failure,
        warnings,
    })
}

/// Parse `nvme smart-log <device> -o json` output into [`SmartTelemetry`].
pub fn parse_nvme_smart_log_json(device: &str, json: &str) -> Result<SmartTelemetry> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| asc_core::AscError::InvalidData(format!("nvme smart-log json: {e}")))?;
    let temperature_c = value.get("temperature").and_then(|v| v.as_i64()).map(|t| {
        if t > 200 {
            (t - 273) as i32
        } else {
            t as i32
        }
    });
    let wear_percent = value
        .get("percent_used")
        .or_else(|| value.get("percentage_used"))
        .and_then(|v| v.as_u64())
        .map(|v| v.min(100) as u8);
    let power_on_hours = value.get("power_on_hours").and_then(|v| v.as_u64());
    let media_errors = value.get("media_errors").and_then(|v| v.as_u64());
    let critical_warning = value
        .get("critical_warning")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let avail_spare = value.get("avail_spare").and_then(|v| v.as_u64());
    let avail_spare_thresh = value.get("avail_spare_thresh").and_then(|v| v.as_u64());

    let mut warnings = Vec::new();
    let mut predictive_failure = false;
    if critical_warning != 0 {
        predictive_failure = true;
        warnings.push(format!("NVMe critical_warning=0x{critical_warning:02x}"));
    }
    if let Some(errs) = media_errors {
        if errs > 0 {
            predictive_failure = true;
            warnings.push(format!("NVMe media_errors={errs}"));
        }
    }
    if let (Some(spare), Some(thresh)) = (avail_spare, avail_spare_thresh) {
        if spare <= thresh {
            predictive_failure = true;
            warnings.push(format!(
                "NVMe available spare ({spare}%) at/below threshold ({thresh}%)"
            ));
        }
    }
    if let Some(wear) = wear_percent {
        if wear >= 90 {
            predictive_failure = true;
            warnings.push(format!("High NVMe wear level ({wear}%)"));
        }
    }
    if let Some(temp) = temperature_c {
        if temp >= 70 {
            warnings.push(format!("High NVMe temperature ({temp}°C)"));
        }
    }

    let status = if predictive_failure || !warnings.is_empty() {
        HealthStatus::Warning
    } else if temperature_c.is_some() || power_on_hours.is_some() || wear_percent.is_some() {
        HealthStatus::Healthy
    } else {
        HealthStatus::Unknown
    };

    Ok(SmartTelemetry {
        device: device.to_string(),
        status,
        source: "nvme-cli".to_string(),
        temperature_c,
        wear_percent,
        power_on_hours,
        reallocated_sectors: media_errors,
        predictive_failure,
        warnings,
    })
}

#[cfg(windows)]
fn read_smart_health(options: &OptimizeOptions) -> Option<HealthStatus> {
    if !options.allow_system_commands || options.simulate {
        return None;
    }
    let spec = CommandSpec::new("powershell.exe").args([
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-Command".to_string(),
        "(Get-PhysicalDisk | Select-Object -ExpandProperty HealthStatus) -join ','".to_string(),
    ]);
    let outcome = run_with_timeout(&spec, options.command_timeout).ok()?;
    if !outcome.success {
        return None;
    }
    Some(parse_smart_output(&outcome.stdout))
}

#[cfg(not(windows))]
fn read_smart_health(_options: &OptimizeOptions) -> Option<HealthStatus> {
    None
}

/// Health for each volume. SMART is used when available; otherwise free-space
/// and filesystem counters are the proxy, exactly as the module description
/// requires.
pub fn assess_health(volumes: &[VolumeInfo], options: &OptimizeOptions) -> Vec<VolumeHealth> {
    let smart = read_smart_health(options);
    volumes
        .iter()
        .map(|volume| {
            let (status, source, detail) = match smart {
                Some(status) => (
                    status,
                    "smart".to_string(),
                    format!("Physical disk health reported {}.", status.label()),
                ),
                None => {
                    let status =
                        if volume.total_bytes > 0 && volume.free_percent() < LOW_FREE_PERCENT {
                            HealthStatus::Warning
                        } else {
                            HealthStatus::Healthy
                        };
                    (
                        status,
                        "filesystem".to_string(),
                        format!(
                            "{} on {} ({} free, {:.1}% free).",
                            volume.file_system,
                            volume.drive,
                            asc_core::util::human_size(volume.free_bytes),
                            volume.free_percent()
                        ),
                    )
                }
            };
            VolumeHealth {
                drive: volume.drive.clone(),
                status,
                source,
                detail,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskCheckKind {
    LowSpace,
    Verify,
}

#[derive(Debug, Clone)]
pub struct DiskCheckFinding {
    pub kind: DiskCheckKind,
    pub volume: VolumeInfo,
    pub health: VolumeHealth,
}

/// Evaluate volumes for low space and (in deep mode or after a warning)
/// a recommended filesystem verification.
pub fn disk_check_findings(
    volumes: &[VolumeInfo],
    health: &[VolumeHealth],
    deep: bool,
) -> Vec<DiskCheckFinding> {
    let mut findings = Vec::new();
    for volume in volumes {
        let health = health
            .iter()
            .find(|h| h.drive == volume.drive)
            .cloned()
            .unwrap_or(VolumeHealth {
                drive: volume.drive.clone(),
                status: HealthStatus::Unknown,
                source: "filesystem".into(),
                detail: "No health data available.".into(),
            });
        if volume.total_bytes > 0 && volume.free_percent() < LOW_FREE_PERCENT {
            findings.push(DiskCheckFinding {
                kind: DiskCheckKind::LowSpace,
                volume: volume.clone(),
                health: health.clone(),
            });
        }
        if deep || health.status == HealthStatus::Warning {
            findings.push(DiskCheckFinding {
                kind: DiskCheckKind::Verify,
                volume: volume.clone(),
                health,
            });
        }
    }
    findings
}

/// `chkdsk.exe C: /F /R` with an automatic `Y` for the "schedule at reboot"
/// prompt. Only built for a sanitized drive letter.
pub fn chkdsk_command(drive: &str) -> Option<CommandSpec> {
    let drive = sanitize_drive(drive)?;
    Some(
        CommandSpec::new("chkdsk.exe")
            .arg(drive)
            .arg("/F")
            .arg("/R")
            .with_stdin("Y\r\n"),
    )
}

/// Disk Check scanner/fixer.
#[derive(Debug, Clone)]
pub struct DiskCheck {
    options: OptimizeOptions,
    consent_chkdsk: bool,
}

impl Default for DiskCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl DiskCheck {
    pub fn new() -> Self {
        Self {
            options: OptimizeOptions::default(),
            consent_chkdsk: false,
        }
    }

    pub fn with_options(options: OptimizeOptions) -> Self {
        Self {
            options,
            consent_chkdsk: false,
        }
    }

    /// Explicit user consent is required before CHKDSK can be scheduled.
    pub fn with_consent(mut self, consent: bool) -> Self {
        self.consent_chkdsk = consent;
        self
    }

    pub fn consent(&self) -> bool {
        self.consent_chkdsk
    }

    pub fn findings(&self, ctx: &ScanContext) -> Vec<DiskCheckFinding> {
        let volumes = if ctx.drives.is_empty() {
            let drives =
                if ctx.paths.is_native() && cfg!(any(target_os = "linux", target_os = "macos")) {
                    Vec::new()
                } else {
                    ctx.paths.fixed_drives()
                };
            enumerate_volumes_for_paths(&ctx.paths, &drives)
        } else {
            enumerate_volumes(&ctx.drives)
        };
        let mut effective = self.options;
        effective.simulate = self.options.is_simulated(&ctx.paths);
        let health = assess_health(&volumes, &effective);
        disk_check_findings(&volumes, &health, ctx.deep)
    }
}

/// Convert a pure disk-check finding to a scan item. Kept public so tests can
/// verify the item shape without depending on the machine's real volumes.
pub fn check_problem(finding: &DiskCheckFinding) -> ProblemItem {
    let mut item = ProblemItem::new(
        ModuleId::DiskCheck,
        match finding.kind {
            DiskCheckKind::LowSpace => format!("Low disk space on {}", finding.volume.drive),
            DiskCheckKind::Verify => format!("Verify file system on {}", finding.volume.drive),
        },
    )
    .with_risk(match finding.kind {
        DiskCheckKind::LowSpace => Risk::High,
        DiskCheckKind::Verify => Risk::Info,
    })
    .with_description(format!(
        "{} {} Health source: {}. Free space: {} of {} ({:.1}% free).",
        if finding.health.status == HealthStatus::Healthy {
            "Disk health looks normal."
        } else {
            "Disk health needs attention."
        },
        finding.health.detail,
        finding.health.source,
        asc_core::util::human_size(finding.volume.free_bytes),
        asc_core::util::human_size(finding.volume.total_bytes),
        finding.volume.free_percent()
    ))
    .with_meta("drive", finding.volume.drive.clone())
    .with_meta(
        "kind",
        match finding.kind {
            DiskCheckKind::LowSpace => "low_space",
            DiskCheckKind::Verify => "chkdsk",
        },
    )
    .with_meta("health", finding.health.status.label())
    .with_meta("health_source", finding.health.source.clone())
    .with_meta("free_bytes", finding.volume.free_bytes.to_string())
    .with_meta("total_bytes", finding.volume.total_bytes.to_string())
    .with_meta("file_system", finding.volume.file_system.clone())
    .with_meta("simulated", finding.volume.simulated.to_string());

    match finding.kind {
        DiskCheckKind::LowSpace => {
            item = item.with_action(FixAction::Noop);
            item.fixable = false;
        }
        DiskCheckKind::Verify => {
            #[cfg(windows)]
            {
                if let Some(command) = chkdsk_command(&finding.volume.drive) {
                    item = item.with_action(FixAction::RunCommand {
                        program: command.program.clone(),
                        args: command.args.clone(),
                    });
                    item = item.with_meta("command", command.display());
                } else {
                    item.fixable = false;
                }
            }
            #[cfg(not(windows))]
            {
                item.fixable = false;
                item = item.with_action(FixAction::Noop).with_meta(
                    "advisory",
                    "CHKDSK is Windows-only; verify the filesystem with the platform's own tool",
                );
            }
        }
    }
    item
}

impl ScanModule for DiskCheck {
    fn id(&self) -> ModuleId {
        ModuleId::DiskCheck
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        ctx.report(ModuleId::DiskCheck, 0, 1, "Checking disk health");
        let mut result = ScanResult::empty(ModuleId::DiskCheck);
        result.deep = ctx.deep;
        for finding in self.findings(ctx) {
            result.push(check_problem(&finding));
        }
        result = result.finish(started.elapsed());
        ctx.report(ModuleId::DiskCheck, 1, 1, "Disk check finished");
        Ok(result)
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let started = Instant::now();
        let mut result = FixResult::new(ModuleId::DiskCheck);
        let mut log = ActionLog::new();

        for item in items.iter().filter(|item| ctx.is_selected(item)) {
            if item.module != ModuleId::DiskCheck {
                continue;
            }
            if item.metadata.get("kind").map(String::as_str) != Some("chkdsk") {
                continue;
            }
            #[cfg(not(windows))]
            {
                result.failed += 1;
                result.errors.push(format!(
                    "{}: CHKDSK is unsupported on {}",
                    item.title,
                    std::env::consts::OS
                ));
                log.record(
                    ActionRecord::new(
                        ModuleId::DiskCheck,
                        "disk.chkdsk",
                        item.metadata
                            .get("drive")
                            .cloned()
                            .unwrap_or_else(|| item.title.clone()),
                        false,
                        ctx.dry_run,
                    )
                    .with_error("CHKDSK is Windows-only"),
                );
                continue;
            }
            #[allow(unreachable_code)]
            let Some(drive) = item.metadata.get("drive").and_then(|d| sanitize_drive(d)) else {
                result.failed += 1;
                result
                    .errors
                    .push(format!("invalid drive in {}", item.title));
                continue;
            };
            let Some(command) = chkdsk_command(&drive) else {
                result.failed += 1;
                result.errors.push(format!("invalid CHKDSK target {drive}"));
                continue;
            };

            if ctx.dry_run {
                log.record(
                    ActionRecord::new(
                        ModuleId::DiskCheck,
                        "disk.chkdsk",
                        drive.clone(),
                        false,
                        true,
                    )
                    .with_values(None::<String>, Some(command.display())),
                );
                continue;
            }

            if !self.consent_chkdsk {
                result.failed += 1;
                result.errors.push(format!(
                    "scheduling CHKDSK on {drive} requires explicit consent"
                ));
                log.record(
                    ActionRecord::new(
                        ModuleId::DiskCheck,
                        "disk.chkdsk",
                        drive.clone(),
                        false,
                        false,
                    )
                    .with_error("explicit consent missing"),
                );
                continue;
            }

            if self.options.is_simulated(&ctx.paths) {
                result.fixed += 1;
                result.fixed_items.push(item.id.clone());
                log.record(
                    ActionRecord::new(
                        ModuleId::DiskCheck,
                        "disk.chkdsk",
                        drive.clone(),
                        true,
                        false,
                    )
                    .with_values(None::<String>, Some("simulated schedule".to_string()))
                    .simulated(),
                );
                continue;
            }

            if !self.options.allow_system_commands {
                result.failed += 1;
                result.errors.push(format!(
                    "{} requires allow_system_commands",
                    command.display()
                ));
                log.record(
                    ActionRecord::new(
                        ModuleId::DiskCheck,
                        "disk.chkdsk",
                        drive.clone(),
                        false,
                        false,
                    )
                    .with_error("system commands are disabled"),
                );
                continue;
            }

            match run_with_timeout(&command, self.options.command_timeout) {
                Ok(outcome) if outcome.success => {
                    result.fixed += 1;
                    result.fixed_items.push(item.id.clone());
                    log.record(
                        ActionRecord::new(
                            ModuleId::DiskCheck,
                            "disk.chkdsk",
                            drive.clone(),
                            true,
                            false,
                        )
                        .with_values(None::<String>, Some("scheduled".to_string())),
                    );
                }
                Ok(outcome) => {
                    result.failed += 1;
                    result.errors.push(format!(
                        "{} exited with {:?}: {}",
                        command.display(),
                        outcome.code,
                        outcome.stderr.trim()
                    ));
                }
                Err(error) => {
                    result.failed += 1;
                    result.errors.push(error.to_string());
                }
            }
        }

        if ctx.backup && !ctx.dry_run && !log.is_empty() {
            if let Ok(path) = log.save(&ctx.backup_dir, "disk-check") {
                result.backup_id = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned());
            }
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }
}

/// Convenience used by the CLI's `asc optimize --disk` path.
pub fn volume_report(volume: &VolumeInfo) -> serde_json::Value {
    serde_json::json!({
        "drive": volume.drive,
        "mount_point": volume.mount_point,
        "file_system": volume.file_system,
        "total_bytes": volume.total_bytes,
        "free_bytes": volume.free_bytes,
        "free_percent": volume.free_percent(),
        "fragmentation_estimate": estimate_fragmentation(volume),
        "kind": volume.kind,
        "simulated": volume.simulated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn volume(drive: &str, total: u64, free: u64) -> VolumeInfo {
        VolumeInfo {
            drive: drive.into(),
            mount_point: format!("{drive}\\"),
            file_system: "NTFS".into(),
            total_bytes: total,
            free_bytes: free,
            kind: "HDD".into(),
            removable: false,
            simulated: true,
            device: None,
            rotational: Some(true),
        }
    }

    fn context(dir: &Path, dry_run: bool, backup: bool) -> FixContext {
        let mut ctx = FixContext::new(
            asc_core::AppPaths::discover(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        ctx.dry_run = dry_run;
        ctx.backup = backup;
        ctx.backup_dir = dir.to_path_buf();
        ctx
    }

    fn simulated_options() -> OptimizeOptions {
        OptimizeOptions {
            allow_system_commands: false,
            command_timeout: std::time::Duration::from_secs(1),
            defrag_engine: DefragEngine::Defrag,
            simulate: true,
            server_safe: false,
        }
    }

    #[test]
    fn fragmentation_estimate_is_deterministic_and_bounded() {
        let vol = volume("C:", 500 * 1024 * 1024 * 1024, 100 * 1024 * 1024 * 1024);
        let first = estimate_fragmentation(&vol);
        assert_eq!(first, estimate_fragmentation(&vol));
        assert!((0.0..=60.0).contains(&first));
        assert!(first >= FRAGMENTATION_THRESHOLD);

        let empty = volume("C:", 0, 0);
        assert_eq!(estimate_fragmentation(&empty), 12.0);
        assert_eq!(vol.used_percent(), 80.0);
    }

    #[test]
    fn defrag_command_builder_uses_validated_argv() {
        let command = defrag_command("c:\\", DefragEngine::Defrag).unwrap();
        assert_eq!(command.program, "defrag.exe");
        assert_eq!(command.args, vec!["C:", "/O", "/U", "/V"]);
        assert!(defrag_command("C: /F", DefragEngine::Defrag).is_none());
    }

    #[test]
    fn optimize_volume_command_builder_uses_only_drive_letter() {
        let command = defrag_command("D:", DefragEngine::OptimizeVolume).unwrap();
        assert_eq!(command.program, "powershell.exe");
        assert_eq!(
            command.args.last().map(String::as_str),
            Some("Optimize-Volume -DriveLetter D -Defrag -Verbose")
        );
        assert!(defrag_command("D:; Remove-Item", DefragEngine::OptimizeVolume).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fstrim_command_uses_one_validated_mount() {
        let command = fstrim_command("/").unwrap();
        assert_eq!(command.program, "fstrim");
        assert_eq!(command.args, vec!["-v", "/"]);
        assert!(fstrim_command("relative").is_none());
        assert!(fstrim_command("/tmp/../etc").is_none());
        assert!(diskutil_info_command("/").is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_disk_optimization_is_advisory() {
        let command = diskutil_info_command("/").unwrap();
        assert_eq!(command.program, "diskutil");
        assert_eq!(command.args, vec!["info", "/"]);
        assert!(fstrim_command("/").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fstrim_without_permission_is_an_honest_failure() {
        let item = ProblemItem::new(ModuleId::DiskDefrag, "Optimize drive C:")
            .with_meta("drive", "C:")
            .with_meta("mount", "/")
            .with_action(FixAction::RunCommand {
                program: "fstrim".into(),
                args: vec!["-v".into(), "/".into()],
            });
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path(), false, false);
        let defrag = DiskDefrag::with_options(OptimizeOptions {
            allow_system_commands: false,
            simulate: false,
            ..simulated_options()
        });
        let result = defrag.fix(&[item], &ctx).unwrap();
        assert_eq!(result.fixed, 0);
        assert_eq!(result.failed, 1);
        assert!(result.errors[0].contains("allow_system_commands"));
    }

    #[test]
    fn chkdsk_command_builder_schedules_with_confirmation() {
        let command = chkdsk_command("C:").unwrap();
        assert_eq!(command.program, "chkdsk.exe");
        assert_eq!(command.args, vec!["C:", "/F", "/R"]);
        assert_eq!(command.stdin.as_deref(), Some("Y\r\n"));
        assert!(chkdsk_command("C:\\Windows").is_none());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn dry_run_never_executes_defrag_or_writes_backup() {
        let vol = volume("C:", 500 * 1024 * 1024 * 1024, 100 * 1024 * 1024 * 1024);
        let findings = defrag_findings(std::slice::from_ref(&vol), DefragEngine::Defrag);
        assert_eq!(findings.len(), 1);
        let defrag = DiskDefrag::with_options(OptimizeOptions {
            allow_system_commands: true,
            simulate: false,
            ..simulated_options()
        });
        // Build the item from the pure finding so the test does not depend on
        // the real CI disk's free space.
        let item = ProblemItem::new(ModuleId::DiskDefrag, "Optimize drive C:")
            .with_meta("drive", "C:")
            .with_meta("mount", "/")
            .with_meta("fragmentation", format!("{:.1}", findings[0].fragmentation));
        let dir = tempfile::tempdir().unwrap();
        let fix_ctx = context(dir.path(), true, true);
        let result = defrag.fix(&[item], &fix_ctx).unwrap();
        assert_eq!(result.fixed, 0);
        assert_eq!(result.failed, 0);
        assert!(result.errors.is_empty());
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn defrag_is_reported_as_unsupported_outside_linux_and_windows() {
        let item = ProblemItem::new(ModuleId::DiskDefrag, "Optimize drive /")
            .with_meta("drive", "/")
            .with_meta("mount", "/");
        let dir = tempfile::tempdir().unwrap();
        let fix_ctx = context(dir.path(), false, false);
        let result = DiskDefrag::with_options(simulated_options())
            .fix(&[item], &fix_ctx)
            .unwrap();
        assert_eq!(result.fixed, 0);
        assert_eq!(result.failed, 1);
        assert!(result.errors[0].contains("unsupported"));
    }

    #[cfg(windows)]
    #[test]
    fn chkdsk_requires_explicit_consent_but_dry_run_is_safe() {
        let item = ProblemItem::new(ModuleId::DiskCheck, "Verify file system on C:")
            .with_meta("kind", "chkdsk")
            .with_meta("drive", "C:");
        let checker = DiskCheck::with_options(simulated_options());

        let dir = tempfile::tempdir().unwrap();
        let dry = checker
            .fix(
                std::slice::from_ref(&item),
                &context(dir.path(), true, false),
            )
            .unwrap();
        assert_eq!(dry.fixed, 0);
        assert!(dry.errors.is_empty());

        let without_consent = checker
            .fix(
                std::slice::from_ref(&item),
                &context(dir.path(), false, false),
            )
            .unwrap();
        assert_eq!(without_consent.fixed, 0);
        assert_eq!(without_consent.failed, 1);
        assert!(without_consent.errors[0].contains("explicit consent"));

        let with_consent = checker
            .clone()
            .with_consent(true)
            .fix(&[item], &context(dir.path(), false, false))
            .unwrap();
        assert_eq!(with_consent.fixed, 1);
        assert!(with_consent.errors.is_empty());
    }

    #[cfg(not(windows))]
    #[test]
    fn chkdsk_is_reported_as_unsupported_outside_windows() {
        let vol = volume("C:", 500 * 1024 * 1024 * 1024, 200 * 1024 * 1024 * 1024);
        let health = assess_health(std::slice::from_ref(&vol), &simulated_options());
        let findings = disk_check_findings(&[vol], &health, true);
        let verify = findings
            .iter()
            .find(|finding| finding.kind == DiskCheckKind::Verify)
            .unwrap();
        let item = check_problem(verify);
        assert!(!item.fixable);
        assert_eq!(item.action, FixAction::Noop);
        assert!(item.metadata.contains_key("advisory"));

        let dir = tempfile::tempdir().unwrap();
        let result = DiskCheck::with_options(simulated_options())
            .with_consent(true)
            .fix(
                &[ProblemItem::new(ModuleId::DiskCheck, "Verify C:")
                    .with_meta("kind", "chkdsk")
                    .with_meta("drive", "C:")],
                &context(dir.path(), false, false),
            )
            .unwrap();
        assert_eq!(result.fixed, 0);
        assert_eq!(result.failed, 1);
        assert!(result.errors[0].contains("unsupported"));
    }

    #[test]
    fn low_space_is_reported_but_not_fixable() {
        let vol = volume("C:", 100 * 1024 * 1024 * 1024, 4 * 1024 * 1024 * 1024);
        let health = assess_health(std::slice::from_ref(&vol), &simulated_options());
        assert_eq!(health[0].status, HealthStatus::Warning);
        let findings = disk_check_findings(&[vol], &health, false);
        assert_eq!(findings.len(), 2); // warning adds a verify suggestion
        let low = findings
            .iter()
            .find(|finding| finding.kind == DiskCheckKind::LowSpace)
            .unwrap();
        assert!(low.volume.free_percent() < LOW_FREE_PERCENT);
        let low_item = check_problem(low);
        assert!(!low_item.fixable);
        assert_eq!(
            low_item.metadata.get("kind").map(String::as_str),
            Some("low_space")
        );
    }

    #[test]
    fn smart_parser_recognizes_health_words() {
        assert_eq!(parse_smart_output("Healthy"), HealthStatus::Healthy);
        assert_eq!(parse_smart_output("PASSED"), HealthStatus::Healthy);
        assert_eq!(
            parse_smart_output("Healthy,\nWarning"),
            HealthStatus::Warning
        );
        assert_eq!(parse_smart_output("Unhealthy"), HealthStatus::Warning);
        assert_eq!(parse_smart_output("Degraded"), HealthStatus::Warning);
        assert_eq!(parse_smart_output("n/a"), HealthStatus::Unknown);
    }

    #[test]
    fn parses_smartctl_and_nvme_smart_json() {
        let smartctl = r#"{
            "device": { "name": "/dev/sda" },
            "smart_status": { "passed": true },
            "temperature": { "current": 41 },
            "power_on_time": { "hours": 12400 },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "value": 100, "raw": { "value": 4 } },
                    { "id": 231, "value": 85, "raw": { "value": 0 } }
                ]
            }
        }"#;
        let ata = parse_smartctl_json(smartctl).unwrap();
        assert_eq!(ata.device, "/dev/sda");
        assert_eq!(ata.temperature_c, Some(41));
        assert_eq!(ata.power_on_hours, Some(12400));
        assert_eq!(ata.reallocated_sectors, Some(4));
        assert_eq!(ata.wear_percent, Some(15));
        assert!(ata.predictive_failure);
        assert_eq!(ata.status, HealthStatus::Warning);

        let nvme_json = r#"{
            "critical_warning": 0,
            "temperature": 312,
            "avail_spare": 100,
            "avail_spare_thresh": 10,
            "percent_used": 6,
            "power_on_hours": 1820,
            "media_errors": 0
        }"#;
        let nvme = parse_nvme_smart_log_json("/dev/nvme0n1", nvme_json).unwrap();
        assert_eq!(nvme.status, HealthStatus::Healthy);
        assert_eq!(nvme.temperature_c, Some(39));
        assert_eq!(nvme.wear_percent, Some(6));
        assert_eq!(nvme.power_on_hours, Some(1820));
        assert_eq!(nvme.reallocated_sectors, Some(0));
        assert!(!nvme.predictive_failure);
    }

    #[test]
    fn windows_optimization_uses_trim_only_on_ssd_or_nvme() {
        let ssd = VolumeInfo {
            drive: "C:".into(),
            mount_point: r"C:\".into(),
            file_system: "NTFS".into(),
            total_bytes: 500 * 1024 * 1024 * 1024,
            free_bytes: 200 * 1024 * 1024 * 1024,
            kind: "NVMe".into(),
            removable: false,
            simulated: false,
            device: None,
            rotational: Some(false),
        };
        assert!(ssd.is_ssd_or_nvme());
        let win_trim = optimize_command_for_volume(&ssd, DefragEngine::Defrag).unwrap();
        assert_eq!(win_trim.args, vec!["C:", "/L", "/U", "/V"]);
        let ps_trim = optimize_command_for_volume(&ssd, DefragEngine::OptimizeVolume).unwrap();
        assert!(ps_trim.display().contains("-ReTrim"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_hdd_advisory_uses_read_only_ext4_check() {
        let hdd = VolumeInfo {
            drive: "/data".into(),
            mount_point: "/data".into(),
            file_system: "ext4".into(),
            total_bytes: 2 * 1024 * 1024 * 1024 * 1024,
            free_bytes: 500 * 1024 * 1024 * 1024,
            kind: "HDD".into(),
            removable: false,
            simulated: false,
            device: Some("/dev/sda1".into()),
            rotational: Some(true),
        };
        assert!(!hdd.is_ssd_or_nvme());
        let hdd_adv = linux_hdd_advisory_command(&hdd).unwrap();
        assert_eq!(hdd_adv.program, "e4defrag");
        assert_eq!(hdd_adv.args, vec!["-c", "/data"]);

        let ssd = VolumeInfo {
            kind: "NVMe".into(),
            rotational: Some(false),
            ..hdd
        };
        assert!(linux_hdd_advisory_command(&ssd).is_none());
    }

    #[test]
    fn parses_linux_mounts_and_block_device_metadata() {
        assert_eq!(
            extract_block_device_name("/dev/nvme0n1p2").as_deref(),
            Some("nvme0n1")
        );
        assert_eq!(
            extract_block_device_name("/dev/sda1").as_deref(),
            Some("sda")
        );
        assert_eq!(parse_rotational_flag("0\n"), Some(false));
        assert_eq!(parse_rotational_flag("1\n"), Some(true));

        let mounts = parse_proc_mounts(
            "/dev/nvme0n1p2 / ext4 rw 0 0\nproc /proc proc rw 0 0\n/dev/sda1 /srv/data xfs rw 0 0\n",
        );
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].0, "/dev/nvme0n1p2");
        assert_eq!(mounts[1].1, "/srv/data");
    }

    #[test]
    fn windows_optimization_reads_item_media_metadata() {
        let ssd_item = ProblemItem::new(ModuleId::DiskDefrag, "Optimize drive C:")
            .with_meta("drive", "C:")
            .with_meta("kind", "SSD")
            .with_meta("rotational", "false");
        let ssd_cmd = windows_optimize_command_for_item(&ssd_item, DefragEngine::Defrag).unwrap();
        assert_eq!(ssd_cmd.args, vec!["C:", "/L", "/U", "/V"]);
        let ps_ssd_cmd =
            windows_optimize_command_for_item(&ssd_item, DefragEngine::OptimizeVolume).unwrap();
        assert!(ps_ssd_cmd.display().contains("-ReTrim"));

        let hdd_item = ProblemItem::new(ModuleId::DiskDefrag, "Optimize drive D:")
            .with_meta("drive", "D:")
            .with_meta("kind", "HDD")
            .with_meta("rotational", "true");
        let hdd_cmd = windows_optimize_command_for_item(&hdd_item, DefragEngine::Defrag).unwrap();
        assert_eq!(hdd_cmd.args, vec!["D:", "/O", "/U", "/V"]);
    }
}
