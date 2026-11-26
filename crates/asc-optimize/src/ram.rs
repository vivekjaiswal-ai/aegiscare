//! RAM cleaning module (`wmRamClean`).
//!
//! The scanner samples physical memory with `sysinfo` and reports two kinds of
//! candidates:
//!
//! * working sets of a curated list of safe, non-critical user processes;
//! * cached/standby memory that Windows can reclaim on demand (informational).
//!
//! The Windows fix opens each selected process with the minimum rights and
//! calls `EmptyWorkingSet` (falling back to `SetProcessWorkingSetSize`). The
//! process name is re-checked immediately before trimming to avoid acting on a
//! recycled PID. Critical processes are always excluded. Non-Windows builds
//! simulate the operation.

use std::time::Instant;

use serde::{Deserialize, Serialize};

use asc_core::model::{FixAction, ScanModule};
use asc_core::{
    FixContext, FixResult, ModuleId, ProblemItem, Result, Risk, ScanContext, ScanResult,
};
use sysinfo::{MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System};

use crate::action_log::{ActionLog, ActionRecord};
use crate::settings::backup_path;
use crate::OptimizeOptions;

/// A safe process is only considered when its working set exceeds this value.
pub const MIN_WORKING_SET_BYTES: u64 = 32 * 1024 * 1024;
/// Trimming a working set moves pages to standby; half of it is a conservative
/// estimate of the memory the system can immediately reuse.
pub const WORKING_SET_RECLAIM_DIVISOR: u64 = 2;
/// No single process is credited with more than this much reclaimable memory.
pub const MAX_RECLAIM_PER_PROCESS: u64 = 512 * 1024 * 1024;
/// Report at most this many process candidates per scan.
pub const MAX_CANDIDATES: usize = 32;

/// Critical Windows, Linux and macOS processes that must never be trimmed.
pub const PROTECTED_PROCESSES: &[&str] = &[
    // Windows critical system processes
    "system",
    "system idle process",
    "idle",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "conhost.exe",
    "spoolsv.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
    "searchindexer.exe",
    "searchfilterhost.exe",
    "searchprotocolhost.exe",
    "wuauserv.exe",
    "trustedinstaller.exe",
    // Linux critical system daemons & display servers
    "systemd",
    "init",
    "kthreadd",
    "dbus-daemon",
    "dbus-broker",
    "systemd-journald",
    "systemd-udevd",
    "systemd-logind",
    "systemd-resolved",
    "networkmanager",
    "sshd",
    "login",
    "agetty",
    "xorg",
    "xwayland",
    "gdm",
    "sddm",
    "lightdm",
    "pulseaudio",
    "pipewire",
    "polkitd",
    // macOS critical system processes
    "kernel_task",
    "launchd",
    "windowserver",
    "loginwindow",
    "cfprefsd",
    "mds",
    "mds_stores",
    "coreaudiod",
    "opendirectoryd",
    "configd",
    "syslogd",
    "diskarbitrationd",
    "securityd",
];

/// Server workloads strictly protected whenever `server_safe` mode is active.
/// Covers databases, JVMs, Redis/caches, container runtimes, reverse proxies,
/// and remote administration daemons.
pub const SERVER_PROTECTED_PROCESSES: &[&str] = &[
    // Databases
    "postgres",
    "postmaster",
    "mysqld",
    "mariadbd",
    "mongod",
    "clickhouse-server",
    "cockroach",
    "cassandra",
    "sqlservr.exe",
    // Caches & brokers
    "redis-server",
    "valkey-server",
    "memcached",
    "beam.smp",
    "nats-server",
    "etcd",
    // JVMs & managed runtimes
    "java",
    "java.exe",
    "javaw.exe",
    "dotnet",
    // Container & orchestration runtimes
    "dockerd",
    "containerd",
    "containerd-shim",
    "containerd-shim-runc-v2",
    "podman",
    "crio",
    "kubelet",
    "kube-apiserver",
    "kube-proxy",
    "runc",
    // Web servers, proxies & remote access
    "sshd",
    "sshd.exe",
    "nginx",
    "haproxy",
    "envoy",
    "caddy",
    "apache2",
    "httpd",
    "traefik",
    "aegis-agent",
];

/// Curated allow-list of user applications that tolerate a working-set trim
/// across Windows, Linux, and macOS.
///
/// The list is intentionally conservative: no service hosts, antivirus,
/// shell or system processes. Only names on this list are candidates even if
/// their working set is large.
pub const SAFE_PROCESSES: &[&str] = &[
    // Windows applications
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "iexplore.exe",
    "code.exe",
    "code - insiders.exe",
    "devenv.exe",
    "idea64.exe",
    "pycharm64.exe",
    "eclipse.exe",
    "notepad.exe",
    "notepad++.exe",
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "thunderbird.exe",
    "teams.exe",
    "ms-teams.exe",
    "zoom.exe",
    "skype.exe",
    "slack.exe",
    "discord.exe",
    "spotify.exe",
    "vlc.exe",
    "mpc-hc64.exe",
    "7zfm.exe",
    "winrar.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "epicgameslauncher.exe",
    "obs64.exe",
    "photoshop.exe",
    "gimp-2.10.exe",
    "acrobat.exe",
    "acrord32.exe",
    // Linux & macOS desktop user applications
    "chrome",
    "google-chrome",
    "chromium",
    "chromium-browser",
    "msedge",
    "firefox",
    "firefox-bin",
    "brave",
    "brave-browser",
    "opera",
    "vivaldi",
    "vivaldi-bin",
    "safari",
    "arc",
    "code",
    "slack",
    "discord",
    "spotify",
    "vlc",
    "zoom",
    "teams",
    "thunderbird",
    "steam",
    "obs",
    "gimp",
    "libreoffice",
    "soffice.bin",
    "preview",
    "textedit",
    "pages",
    "numbers",
    "keynote",
];

/// Memory counters in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySample {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

impl MemorySample {
    pub fn percent_used(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.used_bytes as f64 * 100.0 / self.total_bytes as f64
        }
    }

    /// Cached/standby memory: available but not free. This is the part Windows
    /// can hand to a new allocation without paging.
    pub fn standby_bytes(&self) -> u64 {
        self.available_bytes.saturating_sub(self.free_bytes)
    }
}

/// Minimal process memory record used by the pure analysis function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMemory {
    pub pid: u32,
    pub name: String,
    pub working_set_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RamCandidateKind {
    WorkingSet,
    Standby,
}

/// One reclaimable memory candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamCandidate {
    pub pid: u32,
    pub process: String,
    pub working_set_bytes: u64,
    pub reclaimable_bytes: u64,
    pub kind: RamCandidateKind,
}

/// Result of a RAM scan, also used for the backup snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RamReport {
    pub sample: MemorySample,
    pub candidates: Vec<RamCandidate>,
    pub standby_bytes: u64,
    pub estimated_freed_bytes: u64,
    pub simulated: bool,
}

/// Read current memory counters using `sysinfo`.
pub fn sample_memory() -> MemorySample {
    let mut system = System::new_with_specifics(
        RefreshKind::nothing().with_memory(MemoryRefreshKind::everything()),
    );
    system.refresh_memory();
    MemorySample {
        total_bytes: system.total_memory(),
        used_bytes: system.used_memory(),
        available_bytes: system.available_memory(),
        free_bytes: system.free_memory(),
        swap_total_bytes: system.total_swap(),
        swap_used_bytes: system.used_swap(),
    }
}

/// Read process working sets using `sysinfo`.
pub fn sample_processes() -> Vec<ProcessMemory> {
    let mut system = System::new_with_specifics(
        RefreshKind::nothing()
            .with_memory(MemoryRefreshKind::everything())
            .with_processes(ProcessRefreshKind::everything()),
    );
    system.refresh_processes(ProcessesToUpdate::All, true);
    system
        .processes()
        .iter()
        .map(|(pid, process)| ProcessMemory {
            pid: pid.as_u32(),
            name: process.name().to_string_lossy().into_owned(),
            working_set_bytes: process.memory(),
        })
        .collect()
}

/// Normalize an image name: strip any path, lowercase, trim spaces.
pub fn normalize_process_name(name: &str) -> String {
    let file = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    file
}

pub fn is_protected_process(name: &str) -> bool {
    let name = normalize_process_name(name);
    PROTECTED_PROCESSES.iter().any(|p| *p == name)
}

/// True when `name` is a critical server workload (database, JVM, Redis,
/// container runtime, reverse proxy, or `sshd`).
pub fn is_server_protected_process(name: &str) -> bool {
    let name = normalize_process_name(name);
    SERVER_PROTECTED_PROCESSES.iter().any(|p| *p == name)
}

/// True when `name` is protected under the given `server_safe` policy.
pub fn is_protected_for_mode(name: &str, server_safe: bool) -> bool {
    is_protected_process(name) || (server_safe && is_server_protected_process(name))
}

pub fn is_safe_process(name: &str) -> bool {
    is_safe_process_for_mode(name, false)
}

/// True when `name` is on the safe user-application allow-list and not blocked
/// by OS or `server_safe` protection.
pub fn is_safe_process_for_mode(name: &str, server_safe: bool) -> bool {
    let name = normalize_process_name(name);
    !is_protected_for_mode(&name, server_safe) && SAFE_PROCESSES.iter().any(|p| *p == name)
}

/// Conservative estimate of the working set that can be released.
pub fn estimate_reclaimable(working_set_bytes: u64) -> u64 {
    if working_set_bytes <= MIN_WORKING_SET_BYTES {
        return 0;
    }
    (working_set_bytes / WORKING_SET_RECLAIM_DIVISOR).min(MAX_RECLAIM_PER_PROCESS)
}

/// Pure analysis used by the scanner and by tests.
pub fn analyze_ram(sample: &MemorySample, processes: &[ProcessMemory]) -> RamReport {
    analyze_ram_with_options(sample, processes, false)
}

/// Pure RAM analysis honoring `server_safe` protection.
pub fn analyze_ram_with_options(
    sample: &MemorySample,
    processes: &[ProcessMemory],
    server_safe: bool,
) -> RamReport {
    let mut candidates: Vec<RamCandidate> = processes
        .iter()
        .filter(|process| is_safe_process_for_mode(&process.name, server_safe))
        .filter_map(|process| {
            let reclaimable = estimate_reclaimable(process.working_set_bytes);
            if reclaimable == 0 {
                return None;
            }
            Some(RamCandidate {
                pid: process.pid,
                process: normalize_process_name(&process.name),
                working_set_bytes: process.working_set_bytes,
                reclaimable_bytes: reclaimable,
                kind: RamCandidateKind::WorkingSet,
            })
        })
        .collect();
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.reclaimable_bytes));
    candidates.truncate(MAX_CANDIDATES);

    let estimated = candidates
        .iter()
        .map(|c| c.reclaimable_bytes)
        .sum::<u64>()
        .min(sample.used_bytes);

    RamReport {
        sample: *sample,
        candidates,
        standby_bytes: sample.standby_bytes(),
        estimated_freed_bytes: estimated,
        // The sample and the estimate are real data on every platform. Only
        // the Windows fixer can actually trim a working set.
        simulated: false,
    }
}

/// Outcome of a host-wide memory reclaim attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamReclaimOutcome {
    pub attempted: bool,
    pub performed: bool,
    pub message: String,
}

/// Try a host-wide reclaim on Linux/macOS.
///
/// Process working-set trimming is a Windows API. Linux page cache is
/// kernel-managed; only an explicit privileged action can drop it. When
/// `allow_system_commands` is false this is an honest no-op.
pub fn host_ram_reclaim(allow_system_commands: bool) -> RamReclaimOutcome {
    if !allow_system_commands {
        return RamReclaimOutcome {
            attempted: false,
            performed: false,
            message: "kernel-managed memory: no safe user-space reclaim is available; \
                      process working-set trimming requires Windows"
                .to_string(),
        };
    }
    #[cfg(target_os = "linux")]
    {
        let drop_caches = std::path::Path::new("/proc/sys/vm/drop_caches");
        let _ = std::process::Command::new("sync").status();
        match std::fs::write(drop_caches, b"1\n") {
            Ok(()) => RamReclaimOutcome {
                attempted: true,
                performed: true,
                message: "dropped clean page cache via /proc/sys/vm/drop_caches; \
                          no byte count is claimed"
                    .to_string(),
            },
            Err(error) => RamReclaimOutcome {
                attempted: true,
                performed: false,
                message: format!(
                    "kernel-managed memory: could not write {} ({error}); no user-space reclaim",
                    drop_caches.display()
                ),
            },
        }
    }
    #[cfg(target_os = "macos")]
    {
        match std::process::Command::new("purge").status() {
            Ok(status) if status.success() => RamReclaimOutcome {
                attempted: true,
                performed: true,
                message: "ran purge; no byte count is claimed".to_string(),
            },
            Ok(status) => RamReclaimOutcome {
                attempted: true,
                performed: false,
                message: format!(
                    "purge exited with {:?}; no reclaim performed",
                    status.code()
                ),
            },
            Err(error) => RamReclaimOutcome {
                attempted: true,
                performed: false,
                message: format!("purge is unavailable ({error}); no reclaim performed"),
            },
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        RamReclaimOutcome {
            attempted: false,
            performed: false,
            message: "kernel-managed memory: no safe user-space reclaim on this platform"
                .to_string(),
        }
    }
}

/// Scanner/fixer for `ModuleId::RamClean`.
#[derive(Debug, Clone)]
pub struct RamCleaner {
    options: OptimizeOptions,
}

impl Default for RamCleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl RamCleaner {
    pub fn new() -> Self {
        Self {
            options: OptimizeOptions::default(),
        }
    }

    pub fn with_options(options: OptimizeOptions) -> Self {
        Self { options }
    }

    /// Sample the machine and build the report without producing scan items.
    pub fn inspect(&self, _ctx: Option<&ScanContext>) -> RamReport {
        analyze_ram_with_options(
            &sample_memory(),
            &sample_processes(),
            self.options.server_safe,
        )
    }

    /// Turn a report into `ProblemItem`s. Standby memory is informational
    /// because Windows does not expose a documented per-item purge API.
    pub fn report_to_items(report: &RamReport) -> Vec<ProblemItem> {
        let mut items = Vec::new();
        for candidate in &report.candidates {
            let item = ProblemItem::new(
                ModuleId::RamClean,
                // Include the PID so multiple processes with the same image
                // name (Chrome, Edge, ...) get distinct stable ids within a
                // scan and can be selected independently.
                format!(
                    "Trim working set of {} (PID {})",
                    candidate.process, candidate.pid
                ),
            )
            .with_size(candidate.reclaimable_bytes)
            .with_risk(Risk::Low)
            .with_description(format!(
                "{} (PID {}) uses {} of working-set memory; about {} can be released \
                 to the standby list.",
                candidate.process,
                candidate.pid,
                asc_core::util::human_size(candidate.working_set_bytes),
                asc_core::util::human_size(candidate.reclaimable_bytes)
            ))
            .with_action(FixAction::Custom {
                handler: "asc-optimize.ram.trim".into(),
            })
            .with_meta("kind", "working_set")
            .with_meta("pid", candidate.pid.to_string())
            .with_meta("process", candidate.process.clone())
            .with_meta("working_set", candidate.working_set_bytes.to_string())
            .with_meta("reclaimable", candidate.reclaimable_bytes.to_string())
            .with_meta("simulated", report.simulated.to_string());
            items.push(item);
        }

        if report.standby_bytes >= 64 * 1024 * 1024 {
            let mut item =
                ProblemItem::new(ModuleId::RamClean, "Release standby and cached memory")
                    .with_size(report.standby_bytes)
                    .with_risk(Risk::Info)
                    .with_description(format!(
                        "About {} is cached in standby memory. The kernel can reuse it on demand; \
                         no manual action is required.",
                        asc_core::util::human_size(report.standby_bytes)
                    ))
                    .with_action(FixAction::Noop)
                    .with_meta("kind", "standby")
                    .with_meta("safe", "0")
                    .with_meta("reclaimable", report.standby_bytes.to_string())
                    .with_meta("simulated", report.simulated.to_string());
            item.fixable = false;
            items.push(item);
        }
        items
    }

    /// Save a JSON snapshot so a RAM clean can be audited.
    fn write_backup(
        ctx: &FixContext,
        report: &RamReport,
        log: &ActionLog,
    ) -> Result<Option<String>> {
        if !ctx.backup || log.is_empty() {
            return Ok(None);
        }
        let path = backup_path(&ctx.backup_dir, "ram-clean", "json");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| asc_core::AscError::io(parent, e))?;
        }
        let payload = serde_json::json!({
            "module": ModuleId::RamClean.key(),
            "sample": report.sample,
            "standby_bytes": report.standby_bytes,
            "estimated_freed_bytes": report.estimated_freed_bytes,
            "actions": log.entries(),
        });
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&payload).unwrap_or_default(),
        )
        .map_err(|e| asc_core::AscError::io(&path, e))?;
        let _ = log.save(&ctx.backup_dir, "ram-clean");
        Ok(path.file_name().map(|n| n.to_string_lossy().into_owned()))
    }
}

impl ScanModule for RamCleaner {
    fn id(&self) -> ModuleId {
        ModuleId::RamClean
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        ctx.report(ModuleId::RamClean, 0, 3, "Sampling memory");
        let report = self.inspect(Some(ctx));
        ctx.report(ModuleId::RamClean, 1, 3, "Checking process working sets");
        let items = Self::report_to_items(&report);
        ctx.report(ModuleId::RamClean, 2, 3, "Estimate ready");
        let mut result = ScanResult::empty(ModuleId::RamClean);
        result.deep = ctx.deep;
        for item in items {
            result.push(item);
        }
        result = result.finish(started.elapsed());
        ctx.report(ModuleId::RamClean, 3, 3, "RAM scan finished");
        Ok(result)
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let started = Instant::now();
        let mut result = FixResult::new(ModuleId::RamClean);
        let mut log = ActionLog::new();
        let before = sample_memory();
        let mut planned_freed = 0u64;
        let simulated = self.options.is_simulated(&ctx.paths);

        #[cfg(not(windows))]
        let host_outcome = if !ctx.dry_run
            && items
                .iter()
                .filter(|item| ctx.is_selected(item))
                .any(|item| item.metadata.get("kind").map(String::as_str) == Some("working_set"))
        {
            Some(host_ram_reclaim(
                self.options.allow_system_commands && !simulated,
            ))
        } else {
            None
        };
        #[cfg(not(windows))]
        let mut host_reported = false;

        for item in items.iter().filter(|item| ctx.is_selected(item)) {
            // Standby/cached-memory items are informational and have no
            // process target; skip them instead of treating them as failures.
            if item.metadata.get("kind").map(String::as_str) != Some("working_set") {
                continue;
            }
            let Some(target) = trim_target(item, self.options.server_safe) else {
                result.failed += 1;
                result
                    .errors
                    .push(format!("invalid RAM item: {}", item.title));
                continue;
            };
            planned_freed = planned_freed.saturating_add(target.reclaimable);
            let target_name = format!("{} (PID {})", target.process, target.pid);

            if ctx.dry_run {
                log.record(
                    ActionRecord::new(ModuleId::RamClean, "ram.trim", target_name, false, true)
                        .with_values(
                            Some(format!("{} working set", target.working_set)),
                            Some(format!("{} estimated reclaimed", target.reclaimable)),
                        ),
                );
                continue;
            }

            #[cfg(windows)]
            {
                if simulated {
                    result.fixed += 1;
                    result.bytes_freed = result.bytes_freed.saturating_add(target.reclaimable);
                    result.fixed_items.push(item.id.clone());
                    log.record(
                        ActionRecord::new(ModuleId::RamClean, "ram.trim", target_name, true, false)
                            .with_values(
                                Some(format!("{} working set", target.working_set)),
                                Some(format!("{} simulated reclaimed", target.reclaimable)),
                            )
                            .simulated(),
                    );
                    continue;
                }
                match trim_process_windows(target.pid, &target.process) {
                    Ok(()) => {
                        result.fixed += 1;
                        result.bytes_freed = result.bytes_freed.saturating_add(target.reclaimable);
                        result.fixed_items.push(item.id.clone());
                        log.record(
                            ActionRecord::new(
                                ModuleId::RamClean,
                                "ram.trim",
                                target_name,
                                true,
                                false,
                            )
                            .with_values(
                                Some(format!("{} working set", target.working_set)),
                                Some(format!("{} reclaimed", target.reclaimable)),
                            ),
                        );
                    }
                    Err(error) => {
                        result.failed += 1;
                        result.errors.push(error.to_string());
                        log.record(
                            ActionRecord::new(
                                ModuleId::RamClean,
                                "ram.trim",
                                target_name,
                                false,
                                false,
                            )
                            .with_error(error.to_string()),
                        );
                    }
                }
            }
            #[cfg(not(windows))]
            {
                // No process is touched on Linux/macOS. Report the kernel
                // ownership of page cache and never claim bytes that were not
                // actually released.
                if let Some(outcome) = &host_outcome {
                    let mut record = ActionRecord::new(
                        ModuleId::RamClean,
                        if outcome.performed {
                            "ram.drop_caches"
                        } else {
                            "ram.unsupported"
                        },
                        target_name,
                        outcome.performed,
                        false,
                    )
                    .with_values(
                        Some(format!("{} working set", target.working_set)),
                        Some(outcome.message.clone()),
                    )
                    .with_simulated(simulated);
                    if !outcome.performed {
                        record = record.with_error(outcome.message.clone());
                    }
                    log.record(record);
                    if !outcome.performed {
                        if outcome.attempted {
                            result.failed += 1;
                        }
                        if !host_reported {
                            result.errors.push(outcome.message.clone());
                            host_reported = true;
                        }
                    }
                }
            }
        }

        if !ctx.dry_run {
            let report = RamReport {
                sample: before,
                candidates: Vec::new(),
                standby_bytes: before.standby_bytes(),
                estimated_freed_bytes: planned_freed,
                simulated,
            };
            if let Ok(Some(name)) = Self::write_backup(ctx, &report, &log) {
                result.backup_id = Some(name);
            }
        }

        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }
}

#[derive(Debug)]
struct TrimTarget {
    pid: u32,
    process: String,
    working_set: u64,
    reclaimable: u64,
}

fn trim_target(item: &ProblemItem, server_safe: bool) -> Option<TrimTarget> {
    if item.metadata.get("kind").map(String::as_str) != Some("working_set") {
        return None;
    }
    if item.metadata.get("safe").map(String::as_str) == Some("0") {
        return None;
    }
    let pid = item.metadata.get("pid")?.parse::<u32>().ok()?;
    if pid <= 4 {
        return None;
    }
    let process = item.metadata.get("process")?.clone();
    if !is_safe_process_for_mode(&process, server_safe) {
        return None;
    }
    let working_set = item
        .metadata
        .get("working_set")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    if working_set == 0 {
        return None;
    }
    // Never let a forged item claim more than the working-set math allows.
    let reclaimable = item
        .metadata
        .get("reclaimable")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_else(|| estimate_reclaimable(working_set))
        .min(estimate_reclaimable(working_set));
    if reclaimable == 0 {
        return None;
    }
    Some(TrimTarget {
        pid,
        process: normalize_process_name(&process),
        working_set,
        reclaimable,
    })
}

#[cfg(windows)]
fn trim_process_windows(pid: u32, expected_name: &str) -> Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::EmptyWorkingSet;
    use windows::Win32::System::Threading::{
        OpenProcess, SetProcessWorkingSetSize, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    };

    // Re-check the image name right before opening the handle: PIDs are
    // recycled, and the scan result may be a few minutes old.
    let mut system = System::new_all();
    system.refresh_processes(ProcessesToUpdate::All, true);
    let actual = system
        .process(sysinfo::Pid::from_u32(pid))
        .map(|p| normalize_process_name(&p.name().to_string_lossy()))
        .ok_or_else(|| asc_core::AscError::NotFound(format!("process {pid} exited")))?;
    if actual != normalize_process_name(expected_name) {
        return Err(asc_core::AscError::Other(format!(
            "PID {pid} now belongs to {actual}, expected {expected_name}"
        )));
    }

    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
            false,
            pid,
        )
    }
    .map_err(|e| asc_core::AscError::Permission(format!("OpenProcess({pid}): {e}")))?;

    let empty = unsafe { EmptyWorkingSet(handle) };
    if empty.is_err() {
        let fallback = unsafe { SetProcessWorkingSetSize(handle, usize::MAX, usize::MAX) };
        unsafe {
            let _ = CloseHandle(handle);
        }
        fallback.map_err(|e| {
            asc_core::AscError::Other(format!("SetProcessWorkingSetSize({pid}): {e}"))
        })?;
    } else {
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> MemorySample {
        MemorySample {
            total_bytes: 16 * 1024 * 1024 * 1024,
            used_bytes: 10 * 1024 * 1024 * 1024,
            available_bytes: 6 * 1024 * 1024 * 1024,
            free_bytes: 2 * 1024 * 1024 * 1024,
            swap_total_bytes: 4 * 1024 * 1024 * 1024,
            swap_used_bytes: 1024 * 1024 * 1024,
        }
    }

    #[test]
    fn reclaim_math_is_bounded_and_ignores_small_sets() {
        assert_eq!(estimate_reclaimable(16 * 1024 * 1024), 0);
        assert_eq!(estimate_reclaimable(100 * 1024 * 1024), 50 * 1024 * 1024);
        assert_eq!(
            estimate_reclaimable(8 * 1024 * 1024 * 1024),
            MAX_RECLAIM_PER_PROCESS
        );
        assert_eq!(sample().standby_bytes(), 4 * 1024 * 1024 * 1024);
        assert!((sample().percent_used() - 62.5).abs() < f64::EPSILON);
    }

    #[test]
    fn critical_processes_are_never_safe_candidates() {
        for name in [
            "System",
            "csrss.exe",
            "lsass.exe",
            "services.exe",
            "winlogon.exe",
            "msmpeng.exe",
            "C:\\Windows\\System32\\svchost.exe",
        ] {
            assert!(is_protected_process(name), "{name} must be protected");
            assert!(!is_safe_process(name), "{name} must not be trimmable");
        }
        assert!(is_safe_process("chrome.exe"));
        assert!(is_safe_process(
            "C:\\Program Files\\Google\\Chrome\\chrome.exe"
        ));
    }

    #[test]
    fn analysis_reports_working_set_and_standby() {
        let processes = vec![
            ProcessMemory {
                pid: 100,
                name: "chrome.exe".into(),
                working_set_bytes: 300 * 1024 * 1024,
            },
            ProcessMemory {
                pid: 200,
                name: "lsass.exe".into(),
                working_set_bytes: 300 * 1024 * 1024,
            },
            ProcessMemory {
                pid: 300,
                name: "notepad.exe".into(),
                working_set_bytes: 8 * 1024 * 1024,
            },
        ];
        let report = analyze_ram(&sample(), &processes);
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.candidates[0].process, "chrome.exe");
        assert_eq!(report.candidates[0].reclaimable_bytes, 150 * 1024 * 1024);
        assert_eq!(report.estimated_freed_bytes, 150 * 1024 * 1024);
        assert_eq!(report.standby_bytes, 4 * 1024 * 1024 * 1024);

        let items = RamCleaner::report_to_items(&report);
        assert_eq!(items.len(), 2);
        assert!(items[1].metadata.contains_key("kind"));
        assert_eq!(
            items[1].metadata.get("kind").map(String::as_str),
            Some("standby")
        );
        assert!(!items[1].fixable);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_reclaim_is_an_honest_no_op() {
        let outcome = host_ram_reclaim(false);
        assert!(!outcome.attempted);
        assert!(!outcome.performed);
        assert!(outcome.message.contains("kernel-managed"));

        let report = analyze_ram(
            &sample(),
            &[ProcessMemory {
                pid: 100,
                name: "chrome.exe".into(),
                working_set_bytes: 300 * 1024 * 1024,
            }],
        );
        let items = RamCleaner::report_to_items(&report);
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = FixContext::new(
            asc_core::AppPaths::discover(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        ctx.backup = false;
        ctx.backup_dir = dir.path().to_path_buf();
        let result = RamCleaner::new().fix(&items, &ctx).unwrap();
        assert_eq!(result.fixed, 0);
        assert_eq!(result.failed, 0);
        assert_eq!(result.bytes_freed, 0, "no fake reclaimed bytes");
        assert!(result
            .errors
            .iter()
            .any(|message| message.contains("kernel-managed")));
    }

    #[test]
    fn dry_run_does_not_create_backup_or_touch_processes() {
        let sample = sample();
        let processes = vec![ProcessMemory {
            pid: 100,
            name: "chrome.exe".into(),
            working_set_bytes: 300 * 1024 * 1024,
        }];
        let report = analyze_ram(&sample, &processes);
        let items = RamCleaner::report_to_items(&report);
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = FixContext::new(
            asc_core::AppPaths::discover(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        ctx.dry_run = true;
        ctx.backup = true;
        ctx.backup_dir = dir.path().to_path_buf();
        let cleaner = RamCleaner::new();
        let result = cleaner.fix(&items, &ctx).unwrap();
        assert_eq!(result.fixed, 0);
        assert_eq!(result.bytes_freed, 0);
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[test]
    fn cross_platform_and_server_safe_process_protection() {
        for os_proc in ["systemd", "sshd", "launchd", "WindowServer", "kernel_task"] {
            assert!(is_protected_process(os_proc), "{os_proc} must be protected");
            assert!(!is_safe_process(os_proc));
        }
        for server_proc in [
            "postgres",
            "mysqld",
            "redis-server",
            "java",
            "dockerd",
            "containerd",
            "sshd",
        ] {
            assert!(is_server_protected_process(server_proc));
            assert!(is_protected_for_mode(server_proc, true));
            assert!(!is_safe_process_for_mode(server_proc, true));
        }
        assert!(is_safe_process("google-chrome"));
        assert!(is_safe_process("firefox"));
        assert!(is_safe_process("safari"));
    }
}
