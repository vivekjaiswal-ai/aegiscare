//! Internet Booster module (`wmInternetBoost`).
//!
//! On Windows the scanner reads the classic TCP tuning values from
//! `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`:
//! `Tcp1323Opts`, `DefaultTTL`, `SackOpts`, `MaxUserPort`, `TcpWindowSize`,
//! plus the receive-window auto-tuning policy value. Only values that are
//! understood and safe to change are marked fixable; `TcpWindowSize` is
//! advisory because modern Windows ignores it. Apply writes a `.reg` backup
//! with every old value before changing anything.
//!
//! Non-Windows builds use the same recommendation engine over an
//! [`InMemoryStore`](crate::settings::InMemoryStore).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use asc_core::model::{FixAction, ScanModule};
use asc_core::{
    FixContext, FixResult, ModuleId, ProblemItem, Result, Risk, ScanContext, ScanResult,
};

use crate::action_log::{ActionLog, ActionRecord};
use crate::command::{run_with_timeout, CommandSpec};
use crate::settings::{
    backup_path as make_backup_path, write_reg_backup, BackupEntry, InMemoryStore, RegistryHive,
    SettingKey, SettingKind, SettingValue, SettingsStore,
};
use crate::OptimizeOptions;

/// Registry parameters key observed in `ASC.exe` strings.
pub const TCPIP_PARAMETERS: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
/// Policy location used by `netsh int tcp set global autotuninglevel=...`.
pub const TCP_QOS_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\QoS";
pub const AUTOTUNING_VALUE: &str = "Tcp Autotuning Level";

/// Read-only view of the Linux TCP sysctls that correspond to the Windows
/// values above. Nothing here is ever written: Linux builds simulate apply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysctlSnapshot {
    entries: BTreeMap<String, String>,
}

impl SysctlSnapshot {
    /// Read `/proc/sys/net/...` on Linux. Returns an empty snapshot on other
    /// platforms or when the kernel does not expose a value.
    pub fn read() -> Self {
        #[allow(unused_mut)]
        let mut entries = BTreeMap::new();
        #[cfg(not(windows))]
        {
            const FILES: &[(&str, &str)] = &[
                (
                    "tcp_window_scaling",
                    "/proc/sys/net/ipv4/tcp_window_scaling",
                ),
                ("tcp_timestamps", "/proc/sys/net/ipv4/tcp_timestamps"),
                ("tcp_sack", "/proc/sys/net/ipv4/tcp_sack"),
                ("tcp_fastopen", "/proc/sys/net/ipv4/tcp_fastopen"),
                (
                    "tcp_congestion_control",
                    "/proc/sys/net/ipv4/tcp_congestion_control",
                ),
                (
                    "ip_local_port_range",
                    "/proc/sys/net/ipv4/ip_local_port_range",
                ),
                ("tcp_rmem", "/proc/sys/net/ipv4/tcp_rmem"),
                ("tcp_wmem", "/proc/sys/net/ipv4/tcp_wmem"),
                ("rmem_max", "/proc/sys/net/core/rmem_max"),
                ("wmem_max", "/proc/sys/net/core/wmem_max"),
            ];
            for (name, path) in FILES {
                if let Ok(raw) = std::fs::read_to_string(path) {
                    let value = normalize_sysctl_value(&raw);
                    if !value.is_empty() {
                        entries.insert((*name).to_string(), value);
                    }
                }
            }
        }
        Self { entries }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries.get(name).map(String::as_str)
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Compact `name=value; ...` description for logs and scan metadata.
    pub fn summary(&self) -> String {
        self.entries
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Sysctl files end with a newline and may use tabs; keep the content intact
/// apart from collapsing whitespace so metadata stays one line.
pub fn normalize_sysctl_value(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpRule {
    /// Recommend when missing or different from the recommended value.
    MissingOrDifferent,
    /// Recommend when present and above this DWORD value.
    PresentAbove(u32),
    /// Recommend when present and below this DWORD value.
    PresentBelow(u32),
    /// Recommend when present and equal to one of these strings.
    PresentIfOneOf(&'static [&'static str]),
}

/// Description of one inspected TCP setting.
#[derive(Debug, Clone)]
pub struct TcpSettingSpec {
    /// Value name, also stored in scan metadata.
    pub name: &'static str,
    pub key: SettingKey,
    pub recommended: SettingValue,
    pub description: &'static str,
    pub safe_to_fix: bool,
    pub risk: Risk,
    rule: TcpRule,
}

impl TcpSettingSpec {
    /// The desired value if the current one is not optimal.
    pub fn recommendation(&self, current: Option<&SettingValue>) -> Option<SettingValue> {
        let needed = match self.rule {
            TcpRule::MissingOrDifferent => current
                .map(|value| value.normalized() != self.recommended.normalized())
                .unwrap_or(true),
            TcpRule::PresentAbove(limit) => current
                .and_then(SettingValue::as_u32)
                .map(|value| value > limit)
                .unwrap_or(false),
            TcpRule::PresentBelow(limit) => current
                .and_then(SettingValue::as_u32)
                .map(|value| value > 0 && value < limit)
                .unwrap_or(false),
            TcpRule::PresentIfOneOf(values) => current
                .map(|value| {
                    values
                        .iter()
                        .any(|candidate| value.as_str().trim().eq_ignore_ascii_case(candidate))
                })
                .unwrap_or(false),
        };
        needed.then(|| self.recommended.clone())
    }
}

fn tcp_key(name: &str) -> SettingKey {
    SettingKey::new(RegistryHive::Hklm, TCPIP_PARAMETERS, name)
}

/// Linux sysctl files that correspond to safe, writable TCP tuning values.
pub fn sysctl_path(name: &str) -> Option<&'static str> {
    match name {
        "tcp_window_scaling" | "net.ipv4.tcp_window_scaling" => {
            Some("/proc/sys/net/ipv4/tcp_window_scaling")
        }
        "tcp_sack" | "net.ipv4.tcp_sack" => Some("/proc/sys/net/ipv4/tcp_sack"),
        "tcp_timestamps" | "net.ipv4.tcp_timestamps" => Some("/proc/sys/net/ipv4/tcp_timestamps"),
        "tcp_moderate_rcvbuf" | "net.ipv4.tcp_moderate_rcvbuf" => {
            Some("/proc/sys/net/ipv4/tcp_moderate_rcvbuf")
        }
        "tcp_congestion_control" | "net.ipv4.tcp_congestion_control" => {
            Some("/proc/sys/net/ipv4/tcp_congestion_control")
        }
        "tcp_fastopen" | "net.ipv4.tcp_fastopen" => Some("/proc/sys/net/ipv4/tcp_fastopen"),
        "tcp_tw_reuse" | "net.ipv4.tcp_tw_reuse" => Some("/proc/sys/net/ipv4/tcp_tw_reuse"),
        "somaxconn" | "net.core.somaxconn" => Some("/proc/sys/net/core/somaxconn"),
        "rmem_max" | "net.core.rmem_max" => Some("/proc/sys/net/core/rmem_max"),
        "wmem_max" | "net.core.wmem_max" => Some("/proc/sys/net/core/wmem_max"),
        "netdev_max_backlog" | "net.core.netdev_max_backlog" => {
            Some("/proc/sys/net/core/netdev_max_backlog")
        }
        _ => None,
    }
}

/// Target workload profile for Linux TCP sysctl tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SysctlProfile {
    Desktop,
    EnterpriseServer,
}

impl SysctlProfile {
    pub fn key(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::EnterpriseServer => "enterprise_server",
        }
    }
}

/// Curated Linux TCP tuning profile (Desktop vs B2B Enterprise Server) covering
/// BBR congestion control, TCP Fast Open, socket backlog and buffer sizing.
pub fn linux_tcp_profile_settings(profile: SysctlProfile) -> Vec<TcpSettingSpec> {
    let dword = |name: &'static str, value: u32, description: &'static str| TcpSettingSpec {
        name,
        key: SettingKey::new(RegistryHive::Hklm, "linux/sysctl", name),
        recommended: SettingValue::dword(value),
        description,
        safe_to_fix: true,
        risk: Risk::Low,
        rule: TcpRule::MissingOrDifferent,
    };
    let text =
        |name: &'static str, value: &'static str, description: &'static str| TcpSettingSpec {
            name,
            key: SettingKey::new(RegistryHive::Hklm, "linux/sysctl", name),
            recommended: SettingValue::string(value),
            description,
            safe_to_fix: true,
            risk: Risk::Low,
            rule: TcpRule::MissingOrDifferent,
        };

    let mut specs = vec![
        dword(
            "tcp_window_scaling",
            1,
            "Keep RFC 1323 window scaling enabled for throughput on high-latency links.",
        ),
        dword(
            "tcp_sack",
            1,
            "Enable TCP selective acknowledgements (SACK).",
        ),
        dword(
            "tcp_timestamps",
            1,
            "Enable TCP timestamps required by PAWS and congestion control.",
        ),
        dword(
            "tcp_moderate_rcvbuf",
            1,
            "Enable receive-buffer auto-tuning.",
        ),
        text(
            "tcp_congestion_control",
            "bbr",
            "Use BBR congestion control for lower tail latency and higher throughput.",
        ),
        dword(
            "tcp_fastopen",
            3,
            "Enable TCP Fast Open for both client and server sockets (3).",
        ),
    ];

    match profile {
        SysctlProfile::Desktop => {
            specs.push(dword(
                "somaxconn",
                1024,
                "Raise listen socket backlog for local dev and desktop workloads.",
            ));
            specs.push(dword(
                "rmem_max",
                4_194_304,
                "Raise max socket receive buffer to 4 MiB.",
            ));
            specs.push(dword(
                "wmem_max",
                4_194_304,
                "Raise max socket send buffer to 4 MiB.",
            ));
            specs.push(dword(
                "netdev_max_backlog",
                4096,
                "Raise per-CPU NIC receive backlog queue.",
            ));
        }
        SysctlProfile::EnterpriseServer => {
            specs.push(dword(
                "somaxconn",
                4096,
                "Raise listen socket backlog to 4096 for high-concurrency servers.",
            ));
            specs.push(dword(
                "rmem_max",
                16_777_216,
                "Raise max socket receive buffer to 16 MiB for high-BDP server links.",
            ));
            specs.push(dword(
                "wmem_max",
                16_777_216,
                "Raise max socket send buffer to 16 MiB for high-BDP server links.",
            ));
            specs.push(dword(
                "netdev_max_backlog",
                16_384,
                "Raise NIC receive queue depth to absorb bursty server traffic.",
            ));
            specs.push(dword(
                "tcp_tw_reuse",
                1,
                "Allow safe reuse of TIME_WAIT sockets for high-rate outbound server connections.",
            ));
        }
    }
    specs
}

/// One sysctl value captured before apply so changes can be rolled back atomically.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SysctlBackupEntry {
    pub name: String,
    pub sysctl_path: String,
    pub old_value: Option<String>,
    pub new_value: String,
}

/// Atomic JSON rollback manifest for Linux sysctl changes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SysctlBackupManifest {
    pub version: u32,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub profile: String,
    pub entries: Vec<SysctlBackupEntry>,
}

/// Atomically write a JSON sysctl backup manifest (`sysctl-<ts>.json`).
pub fn write_sysctl_backup(
    backup_dir: &Path,
    profile: &str,
    entries: &[SysctlBackupEntry],
) -> Result<PathBuf> {
    std::fs::create_dir_all(backup_dir).map_err(|e| asc_core::AscError::io(backup_dir, e))?;
    let path = make_backup_path(backup_dir, "sysctl", "json");
    let manifest = SysctlBackupManifest {
        version: 1,
        created_at: chrono::Utc::now(),
        profile: profile.to_string(),
        entries: entries.to_vec(),
    };
    let payload = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| asc_core::AscError::InvalidData(format!("sysctl backup serialize: {e}")))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &payload).map_err(|e| asc_core::AscError::io(&tmp, e))?;
    std::fs::rename(&tmp, &path).map_err(|e| asc_core::AscError::io(&path, e))?;
    Ok(path)
}

/// Apply a Linux TCP sysctl profile through `store` with atomic JSON backup
/// before the first write.
pub fn apply_linux_tcp_profile(
    store: &dyn SettingsStore,
    profile: SysctlProfile,
    backup_dir: Option<&Path>,
    dry_run: bool,
) -> Result<(FixResult, Option<PathBuf>)> {
    let started = Instant::now();
    let specs = linux_tcp_profile_settings(profile);
    let mut planned = Vec::new();
    for spec in specs {
        let current = store.read(&spec.key)?;
        if let Some(recommended) = spec.recommendation(current.as_ref()) {
            planned.push((spec, current, recommended));
        }
    }

    let mut result = FixResult::new(ModuleId::InternetBoost);
    if dry_run || planned.is_empty() {
        result.duration_ms = started.elapsed().as_millis() as u64;
        return Ok((result, None));
    }

    let backup_entries: Vec<SysctlBackupEntry> = planned
        .iter()
        .map(|(spec, current, recommended)| SysctlBackupEntry {
            name: spec.name.to_string(),
            sysctl_path: sysctl_path(spec.name).unwrap_or(spec.name).to_string(),
            old_value: current.as_ref().map(|v| v.data.clone()),
            new_value: recommended.data.clone(),
        })
        .collect();
    let backup_path = if let Some(dir) = backup_dir {
        let path = write_sysctl_backup(dir, profile.key(), &backup_entries)?;
        result.backup_id = path.file_name().map(|n| n.to_string_lossy().into_owned());
        Some(path)
    } else {
        None
    };

    for (spec, _current, recommended) in planned {
        match store.write(&spec.key, &recommended) {
            Ok(_) => {
                result.fixed += 1;
                result.fixed_items.push(spec.key.id());
            }
            Err(error) => {
                result.failed += 1;
                result.errors.push(format!("{}: {error}", spec.name));
            }
        }
    }
    result.duration_ms = started.elapsed().as_millis() as u64;
    Ok((result, backup_path))
}

/// Roll back a previously written [`SysctlBackupManifest`] through `store`.
pub fn rollback_sysctl_backup(
    manifest_path: &Path,
    store: &dyn SettingsStore,
    dry_run: bool,
) -> Result<FixResult> {
    let raw = std::fs::read_to_string(manifest_path)
        .map_err(|e| asc_core::AscError::io(manifest_path, e))?;
    let manifest: SysctlBackupManifest = serde_json::from_str(&raw)
        .map_err(|e| asc_core::AscError::InvalidData(format!("sysctl backup json: {e}")))?;
    let mut result = FixResult::new(ModuleId::InternetBoost);
    for entry in &manifest.entries {
        let Some(old) = &entry.old_value else {
            continue;
        };
        if dry_run {
            result.fixed += 1;
            continue;
        }
        let key = SettingKey::new(RegistryHive::Hklm, "linux/sysctl", &entry.name);
        let value = if let Ok(num) = old.parse::<u32>() {
            SettingValue::dword(num)
        } else {
            SettingValue::string(old.clone())
        };
        match store.write(&key, &value) {
            Ok(_) => {
                result.fixed += 1;
                result.fixed_items.push(key.id());
            }
            Err(error) => {
                result.failed += 1;
                result.errors.push(format!("{}: {error}", entry.name));
            }
        }
    }
    Ok(result)
}

/// Read-only macOS `sysctl` and `networksetup` DNS advisory commands.
pub fn macos_network_advisories() -> Vec<String> {
    vec![
        "sysctl net.inet.tcp.rfc1323 net.inet.tcp.delayed_ack net.inet.tcp.autorcvbufmax net.inet.tcp.autosndbufmax".to_string(),
        crate::dns_benchmark::macos_dns_advisory("Wi-Fi", "1.1.1.1", "1.0.0.1").display(),
    ]
}

/// Safe Linux TCP settings. The values are booleans; the apply path writes
/// only when the process can open the sysctl for writing.
#[cfg(target_os = "linux")]
pub fn linux_sysctl_settings() -> Vec<TcpSettingSpec> {
    let spec = |name: &'static str, description: &'static str| TcpSettingSpec {
        name,
        key: SettingKey::new(RegistryHive::Hklm, "linux/sysctl", name),
        recommended: SettingValue::dword(1),
        description,
        safe_to_fix: true,
        risk: Risk::Low,
        rule: TcpRule::MissingOrDifferent,
    };
    vec![
        spec(
            "tcp_window_scaling",
            "Keep RFC 1323 window scaling enabled for good throughput on high-latency links.",
        ),
        spec("tcp_sack", "Enable TCP selective acknowledgements (SACK)."),
        spec(
            "tcp_timestamps",
            "Enable TCP timestamps; they are required by several congestion-control features.",
        ),
        spec("tcp_moderate_rcvbuf", "Enable receive-buffer auto-tuning."),
    ]
}

/// Settings examined for the running platform.
pub fn platform_tcp_settings() -> Vec<TcpSettingSpec> {
    #[cfg(windows)]
    {
        tcp_settings()
    }
    #[cfg(target_os = "linux")]
    {
        linux_sysctl_settings()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        // macOS/other systems do not expose a safe unprivileged TCP tunable
        // set; report read-only values only.
        Vec::new()
    }
}

/// The full list of Windows settings examined by the module.
pub fn tcp_settings() -> Vec<TcpSettingSpec> {
    vec![
        TcpSettingSpec {
            name: "Tcp1323Opts",
            key: tcp_key("Tcp1323Opts"),
            recommended: SettingValue::dword(3),
            description: "Enable RFC 1323 window scaling and timestamps for better throughput on \
                 high-latency links.",
            safe_to_fix: true,
            risk: Risk::Low,
            rule: TcpRule::MissingOrDifferent,
        },
        TcpSettingSpec {
            name: "DefaultTTL",
            key: tcp_key("DefaultTTL"),
            recommended: SettingValue::dword(64),
            description: "Lower an unusually high default TTL to the common Internet value of 64. \
                 Missing values are left alone because Windows already picks a sane default.",
            safe_to_fix: true,
            risk: Risk::Low,
            rule: TcpRule::PresentAbove(64),
        },
        TcpSettingSpec {
            name: "SackOpts",
            key: tcp_key("SackOpts"),
            recommended: SettingValue::dword(1),
            description: "Enable TCP selective acknowledgements (SACK).",
            safe_to_fix: true,
            risk: Risk::Low,
            rule: TcpRule::MissingOrDifferent,
        },
        TcpSettingSpec {
            name: "MaxUserPort",
            key: tcp_key("MaxUserPort"),
            recommended: SettingValue::dword(65534),
            description:
                "Raise the highest ephemeral port to 65534 so busy clients do not run out of \
                 outbound ports.",
            safe_to_fix: true,
            risk: Risk::Low,
            rule: TcpRule::MissingOrDifferent,
        },
        TcpSettingSpec {
            name: "TcpWindowSize",
            key: tcp_key("TcpWindowSize"),
            recommended: SettingValue::dword(65535),
            description:
                "A fixed TCP window size is ignored by modern Windows, which uses receive-window \
                 auto-tuning. This is reported for information only and is not changed.",
            safe_to_fix: false,
            risk: Risk::Medium,
            rule: TcpRule::PresentBelow(16384),
        },
        TcpSettingSpec {
            name: "EnablePMTUDiscovery",
            key: tcp_key("EnablePMTUDiscovery"),
            recommended: SettingValue::dword(1),
            description:
                "Keep Path MTU Discovery enabled so TCP can find the largest packet size the \
                 path supports instead of relying on a fixed MTU.",
            safe_to_fix: true,
            risk: Risk::Low,
            rule: TcpRule::PresentIfOneOf(&["0"]),
        },
        TcpSettingSpec {
            name: "EnablePMTUBHDetect",
            key: tcp_key("EnablePMTUBHDetect"),
            recommended: SettingValue::dword(0),
            description:
                "Disable black-hole-router detection; PMTU discovery and SACK handle modern \
                 paths and this legacy workaround can reduce throughput.",
            safe_to_fix: true,
            risk: Risk::Low,
            rule: TcpRule::PresentIfOneOf(&["1"]),
        },
        TcpSettingSpec {
            name: "AutoTuning",
            key: SettingKey::new(RegistryHive::Hklm, TCP_QOS_POLICY, AUTOTUNING_VALUE),
            recommended: SettingValue::string("normal"),
            description:
                "Restore the normal receive-window auto-tuning level. Disabled or restricted \
                 levels cap throughput on fast networks.",
            safe_to_fix: true,
            risk: Risk::Medium,
            rule: TcpRule::PresentIfOneOf(&["disabled", "highlyrestricted", "restricted"]),
        },
    ]
}

/// A setting that differs from its recommended value.
#[derive(Debug, Clone)]
pub struct TcpFinding {
    pub spec: TcpSettingSpec,
    pub current: Option<SettingValue>,
    pub recommended: SettingValue,
}

impl TcpFinding {
    pub fn current_display(&self) -> String {
        self.current
            .as_ref()
            .map(SettingValue::display)
            .unwrap_or_else(|| "(not set)".into())
    }

    pub fn to_problem(&self) -> ProblemItem {
        let mut item = ProblemItem::new(
            ModuleId::InternetBoost,
            format!("TCP setting {} is not optimized", self.spec.name),
        )
        .with_risk(self.spec.risk)
        .with_description(format!(
            "{} Current: {}; recommended: {}.",
            self.spec.description,
            self.current_display(),
            self.recommended.display()
        ))
        .with_action(if self.spec.safe_to_fix {
            FixAction::SetRegistryValue {
                name: self.spec.key.name.clone(),
                value: self.recommended.data.clone(),
            }
        } else {
            FixAction::Noop
        })
        .with_meta("setting", self.spec.name)
        .with_meta("hive", self.spec.key.hive.short())
        .with_meta("registry_path", self.spec.key.path.clone())
        .with_meta("value_name", self.spec.key.name.clone())
        .with_meta("value_kind", self.spec.recommended.kind.reg_name())
        .with_meta(
            "current",
            self.current
                .as_ref()
                .map(SettingValue::normalized)
                .unwrap_or_default(),
        )
        .with_meta("recommended", self.recommended.normalized())
        .with_meta("safe", self.spec.safe_to_fix.to_string())
        .with_meta("scope", "tcp");
        if !self.spec.safe_to_fix {
            item.fixable = false;
        }
        item
    }
}

/// Read every TCP setting and return only those that need a change.
pub fn recommendations(store: &dyn SettingsStore) -> Result<Vec<TcpFinding>> {
    recommendations_with(store, tcp_settings())
}

/// Platform-native recommendations. Linux reads real `/proc/sys/net` values
/// and marks an item fixable only when the sysctl can actually be opened for
/// writing by this process.
pub fn platform_recommendations(store: &dyn SettingsStore) -> Result<Vec<TcpFinding>> {
    #[allow(unused_mut)]
    let mut findings = recommendations_with(store, platform_tcp_settings())?;
    #[cfg(target_os = "linux")]
    for finding in &mut findings {
        if finding.spec.safe_to_fix {
            finding.spec.safe_to_fix = sysctl_path(&finding.spec.key.name)
                .map(sysctl_is_writable)
                .unwrap_or(false);
        }
    }
    Ok(findings)
}

fn recommendations_with(
    store: &dyn SettingsStore,
    specs: Vec<TcpSettingSpec>,
) -> Result<Vec<TcpFinding>> {
    let mut findings = Vec::new();
    for spec in specs {
        let current = store.read(&spec.key)?;
        if let Some(recommended) = spec.recommendation(current.as_ref()) {
            findings.push(TcpFinding {
                spec,
                current,
                recommended,
            });
        }
    }
    Ok(findings)
}

/// A [`SettingsStore`] over the Linux `/proc/sys/net` files.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
pub struct SysctlStore {
    /// When false, writes return a permission error instead of touching the
    /// kernel. This is the default for scans and simulated applies.
    pub writable: bool,
}

#[cfg(target_os = "linux")]
impl SysctlStore {
    pub fn read_only() -> Self {
        Self { writable: false }
    }

    pub fn writable() -> Self {
        Self { writable: true }
    }
}

#[cfg(target_os = "linux")]
fn sysctl_is_writable(path: &str) -> bool {
    std::fs::OpenOptions::new().write(true).open(path).is_ok()
}

#[cfg(target_os = "linux")]
impl SettingsStore for SysctlStore {
    fn read(&self, key: &SettingKey) -> Result<Option<SettingValue>> {
        let Some(path) = sysctl_path(&key.name) else {
            return Ok(None);
        };
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Ok(None);
        };
        let value = normalize_sysctl_value(&raw);
        if value.is_empty() {
            return Ok(None);
        }
        // Boolean sysctls are DWORD-like; everything else stays a string.
        if let Ok(number) = value.parse::<u32>() {
            Ok(Some(SettingValue::dword(number)))
        } else {
            Ok(Some(SettingValue::string(value)))
        }
    }

    fn write(&self, key: &SettingKey, value: &SettingValue) -> Result<Option<SettingValue>> {
        let Some(path) = sysctl_path(&key.name) else {
            return Err(asc_core::AscError::Permission(format!(
                "{} has no safe Linux sysctl mapping",
                key.name
            )));
        };
        if !self.writable {
            return Err(asc_core::AscError::Permission(format!(
                "{} is read-only in this context",
                path
            )));
        }
        let old = self.read(key)?;
        std::fs::write(path, format!("{}\n", value.data))
            .map_err(|error| asc_core::AscError::io(path, error))?;
        let after = self.read(key)?;
        if after.as_ref().map(SettingValue::normalized) != Some(value.normalized()) {
            return Err(asc_core::AscError::Other(format!(
                "sysctl {path} did not accept the new value"
            )));
        }
        Ok(old)
    }

    fn delete(&self, key: &SettingKey) -> Result<Option<SettingValue>> {
        Err(asc_core::AscError::Permission(format!(
            "sysctl {} cannot be deleted",
            key.name
        )))
    }
}

#[cfg(target_os = "linux")]
fn platform_tcp_store() -> Arc<dyn SettingsStore> {
    Arc::new(SysctlStore::read_only())
}

#[cfg(not(target_os = "linux"))]
fn platform_tcp_store() -> Arc<dyn SettingsStore> {
    crate::settings::platform_store(&[])
}

/// Options for one apply pass, decoupled from `FixContext` for easy testing.
#[derive(Debug, Clone, Copy)]
pub struct ApplySettings<'a> {
    pub dry_run: bool,
    pub backup: bool,
    pub backup_dir: Option<&'a Path>,
    pub allow_system_commands: bool,
    pub timeout: Duration,
    pub simulate: bool,
}

impl<'a> ApplySettings<'a> {
    pub fn from_fix_context(ctx: &'a FixContext, options: &OptimizeOptions) -> Self {
        Self {
            dry_run: ctx.dry_run,
            backup: ctx.backup,
            backup_dir: Some(ctx.backup_dir.as_path()),
            allow_system_commands: options.allow_system_commands,
            timeout: options.command_timeout,
            simulate: options.is_simulated(&ctx.paths),
        }
    }
}

/// The output of an apply pass, including the journal used by tests and the
/// GUI's history view.
#[derive(Debug, Clone)]
pub struct BoostApplyReport {
    pub result: FixResult,
    pub log: ActionLog,
    pub backup_path: Option<PathBuf>,
}

/// Apply the supplied findings after re-reading every value.
///
/// The store is the source of truth: a finding's `recommended` value is not
/// trusted directly, the setting spec recomputes it from the current value.
/// This protects against forged scan items and stale UI selections.
pub fn apply_boost_findings(
    store: &dyn SettingsStore,
    findings: &[TcpFinding],
    settings: ApplySettings<'_>,
) -> Result<BoostApplyReport> {
    let started = Instant::now();
    let mut result = FixResult::new(ModuleId::InternetBoost);
    let mut log = ActionLog::new();

    // Revalidate against the live store and capture the old values first.
    let mut changes: Vec<(TcpFinding, SettingValue, Option<SettingValue>)> = Vec::new();
    for finding in findings {
        if !finding.spec.safe_to_fix {
            continue;
        }
        let current = store.read(&finding.spec.key)?;
        let Some(recommended) = finding.spec.recommendation(current.as_ref()) else {
            continue;
        };
        changes.push((
            TcpFinding {
                spec: finding.spec.clone(),
                current: current.clone(),
                recommended: recommended.clone(),
            },
            recommended,
            current,
        ));
    }

    if settings.dry_run {
        for (finding, recommended, current) in &changes {
            log.record(
                ActionRecord::new(
                    ModuleId::InternetBoost,
                    "registry.set",
                    finding.spec.name,
                    false,
                    true,
                )
                .with_values(
                    current.as_ref().map(SettingValue::normalized),
                    Some(recommended.normalized()),
                ),
            );
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        return Ok(BoostApplyReport {
            result,
            log,
            backup_path: None,
        });
    }

    // A requested backup must exist before the first registry write.
    let mut backup_path = None;
    if settings.backup && !changes.is_empty() {
        let dir = settings.backup_dir.ok_or_else(|| {
            asc_core::AscError::Config("backup requested but no backup directory is set".into())
        })?;
        let path = make_backup_path(dir, "internet-boost", "reg");
        let entries: Vec<BackupEntry> = changes
            .iter()
            .map(|(finding, _, current)| {
                BackupEntry::new(finding.spec.key.clone(), current.clone())
            })
            .collect();
        write_reg_backup(&path, &entries)?;
        backup_path = Some(path);
    }

    for (finding, recommended, current) in changes {
        match store.write(&finding.spec.key, &recommended) {
            Ok(actual_old) => {
                result.fixed += 1;
                result.fixed_items.push(finding.spec.key.id());
                let old = actual_old.or(current);
                log.record(
                    ActionRecord::new(
                        ModuleId::InternetBoost,
                        "registry.set",
                        finding.spec.name,
                        true,
                        false,
                    )
                    .with_values(
                        old.as_ref().map(SettingValue::normalized),
                        Some(recommended.normalized()),
                    )
                    .with_simulated(settings.simulate),
                );
                if finding.spec.name == "AutoTuning"
                    && settings.allow_system_commands
                    && !settings.simulate
                {
                    let command = autotuning_command(&recommended.data);
                    match run_with_timeout(&command, settings.timeout) {
                        Ok(outcome) if outcome.success => {}
                        Ok(outcome) => {
                            result.errors.push(format!(
                                "{} failed with {:?}: {}",
                                command.display(),
                                outcome.code,
                                outcome.stderr.trim()
                            ));
                        }
                        Err(error) => result.errors.push(error.to_string()),
                    }
                }
            }
            Err(error) => {
                result.failed += 1;
                result
                    .errors
                    .push(format!("{}: {error}", finding.spec.key.display()));
                log.record(
                    ActionRecord::new(
                        ModuleId::InternetBoost,
                        "registry.set",
                        finding.spec.name,
                        false,
                        false,
                    )
                    .with_error(error.to_string()),
                );
            }
        }
    }

    if let (Some(path), Some(dir)) = (backup_path.as_ref(), settings.backup_dir) {
        if settings.backup {
            result.backup_id = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            let _ = log.save(dir, "internet-boost");
        }
    }

    result.duration_ms = started.elapsed().as_millis() as u64;
    Ok(BoostApplyReport {
        result,
        log,
        backup_path,
    })
}

/// The netsh command that mirrors the policy registry change.
pub fn autotuning_command(level: &str) -> CommandSpec {
    CommandSpec::new("netsh.exe")
        .arg("int")
        .arg("tcp")
        .arg("set")
        .arg("global")
        .arg(format!("autotuninglevel={level}"))
}

/// Scanner/fixer for `ModuleId::InternetBoost`.
#[derive(Clone)]
pub struct InternetBoost {
    store: Arc<dyn SettingsStore>,
    options: OptimizeOptions,
    /// True when the store came from this module's native platform factory;
    /// a caller-provided store is always used verbatim.
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
    native_store: bool,
}

impl std::fmt::Debug for InternetBoost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InternetBoost")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl Default for InternetBoost {
    fn default() -> Self {
        Self::new()
    }
}

impl InternetBoost {
    pub fn new() -> Self {
        Self {
            store: platform_tcp_store(),
            options: OptimizeOptions::default(),
            native_store: true,
        }
    }

    pub fn with_store(store: Arc<dyn SettingsStore>) -> Self {
        Self {
            store,
            options: OptimizeOptions::default(),
            native_store: false,
        }
    }

    pub fn with_options(mut self, options: OptimizeOptions) -> Self {
        self.options = options;
        self
    }

    pub fn store(&self) -> &Arc<dyn SettingsStore> {
        &self.store
    }

    pub fn recommendations(&self) -> Result<Vec<TcpFinding>> {
        #[cfg(not(windows))]
        {
            platform_recommendations(self.store.as_ref())
        }
        #[cfg(windows)]
        {
            recommendations(self.store.as_ref())
        }
    }

    fn store_for_apply(&self, findings: &[TcpFinding], simulate: bool) -> Arc<dyn SettingsStore> {
        #[cfg(target_os = "linux")]
        {
            let _ = findings;
            if self.native_store && self.options.allow_system_commands && !simulate {
                return Arc::new(SysctlStore::writable());
            }
        }
        #[cfg(windows)]
        {
            if self.native_store && simulate {
                let entries = findings.iter().filter_map(|finding| {
                    finding
                        .current
                        .clone()
                        .map(|value| (finding.spec.key.clone(), value))
                });
                return Arc::new(InMemoryStore::from_entries(entries));
            }
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        let _ = (findings, simulate);
        self.store.clone()
    }

    pub fn apply(&self, findings: &[TcpFinding], ctx: &FixContext) -> Result<BoostApplyReport> {
        let settings = ApplySettings::from_fix_context(ctx, &self.options);
        let store = self.store_for_apply(findings, settings.simulate);
        apply_boost_findings(store.as_ref(), findings, settings)
    }
}

impl ScanModule for InternetBoost {
    fn id(&self) -> ModuleId {
        ModuleId::InternetBoost
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        ctx.report(ModuleId::InternetBoost, 0, 1, "Reading TCP parameters");
        let findings = self.recommendations()?;
        let mut result = ScanResult::empty(ModuleId::InternetBoost);
        result.deep = ctx.deep;
        for finding in findings {
            result.push(finding.to_problem());
        }
        // Linux has no Windows TCP registry; include a read-only sysctl
        // snapshot in deep scans so the operator can compare values.
        if ctx.deep && cfg!(not(windows)) {
            let sysctls = SysctlSnapshot::read();
            if !sysctls.is_empty() {
                let mut item = ProblemItem::new(
                    ModuleId::InternetBoost,
                    "Linux TCP sysctl snapshot (read-only)",
                )
                .with_risk(Risk::Info)
                .with_description(format!(
                    "Read-only Linux TCP parameters: {}",
                    sysctls.summary()
                ))
                .with_action(FixAction::Noop)
                .with_meta("scope", "linux_sysctl")
                .with_meta("read_only", "true");
                for (name, value) in sysctls.entries() {
                    item = item.with_meta(name.clone(), value.clone());
                }
                item.fixable = false;
                result.push(item);
            }
        }
        result = result.finish(started.elapsed());
        ctx.report(
            ModuleId::InternetBoost,
            1,
            1,
            "Internet Boost scan finished",
        );
        Ok(result)
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let selected: std::collections::BTreeSet<String> = items
            .iter()
            .filter(|item| ctx.is_selected(item))
            .filter(|item| item.module == ModuleId::InternetBoost)
            .filter_map(|item| item.metadata.get("setting").cloned())
            .collect();
        if selected.is_empty() {
            return Ok(FixResult::new(ModuleId::InternetBoost));
        }
        let findings: Vec<TcpFinding> = self
            .recommendations()?
            .into_iter()
            .filter(|finding| selected.contains(finding.spec.name))
            .collect();
        Ok(self.apply(&findings, ctx)?.result)
    }
}

/// Seed a simulation store with the values a typical Windows machine has.
/// Used by tests and by the CLI when it wants a reproducible demo.
pub fn simulated_store(values: &[(&str, SettingValue)]) -> Arc<InMemoryStore> {
    let mut entries = Vec::new();
    for (name, value) in values {
        entries.push((tcp_key(name), value.clone()));
    }
    Arc::new(InMemoryStore::from_entries(entries))
}

/// Convenience for callers that only have a settings store and want a
/// specific override without constructing [`TcpSettingSpec`] manually.
pub fn key_for(name: &str) -> Option<SettingKey> {
    tcp_settings()
        .into_iter()
        .find(|spec| spec.name == name)
        .map(|spec| spec.key)
}

/// Registry kind of a setting, exposed for documentation and serialization.
pub fn kind_for(name: &str) -> Option<SettingKind> {
    tcp_settings()
        .into_iter()
        .find(|spec| spec.name == name)
        .map(|spec| spec.recommended.kind)
}

/// An item's full target, used by the UI to show `HKLM\...\Value`.
pub fn target_display(item: &ProblemItem) -> String {
    match (
        item.metadata.get("hive"),
        item.metadata.get("registry_path"),
        item.metadata.get("value_name"),
    ) {
        (Some(hive), Some(path), Some(name)) => format!(r"{hive}\{path}\{name}"),
        _ => item.title.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_settings(dir: &Path, dry_run: bool, backup: bool) -> ApplySettings<'_> {
        ApplySettings {
            dry_run,
            backup,
            backup_dir: Some(dir),
            allow_system_commands: false,
            timeout: Duration::from_secs(1),
            simulate: true,
        }
    }

    #[test]
    fn empty_store_recommends_safe_tcp_values_only() {
        let store = InMemoryStore::new();
        let findings = recommendations(&store).unwrap();
        let names: Vec<&str> = findings.iter().map(|f| f.spec.name).collect();
        assert!(names.contains(&"Tcp1323Opts"));
        assert!(names.contains(&"SackOpts"));
        assert!(names.contains(&"MaxUserPort"));
        assert!(!names.contains(&"DefaultTTL"));
        assert!(!names.contains(&"TcpWindowSize"));
        assert!(!names.contains(&"AutoTuning"));
        assert!(findings.iter().all(|f| f.spec.safe_to_fix));
    }

    #[test]
    fn apply_writes_new_values_and_logs_old_and_new() {
        let store = InMemoryStore::new();
        store.seed(tcp_key("Tcp1323Opts"), SettingValue::dword(1));
        store.seed(tcp_key("SackOpts"), SettingValue::dword(1));
        store.seed(tcp_key("MaxUserPort"), SettingValue::dword(65534));
        let findings = recommendations(&store).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].spec.name, "Tcp1323Opts");

        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_boost_findings(&store, &findings, apply_settings(dir.path(), false, false))
                .unwrap();
        assert_eq!(report.result.fixed, 1);
        assert_eq!(report.result.failed, 0);
        assert_eq!(
            store.get(&tcp_key("Tcp1323Opts")),
            Some(SettingValue::dword(3))
        );
        assert_eq!(report.log.len(), 1);
        let entry = &report.log.entries()[0];
        assert_eq!(entry.old_value.as_deref(), Some("1"));
        assert_eq!(entry.new_value.as_deref(), Some("3"));
        assert!(entry.applied);
    }

    #[test]
    fn dry_run_never_writes_or_backs_up() {
        let store = InMemoryStore::new();
        store.seed(tcp_key("Tcp1323Opts"), SettingValue::dword(1));
        store.seed(tcp_key("SackOpts"), SettingValue::dword(1));
        store.seed(tcp_key("MaxUserPort"), SettingValue::dword(65534));
        let findings = recommendations(&store).unwrap();
        assert_eq!(findings.len(), 1);
        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_boost_findings(&store, &findings, apply_settings(dir.path(), true, true))
                .unwrap();
        assert_eq!(report.result.fixed, 0);
        assert_eq!(report.result.failed, 0);
        assert_eq!(
            store.get(&tcp_key("Tcp1323Opts")),
            Some(SettingValue::dword(1))
        );
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
        assert_eq!(report.log.len(), 1);
        assert!(!report.log.entries()[0].applied);
        assert!(report.log.entries()[0].dry_run);
    }

    #[test]
    fn backup_contains_old_value_before_change() {
        let store = InMemoryStore::new();
        store.seed(tcp_key("Tcp1323Opts"), SettingValue::dword(1));
        let findings = recommendations(&store).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_boost_findings(&store, &findings, apply_settings(dir.path(), false, true))
                .unwrap();
        let backup = report.backup_path.expect("backup path");
        let text = std::fs::read_to_string(&backup).unwrap();
        assert!(text.contains(r#""Tcp1323Opts"=dword:00000001"#));
        assert_eq!(
            store.get(&tcp_key("Tcp1323Opts")),
            Some(SettingValue::dword(3))
        );
        assert!(report.result.backup_id.is_some());
        let saved = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with("-actions.jsonl"));
        assert!(saved, "action journal should be saved with the backup");
    }

    #[test]
    fn fixed_tcp_window_is_advisory_and_never_applied() {
        let store = InMemoryStore::new();
        store.seed(tcp_key("Tcp1323Opts"), SettingValue::dword(3));
        store.seed(tcp_key("SackOpts"), SettingValue::dword(1));
        store.seed(tcp_key("MaxUserPort"), SettingValue::dword(65534));
        store.seed(tcp_key("TcpWindowSize"), SettingValue::dword(8192));
        let findings = recommendations(&store).unwrap();
        assert_eq!(findings.len(), 1);
        assert!(!findings[0].spec.safe_to_fix);
        let item = findings[0].to_problem();
        assert!(!item.fixable);

        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_boost_findings(&store, &findings, apply_settings(dir.path(), false, false))
                .unwrap();
        assert_eq!(report.result.fixed, 0);
        assert_eq!(
            store.get(&tcp_key("TcpWindowSize")),
            Some(SettingValue::dword(8192))
        );
    }

    #[test]
    fn legacy_mtu_black_hole_detection_is_turned_off() {
        let store = InMemoryStore::new();
        store.seed(tcp_key("Tcp1323Opts"), SettingValue::dword(3));
        store.seed(tcp_key("SackOpts"), SettingValue::dword(1));
        store.seed(tcp_key("MaxUserPort"), SettingValue::dword(65534));
        store.seed(tcp_key("EnablePMTUBHDetect"), SettingValue::dword(1));
        let findings = recommendations(&store).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].spec.name, "EnablePMTUBHDetect");
        assert_eq!(findings[0].recommended.as_u32(), Some(0));

        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_boost_findings(&store, &findings, apply_settings(dir.path(), false, false))
                .unwrap();
        assert_eq!(report.result.fixed, 1);
        assert_eq!(
            store.get(&tcp_key("EnablePMTUBHDetect")),
            Some(SettingValue::dword(0))
        );
    }

    #[test]
    fn autotuning_disabled_is_recommended_back_to_normal() {
        let store = InMemoryStore::new();
        store.seed(tcp_key("Tcp1323Opts"), SettingValue::dword(3));
        store.seed(tcp_key("SackOpts"), SettingValue::dword(1));
        store.seed(tcp_key("MaxUserPort"), SettingValue::dword(65534));
        store.seed(
            SettingKey::new(RegistryHive::Hklm, TCP_QOS_POLICY, AUTOTUNING_VALUE),
            SettingValue::string("disabled"),
        );
        let findings = recommendations(&store).unwrap();
        let auto = findings
            .iter()
            .find(|f| f.spec.name == "AutoTuning")
            .expect("autotuning finding");
        assert_eq!(auto.recommended.as_str(), "normal");
        assert_eq!(
            autotuning_command("normal").display(),
            "netsh.exe int tcp set global autotuninglevel=normal"
        );

        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_boost_findings(&store, &findings, apply_settings(dir.path(), false, false))
                .unwrap();
        assert_eq!(report.result.fixed, 1);
        let auto_key = SettingKey::new(RegistryHive::Hklm, TCP_QOS_POLICY, AUTOTUNING_VALUE);
        assert_eq!(
            store.get(&auto_key).map(|v| v.normalized()),
            Some("normal".into())
        );
    }

    #[test]
    fn linux_sysctl_snapshot_is_read_only_and_normalized() {
        assert_eq!(normalize_sysctl_value("4096\t87380\n"), "4096 87380");
        let snapshot = SysctlSnapshot::read();
        if Path::new("/proc/sys/net/ipv4/tcp_sack").exists() {
            assert!(snapshot.get("tcp_sack").is_some());
            assert!(snapshot.summary().contains("tcp_sack="));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sysctl_store_is_read_only_without_explicit_permission() {
        let store = SysctlStore::read_only();
        let key = linux_sysctl_settings()
            .into_iter()
            .find(|spec| spec.name == "tcp_sack")
            .unwrap()
            .key;
        assert!(store.read(&key).unwrap().is_some());
        let error = store.write(&key, &SettingValue::dword(1)).unwrap_err();
        assert!(matches!(error, asc_core::AscError::Permission(_)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn platform_findings_mark_immutable_sysctls_as_report_only() {
        let store = SysctlStore::read_only();
        let findings = platform_recommendations(&store).unwrap();
        for finding in &findings {
            let writable = sysctl_path(finding.spec.name)
                .map(sysctl_is_writable)
                .unwrap_or(false);
            assert_eq!(finding.spec.safe_to_fix, writable);
            if !writable {
                assert!(!finding.to_problem().fixable);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_only_sysctl_apply_never_claims_success() {
        struct ReadOnlyStore;
        impl SettingsStore for ReadOnlyStore {
            fn read(&self, _key: &SettingKey) -> Result<Option<SettingValue>> {
                Ok(Some(SettingValue::dword(0)))
            }
            fn write(
                &self,
                _key: &SettingKey,
                _value: &SettingValue,
            ) -> Result<Option<SettingValue>> {
                Err(asc_core::AscError::Permission("read-only sysctl".into()))
            }
            fn delete(&self, _key: &SettingKey) -> Result<Option<SettingValue>> {
                Err(asc_core::AscError::Permission("read-only sysctl".into()))
            }
        }
        let specs = linux_sysctl_settings();
        let finding = TcpFinding {
            spec: specs[0].clone(),
            current: Some(SettingValue::dword(0)),
            recommended: SettingValue::dword(1),
        };
        let dir = tempfile::tempdir().unwrap();
        let report = apply_boost_findings(
            &ReadOnlyStore,
            &[finding],
            apply_settings(dir.path(), false, false),
        )
        .unwrap();
        assert_eq!(report.result.fixed, 0);
        assert_eq!(report.result.failed, 1);
        assert!(report.result.errors[0].contains("read-only"));
    }

    #[test]
    fn scan_reports_problems_and_stable_ids() {
        let boost = InternetBoost::with_store(Arc::new(InMemoryStore::new()));
        let ctx = ScanContext::new(
            asc_core::AppPaths::discover(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        let first = boost.scan(&ctx).unwrap();
        let second = boost.scan(&ctx).unwrap();
        assert_eq!(first.module, ModuleId::InternetBoost);
        #[cfg(target_os = "linux")]
        assert_eq!(first.problems, 4);
        #[cfg(windows)]
        assert_eq!(first.problems, 3);
        #[cfg(not(any(windows, target_os = "linux")))]
        assert_eq!(first.problems, 0);
        assert_eq!(first.problems, second.problems);
        let ids: Vec<&str> = first.items.iter().map(|i| i.id.as_str()).collect();
        let ids2: Vec<&str> = second.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ids2);
        assert!(first
            .items
            .iter()
            .all(|i| i.module == ModuleId::InternetBoost));
    }

    #[test]
    fn linux_sysctl_desktop_and_server_profiles_backup_and_rollback() {
        let desktop = linux_tcp_profile_settings(SysctlProfile::Desktop);
        let server = linux_tcp_profile_settings(SysctlProfile::EnterpriseServer);
        assert!(server.len() > desktop.len());
        assert!(server
            .iter()
            .any(|s| s.name == "tcp_congestion_control" && s.recommended.as_str() == "bbr"));
        assert!(server
            .iter()
            .any(|s| s.name == "somaxconn" && s.recommended.as_u32() == Some(4096)));
        assert!(server
            .iter()
            .any(|s| s.name == "tcp_tw_reuse" && s.recommended.as_u32() == Some(1)));
        assert_eq!(
            sysctl_path("net.core.somaxconn"),
            Some("/proc/sys/net/core/somaxconn")
        );

        let store = InMemoryStore::from_entries([
            (
                SettingKey::new(RegistryHive::Hklm, "linux/sysctl", "tcp_congestion_control"),
                SettingValue::string("cubic"),
            ),
            (
                SettingKey::new(RegistryHive::Hklm, "linux/sysctl", "somaxconn"),
                SettingValue::dword(128),
            ),
            (
                SettingKey::new(RegistryHive::Hklm, "linux/sysctl", "tcp_fastopen"),
                SettingValue::dword(1),
            ),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let (applied, backup) = apply_linux_tcp_profile(
            &store,
            SysctlProfile::EnterpriseServer,
            Some(dir.path()),
            false,
        )
        .unwrap();
        assert!(applied.fixed >= 3);
        assert_eq!(applied.failed, 0);
        let backup_path = backup.expect("sysctl json backup");
        assert!(backup_path.is_file());
        assert_eq!(
            store
                .get(&SettingKey::new(
                    RegistryHive::Hklm,
                    "linux/sysctl",
                    "tcp_congestion_control"
                ))
                .map(|v| v.normalized()),
            Some("bbr".to_string())
        );

        let rolled = rollback_sysctl_backup(&backup_path, &store, false).unwrap();
        assert_eq!(rolled.fixed, 3);
        assert_eq!(
            store
                .get(&SettingKey::new(
                    RegistryHive::Hklm,
                    "linux/sysctl",
                    "tcp_congestion_control"
                ))
                .map(|v| v.normalized()),
            Some("cubic".to_string())
        );
        assert_eq!(
            store
                .get(&SettingKey::new(
                    RegistryHive::Hklm,
                    "linux/sysctl",
                    "somaxconn"
                ))
                .and_then(|v| v.as_u32()),
            Some(128)
        );
        assert!(!macos_network_advisories().is_empty());
    }
}
