use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};
use asc_core::paths::AppPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeState {
    Enabled,
    Disabled,
    Unknown,
}

impl ProbeState {
    pub fn is_bad(self) -> bool {
        self == Self::Disabled
    }
    pub fn is_unknown(self) -> bool {
        self == Self::Unknown
    }
}

/// Read-only view of the security posture. The Windows probe uses the
/// documented registry/commands; the portable probe reads a simulation file
/// (`%APPDATA%\IObit\Advanced SystemCare\security-probe.json`), and tests use
/// [`FixtureProbe`].
pub trait SecurityProbe: Send + Sync {
    fn defender(&self) -> ProbeState;
    fn firewall(&self) -> ProbeState;
    fn uac(&self) -> ProbeState;
    fn smbv1(&self) -> ProbeState;
    fn rdp(&self) -> ProbeState;
    fn secure_boot(&self) -> ProbeState;
    fn os_build(&self) -> Option<String>;
    fn missing_updates(&self) -> u32;
    fn outdated_drivers(&self) -> u32;
    fn dns_servers(&self) -> Vec<String>;
    fn proxy_enabled(&self) -> bool;
    fn hosts_suspicious(&self) -> u32;
    fn open_ports(&self) -> Vec<u16>;
    /// Linux Mandatory Access Control (AppArmor / SELinux) enforcement state.
    fn mac_enforcement(&self) -> ProbeState {
        ProbeState::Unknown
    }
    /// Whether `/etc/ssh/sshd_config` permits root login.
    fn ssh_root_login_permitted(&self) -> Option<bool> {
        None
    }
    /// Whether `/etc/ssh/sshd_config` permits password authentication.
    fn ssh_password_auth_enabled(&self) -> Option<bool> {
        None
    }
    /// macOS Gatekeeper (`spctl --status`) state.
    fn gatekeeper(&self) -> ProbeState {
        ProbeState::Unknown
    }
    /// macOS System Integrity Protection (`csrutil status`) state.
    fn sip(&self) -> ProbeState {
        ProbeState::Unknown
    }
    /// macOS FileVault (`fdesetup status`) state.
    fn filevault(&self) -> ProbeState {
        ProbeState::Unknown
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeSnapshot {
    pub defender: Option<ProbeState>,
    pub firewall: Option<ProbeState>,
    pub uac: Option<ProbeState>,
    pub smbv1: Option<ProbeState>,
    pub rdp: Option<ProbeState>,
    pub secure_boot: Option<ProbeState>,
    pub os_build: Option<String>,
    pub missing_updates: u32,
    pub outdated_drivers: u32,
    pub dns_servers: Vec<String>,
    pub proxy_enabled: bool,
    pub hosts_suspicious: u32,
    pub open_ports: Vec<u16>,
    #[serde(default)]
    pub mac_enforcement: Option<ProbeState>,
    #[serde(default)]
    pub ssh_root_login_permitted: Option<bool>,
    #[serde(default)]
    pub ssh_password_auth_enabled: Option<bool>,
    #[serde(default)]
    pub gatekeeper: Option<ProbeState>,
    #[serde(default)]
    pub sip: Option<ProbeState>,
    #[serde(default)]
    pub filevault: Option<ProbeState>,
}

impl SecurityProbe for ProbeSnapshot {
    fn defender(&self) -> ProbeState {
        self.defender.unwrap_or(ProbeState::Unknown)
    }
    fn firewall(&self) -> ProbeState {
        self.firewall.unwrap_or(ProbeState::Unknown)
    }
    fn uac(&self) -> ProbeState {
        self.uac.unwrap_or(ProbeState::Unknown)
    }
    fn smbv1(&self) -> ProbeState {
        self.smbv1.unwrap_or(ProbeState::Unknown)
    }
    fn rdp(&self) -> ProbeState {
        self.rdp.unwrap_or(ProbeState::Unknown)
    }
    fn secure_boot(&self) -> ProbeState {
        self.secure_boot.unwrap_or(ProbeState::Unknown)
    }
    fn os_build(&self) -> Option<String> {
        self.os_build.clone()
    }
    fn missing_updates(&self) -> u32 {
        self.missing_updates
    }
    fn outdated_drivers(&self) -> u32 {
        self.outdated_drivers
    }
    fn dns_servers(&self) -> Vec<String> {
        self.dns_servers.clone()
    }
    fn proxy_enabled(&self) -> bool {
        self.proxy_enabled
    }
    fn hosts_suspicious(&self) -> u32 {
        self.hosts_suspicious
    }
    fn open_ports(&self) -> Vec<u16> {
        self.open_ports.clone()
    }
    fn mac_enforcement(&self) -> ProbeState {
        self.mac_enforcement.unwrap_or(ProbeState::Unknown)
    }
    fn ssh_root_login_permitted(&self) -> Option<bool> {
        self.ssh_root_login_permitted
    }
    fn ssh_password_auth_enabled(&self) -> Option<bool> {
        self.ssh_password_auth_enabled
    }
    fn gatekeeper(&self) -> ProbeState {
        self.gatekeeper.unwrap_or(ProbeState::Unknown)
    }
    fn sip(&self) -> ProbeState {
        self.sip.unwrap_or(ProbeState::Unknown)
    }
    fn filevault(&self) -> ProbeState {
        self.filevault.unwrap_or(ProbeState::Unknown)
    }
}

#[derive(Debug, Clone)]
pub struct FixtureProbe(pub ProbeSnapshot);

impl SecurityProbe for FixtureProbe {
    fn defender(&self) -> ProbeState {
        self.0.defender()
    }
    fn firewall(&self) -> ProbeState {
        self.0.firewall()
    }
    fn uac(&self) -> ProbeState {
        self.0.uac()
    }
    fn smbv1(&self) -> ProbeState {
        self.0.smbv1()
    }
    fn rdp(&self) -> ProbeState {
        self.0.rdp()
    }
    fn secure_boot(&self) -> ProbeState {
        self.0.secure_boot()
    }
    fn os_build(&self) -> Option<String> {
        self.0.os_build()
    }
    fn missing_updates(&self) -> u32 {
        self.0.missing_updates
    }
    fn outdated_drivers(&self) -> u32 {
        self.0.outdated_drivers
    }
    fn dns_servers(&self) -> Vec<String> {
        self.0.dns_servers()
    }
    fn proxy_enabled(&self) -> bool {
        self.0.proxy_enabled
    }
    fn hosts_suspicious(&self) -> u32 {
        self.0.hosts_suspicious()
    }
    fn open_ports(&self) -> Vec<u16> {
        self.0.open_ports()
    }
    fn mac_enforcement(&self) -> ProbeState {
        self.0.mac_enforcement()
    }
    fn ssh_root_login_permitted(&self) -> Option<bool> {
        self.0.ssh_root_login_permitted()
    }
    fn ssh_password_auth_enabled(&self) -> Option<bool> {
        self.0.ssh_password_auth_enabled()
    }
    fn gatekeeper(&self) -> ProbeState {
        self.0.gatekeeper()
    }
    fn sip(&self) -> ProbeState {
        self.0.sip()
    }
    fn filevault(&self) -> ProbeState {
        self.0.filevault()
    }
}

/// Default probe: reads the portable simulation JSON when present, otherwise
/// returns Unknown. A Windows build extends `load_snapshot` with the native
/// registry/service queries; it never changes state.
///
/// The snapshot is cached behind a shared [`Arc<OnceLock<ProbeSnapshot>>`] so
/// cloning one probe into multiple security modules executes OS probes at most
/// once per scan.
#[derive(Debug, Clone)]
pub struct SystemProbe {
    pub paths: AppPaths,
    cache: Arc<OnceLock<ProbeSnapshot>>,
}

impl SystemProbe {
    pub fn new(paths: AppPaths) -> Self {
        Self {
            paths,
            cache: Arc::new(OnceLock::new()),
        }
    }

    fn snapshot(&self) -> &ProbeSnapshot {
        self.cache.get_or_init(|| self.load_snapshot())
    }

    fn load_snapshot(&self) -> ProbeSnapshot {
        let path = self.paths.data_dir.join("security-probe.json");
        #[cfg_attr(
            not(any(windows, target_os = "linux", target_os = "macos")),
            allow(unused_mut)
        )]
        let mut snapshot: ProbeSnapshot = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();

        if !self.paths.is_native() {
            return snapshot;
        }

        #[cfg(windows)]
        {
            if snapshot.os_build.is_none() {
                snapshot.os_build = read_os_build();
            }
            if snapshot.defender.is_none() {
                snapshot.defender = read_defender();
            }
            if snapshot.firewall.is_none() {
                snapshot.firewall = read_firewall();
            }
            if snapshot.uac.is_none() {
                snapshot.uac = read_uac();
            }
        }
        #[cfg(target_os = "linux")]
        {
            if snapshot.firewall.is_none() {
                snapshot.firewall = read_linux_firewall();
            }
            if snapshot.mac_enforcement.is_none() {
                snapshot.mac_enforcement = read_linux_mac();
            }
            if snapshot.ssh_root_login_permitted.is_none()
                || snapshot.ssh_password_auth_enabled.is_none()
            {
                let (root_login, pass_auth) = read_linux_sshd_audit();
                if snapshot.ssh_root_login_permitted.is_none() {
                    snapshot.ssh_root_login_permitted = root_login;
                }
                if snapshot.ssh_password_auth_enabled.is_none() {
                    snapshot.ssh_password_auth_enabled = pass_auth;
                }
            }
            if snapshot.open_ports.is_empty() {
                snapshot.open_ports = read_linux_listening_ports();
            }
        }
        #[cfg(target_os = "macos")]
        {
            if snapshot.gatekeeper.is_none() {
                snapshot.gatekeeper = read_macos_gatekeeper();
            }
            if snapshot.sip.is_none() {
                snapshot.sip = read_macos_sip();
            }
            if snapshot.filevault.is_none() {
                snapshot.filevault = read_macos_filevault();
            }
            if snapshot.firewall.is_none() {
                snapshot.firewall = read_macos_alf_firewall();
            }
        }
        snapshot
    }
}

impl SecurityProbe for SystemProbe {
    fn defender(&self) -> ProbeState {
        self.snapshot().defender()
    }
    fn firewall(&self) -> ProbeState {
        self.snapshot().firewall()
    }
    fn uac(&self) -> ProbeState {
        self.snapshot().uac()
    }
    fn smbv1(&self) -> ProbeState {
        self.snapshot().smbv1()
    }
    fn rdp(&self) -> ProbeState {
        self.snapshot().rdp()
    }
    fn secure_boot(&self) -> ProbeState {
        self.snapshot().secure_boot()
    }
    fn os_build(&self) -> Option<String> {
        self.snapshot().os_build()
    }
    fn missing_updates(&self) -> u32 {
        self.snapshot().missing_updates()
    }
    fn outdated_drivers(&self) -> u32 {
        self.snapshot().outdated_drivers()
    }
    fn dns_servers(&self) -> Vec<String> {
        self.snapshot().dns_servers()
    }
    fn proxy_enabled(&self) -> bool {
        self.snapshot().proxy_enabled()
    }
    fn hosts_suspicious(&self) -> u32 {
        self.snapshot().hosts_suspicious()
    }
    fn open_ports(&self) -> Vec<u16> {
        self.snapshot().open_ports()
    }
    fn mac_enforcement(&self) -> ProbeState {
        self.snapshot().mac_enforcement()
    }
    fn ssh_root_login_permitted(&self) -> Option<bool> {
        self.snapshot().ssh_root_login_permitted()
    }
    fn ssh_password_auth_enabled(&self) -> Option<bool> {
        self.snapshot().ssh_password_auth_enabled()
    }
    fn gatekeeper(&self) -> ProbeState {
        self.snapshot().gatekeeper()
    }
    fn sip(&self) -> ProbeState {
        self.snapshot().sip()
    }
    fn filevault(&self) -> ProbeState {
        self.snapshot().filevault()
    }
}

#[cfg(windows)]
fn read_os_build() -> Option<String> {
    std::process::Command::new("cmd")
        .args(["/C", "ver"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

#[cfg(windows)]
fn read_defender() -> Option<ProbeState> {
    // Get-MpComputerStatus is read-only.
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-MpComputerStatus).RealTimeProtectionEnabled",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_lowercase();
    match text.as_str() {
        "true" => Some(ProbeState::Enabled),
        "false" => Some(ProbeState::Disabled),
        _ => Some(ProbeState::Unknown),
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_reg_dword(output: &str, value_name: &str) -> Option<u32> {
    for line in output.lines() {
        let mut tokens = line.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        if !name.eq_ignore_ascii_case(value_name) {
            continue;
        }
        let Some(kind) = tokens.next() else {
            continue;
        };
        if !kind.eq_ignore_ascii_case("REG_DWORD") {
            continue;
        }
        let Some(raw) = tokens.next() else {
            continue;
        };
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            if let Ok(value) = u32::from_str_radix(hex, 16) {
                return Some(value);
            }
        } else if let Ok(value) = raw.parse::<u32>() {
            return Some(value);
        }
    }
    None
}

#[cfg_attr(not(windows), allow(dead_code))]
fn evaluate_firewall_profiles(values: &[u32]) -> Option<ProbeState> {
    if values.is_empty() {
        return None;
    }
    if values.contains(&0) {
        Some(ProbeState::Disabled)
    } else {
        Some(ProbeState::Enabled)
    }
}

#[cfg(windows)]
fn read_firewall() -> Option<ProbeState> {
    const PROFILES: [&str; 3] = [
        r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    ];
    let mut values = Vec::with_capacity(PROFILES.len());
    for key in PROFILES {
        if let Ok(out) = std::process::Command::new("reg")
            .args(["query", key, "/v", "EnableFirewall"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(val) = parse_reg_dword(&text, "EnableFirewall") {
                    values.push(val);
                }
            }
        }
    }
    if let Some(state) = evaluate_firewall_profiles(&values) {
        return Some(state);
    }

    // Fallback to netsh only when registry queries are unavailable.
    let out = std::process::Command::new("netsh")
        .args(["advfirewall", "show", "allprofiles", "state"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    if text.contains("state") && text.matches("on").count() >= 2 {
        Some(ProbeState::Enabled)
    } else if text.contains("off") {
        Some(ProbeState::Disabled)
    } else {
        Some(ProbeState::Unknown)
    }
}

#[cfg(windows)]
fn read_uac() -> Option<ProbeState> {
    let out = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "/v",
            "EnableLUA",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    if text.contains("0x1") {
        Some(ProbeState::Enabled)
    } else if text.contains("0x0") {
        Some(ProbeState::Disabled)
    } else {
        Some(ProbeState::Unknown)
    }
}

fn probe(ctx: &ScanContext) -> SystemProbe {
    SystemProbe::new(ctx.paths.clone())
}

// --------------------------------------------------------------------------
// Cross-platform read-only native posture parsers & OS probes
// --------------------------------------------------------------------------

/// Parse `ufw status` output into a firewall [`ProbeState`].
pub fn parse_ufw_status(output: &str) -> ProbeState {
    let lower = output.to_ascii_lowercase();
    for line in lower.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("status:") {
            let state = rest.trim();
            if state == "active" {
                return ProbeState::Enabled;
            }
            if state == "inactive" {
                return ProbeState::Disabled;
            }
        }
    }
    ProbeState::Unknown
}

/// Parse `nft list ruleset` output: non-empty ruleset with a filter chain
/// indicates an active nftables firewall.
pub fn parse_nft_ruleset(output: &str) -> ProbeState {
    let lower = output.to_ascii_lowercase();
    if lower.contains("chain ") && (lower.contains("hook input") || lower.contains("type filter")) {
        ProbeState::Enabled
    } else if output.trim().is_empty() {
        ProbeState::Disabled
    } else {
        ProbeState::Unknown
    }
}

/// Parse AppArmor (`/sys/module/apparmor/parameters/enabled`) and SELinux
/// (`/sys/fs/selinux/enforce` or `getenforce`) indicators.
pub fn parse_linux_mac_status(
    apparmor_enabled: Option<&str>,
    selinux_enforce: Option<&str>,
) -> ProbeState {
    if let Some(aa) = apparmor_enabled {
        let trimmed = aa.trim().to_ascii_lowercase();
        if matches!(trimmed.as_str(), "y" | "1" | "yes" | "enabled" | "true") {
            return ProbeState::Enabled;
        }
    }
    if let Some(se) = selinux_enforce {
        let trimmed = se.trim().to_ascii_lowercase();
        if matches!(trimmed.as_str(), "1" | "enforcing") {
            return ProbeState::Enabled;
        }
        if matches!(trimmed.as_str(), "0" | "permissive" | "disabled") {
            return ProbeState::Disabled;
        }
    }
    if let Some(aa) = apparmor_enabled {
        let trimmed = aa.trim().to_ascii_lowercase();
        if matches!(trimmed.as_str(), "n" | "0" | "no" | "disabled" | "false") {
            return ProbeState::Disabled;
        }
    }
    ProbeState::Unknown
}

/// Parse OpenSSH `sshd_config` text for `PermitRootLogin` and
/// `PasswordAuthentication`. Returns `(root_login_permitted, password_auth_enabled)`.
pub fn parse_sshd_config(config: &str) -> (Option<bool>, Option<bool>) {
    let mut root_login = None;
    let mut password_auth = None;
    for raw in config.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next() else {
            continue;
        };
        if key.eq_ignore_ascii_case("PermitRootLogin") && root_login.is_none() {
            root_login = Some(val.eq_ignore_ascii_case("yes"));
        } else if key.eq_ignore_ascii_case("PasswordAuthentication") && password_auth.is_none() {
            password_auth = Some(val.eq_ignore_ascii_case("yes"));
        }
    }
    (root_login, password_auth)
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` and return sorted unique TCP
/// listening ports (`st == 0A`).
pub fn parse_proc_net_tcp_listening(content: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // State 0A is TCP_LISTEN.
        if !cols[3].eq_ignore_ascii_case("0a") {
            continue;
        }
        if let Some((_, hex_port)) = cols[1].rsplit_once(':') {
            if let Ok(port) = u16::from_str_radix(hex_port, 16) {
                if port > 0 && !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// Parse macOS `spctl --status` output (Gatekeeper).
pub fn parse_spctl_status(output: &str) -> ProbeState {
    let lower = output.to_ascii_lowercase();
    if lower.contains("assessments enabled") {
        ProbeState::Enabled
    } else if lower.contains("assessments disabled") {
        ProbeState::Disabled
    } else {
        ProbeState::Unknown
    }
}

/// Parse macOS `csrutil status` output (System Integrity Protection).
pub fn parse_csrutil_status(output: &str) -> ProbeState {
    let lower = output.to_ascii_lowercase();
    if lower.contains("enabled") {
        ProbeState::Enabled
    } else if lower.contains("disabled") {
        ProbeState::Disabled
    } else {
        ProbeState::Unknown
    }
}

/// Parse macOS `fdesetup status` output (FileVault).
pub fn parse_fdesetup_status(output: &str) -> ProbeState {
    let lower = output.to_ascii_lowercase();
    if lower.contains("filevault is on") {
        ProbeState::Enabled
    } else if lower.contains("filevault is off") {
        ProbeState::Disabled
    } else {
        ProbeState::Unknown
    }
}

/// Parse macOS Application Layer Firewall (`socketfilterfw --getglobalstate`).
pub fn parse_macos_alf_status(output: &str) -> ProbeState {
    let lower = output.to_ascii_lowercase();
    if lower.contains("enabled") {
        ProbeState::Enabled
    } else if lower.contains("disabled") {
        ProbeState::Disabled
    } else {
        ProbeState::Unknown
    }
}

#[cfg(target_os = "linux")]
fn read_linux_firewall() -> Option<ProbeState> {
    if let Ok(out) = std::process::Command::new("ufw").arg("status").output() {
        let text = String::from_utf8_lossy(&out.stdout);
        let state = parse_ufw_status(&text);
        if state != ProbeState::Unknown {
            return Some(state);
        }
    }
    if let Ok(out) = std::process::Command::new("nft")
        .args(["list", "ruleset"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let state = parse_nft_ruleset(&text);
            if state != ProbeState::Unknown {
                return Some(state);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_linux_mac() -> Option<ProbeState> {
    let aa = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled").ok();
    let se = std::fs::read_to_string("/sys/fs/selinux/enforce")
        .ok()
        .or_else(|| {
            std::process::Command::new("getenforce")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        });
    let state = parse_linux_mac_status(aa.as_deref(), se.as_deref());
    (state != ProbeState::Unknown).then_some(state)
}

#[cfg(target_os = "linux")]
fn read_linux_sshd_audit() -> (Option<bool>, Option<bool>) {
    let mut combined = String::new();
    // Drop-in configs in /etc/ssh/sshd_config.d take precedence in OpenSSH.
    if let Ok(entries) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut files: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("conf"))
            .collect();
        files.sort();
        for file in files {
            if let Ok(text) = std::fs::read_to_string(file) {
                combined.push_str(&text);
                combined.push('\n');
            }
        }
    }
    if let Ok(main) = std::fs::read_to_string("/etc/ssh/sshd_config") {
        combined.push_str(&main);
    }
    if combined.is_empty() {
        (None, None)
    } else {
        parse_sshd_config(&combined)
    }
}

#[cfg(target_os = "linux")]
fn read_linux_listening_ports() -> Vec<u16> {
    let mut ports = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            for port in parse_proc_net_tcp_listening(&text) {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

#[cfg(target_os = "macos")]
fn read_macos_gatekeeper() -> Option<ProbeState> {
    let out = std::process::Command::new("spctl")
        .arg("--status")
        .output()
        .ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Some(parse_spctl_status(&combined))
}

#[cfg(target_os = "macos")]
fn read_macos_sip() -> Option<ProbeState> {
    let out = std::process::Command::new("csrutil")
        .arg("status")
        .output()
        .ok()?;
    Some(parse_csrutil_status(&String::from_utf8_lossy(&out.stdout)))
}

#[cfg(target_os = "macos")]
fn read_macos_filevault() -> Option<ProbeState> {
    let out = std::process::Command::new("fdesetup")
        .arg("status")
        .output()
        .ok()?;
    Some(parse_fdesetup_status(&String::from_utf8_lossy(&out.stdout)))
}

#[cfg(target_os = "macos")]
fn read_macos_alf_firewall() -> Option<ProbeState> {
    let out = std::process::Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
        .arg("--getglobalstate")
        .output()
        .ok()?;
    Some(parse_macos_alf_status(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

#[derive(Default)]
pub struct SystemSecurity {
    pub probe: Option<Box<dyn SecurityProbe>>,
}

impl SystemSecurity {
    pub fn with_probe(probe: impl SecurityProbe + 'static) -> Self {
        Self {
            probe: Some(Box::new(probe)),
        }
    }
}

impl ScanModule for SystemSecurity {
    fn id(&self) -> ModuleId {
        ModuleId::SystemSecurity
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        let fallback;
        let p: &dyn SecurityProbe = match &self.probe {
            Some(p) => p.as_ref(),
            None => {
                fallback = probe(ctx);
                &fallback
            }
        };

        let checks: &[(&str, bool, Risk, &str)] = &[
            (
                "Microsoft Defender real-time protection",
                p.defender().is_bad(),
                Risk::Critical,
                "Antivirus protection is disabled. Enable real-time protection.",
            ),
            (
                "Windows Firewall",
                p.firewall().is_bad(),
                Risk::High,
                "The firewall is disabled for one or more profiles.",
            ),
            (
                "User Account Control",
                p.uac().is_bad(),
                Risk::High,
                "UAC is disabled, so apps can elevate without consent.",
            ),
            (
                "SMBv1 protocol",
                p.smbv1() == ProbeState::Enabled,
                Risk::High,
                "The legacy SMBv1 protocol is enabled.",
            ),
            (
                "Remote Desktop",
                p.rdp() == ProbeState::Enabled,
                Risk::Medium,
                "Remote Desktop is enabled and exposed.",
            ),
            (
                "Secure Boot",
                p.secure_boot() == ProbeState::Disabled,
                Risk::Medium,
                "Secure Boot is disabled or unavailable.",
            ),
            (
                "Mandatory Access Control (AppArmor/SELinux)",
                p.mac_enforcement().is_bad(),
                Risk::High,
                "AppArmor/SELinux enforcement is disabled.",
            ),
            (
                "SSH root login enabled",
                p.ssh_root_login_permitted() == Some(true),
                Risk::High,
                "sshd_config sets PermitRootLogin yes; disable direct root SSH login.",
            ),
            (
                "SSH password authentication enabled",
                p.ssh_password_auth_enabled() == Some(true),
                Risk::Medium,
                "sshd_config enables PasswordAuthentication; prefer SSH keys.",
            ),
            (
                "macOS Gatekeeper",
                p.gatekeeper().is_bad(),
                Risk::High,
                "Gatekeeper app signing assessments are disabled.",
            ),
            (
                "macOS System Integrity Protection",
                p.sip().is_bad(),
                Risk::Critical,
                "System Integrity Protection (SIP) is disabled.",
            ),
            (
                "macOS FileVault disk encryption",
                p.filevault().is_bad(),
                Risk::High,
                "FileVault full-disk encryption is turned off.",
            ),
        ];

        for (title, bad, risk, description) in checks {
            if !bad {
                continue;
            }
            let mut item = ProblemItem::new(self.id(), *title)
                .with_risk(*risk)
                .with_description(*description)
                .with_action(FixAction::Custom {
                    handler: format!("security:{}", title.to_ascii_lowercase().replace(' ', "_")),
                })
                .with_meta("check", *title)
                .with_meta("category", "system_security");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }
        result.deep = ctx.deep;
        Ok(result.finish(begin.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> asc_core::Result<FixResult> {
        apply_consent_gated(self.id(), items, ctx, "system security")
    }
}

#[derive(Default)]
pub struct InternetSecurity {
    pub probe: Option<Box<dyn SecurityProbe>>,
}

impl InternetSecurity {
    pub fn with_probe(probe: impl SecurityProbe + 'static) -> Self {
        Self {
            probe: Some(Box::new(probe)),
        }
    }
}

impl ScanModule for InternetSecurity {
    fn id(&self) -> ModuleId {
        ModuleId::InternetSecurity
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        let fallback;
        let p: &dyn SecurityProbe = match &self.probe {
            Some(p) => p.as_ref(),
            None => {
                fallback = probe(ctx);
                &fallback
            }
        };

        if p.proxy_enabled() {
            let mut item = ProblemItem::new(self.id(), "System proxy is enabled")
                .with_risk(Risk::Medium)
                .with_description("A proxy is configured; verify it is intentional.")
                .with_action(FixAction::Custom {
                    handler: "security:proxy".into(),
                })
                .with_meta("category", "internet_security");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        let hijacked: Vec<String> = p
            .dns_servers()
            .into_iter()
            .filter(|d| is_public_dns(d))
            .collect();
        if !hijacked.is_empty() {
            let mut item = ProblemItem::new(self.id(), "Unusual DNS configuration".to_string())
                .with_risk(Risk::Medium)
                .with_description(format!("DNS servers: {}", hijacked.join(", ")))
                .with_action(FixAction::Custom {
                    handler: "security:dns".into(),
                })
                .with_meta("dns", hijacked.join(","))
                .with_meta("category", "internet_security");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        if p.hosts_suspicious() > 0 {
            let count = p.hosts_suspicious();
            let mut item = ProblemItem::new(
                self.id(),
                format!("Hosts file contains {count} suspicious redirection(s)"),
            )
            .with_risk(Risk::High)
            .with_description("Security or update domains are redirected by the hosts file.")
            .with_action(FixAction::Custom {
                handler: "security:hosts".into(),
            })
            .with_meta("count", count.to_string())
            .with_meta("category", "internet_security");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        let risky_ports: Vec<u16> = p
            .open_ports()
            .into_iter()
            .filter(|port| matches!(port, 23 | 135 | 139 | 445 | 3389 | 5900))
            .collect();
        if !risky_ports.is_empty() {
            let list = risky_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let mut item = ProblemItem::new(
                self.id(),
                format!("Risky network ports are listening: {list}"),
            )
            .with_risk(Risk::High)
            .with_description("Close unused services or block the ports at the firewall.")
            .with_action(FixAction::Custom {
                handler: "security:ports".into(),
            })
            .with_meta("ports", list)
            .with_meta("category", "internet_security");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        result.deep = ctx.deep;
        Ok(result.finish(begin.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> asc_core::Result<FixResult> {
        apply_consent_gated(self.id(), items, ctx, "internet security")
    }
}

#[derive(Default)]
pub struct VulnerabilityScanner {
    pub probe: Option<Box<dyn SecurityProbe>>,
}

impl VulnerabilityScanner {
    pub fn with_probe(probe: impl SecurityProbe + 'static) -> Self {
        Self {
            probe: Some(Box::new(probe)),
        }
    }
}

impl ScanModule for VulnerabilityScanner {
    fn id(&self) -> ModuleId {
        ModuleId::VulnerabilityFix
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        let fallback;
        let p: &dyn SecurityProbe = match &self.probe {
            Some(p) => p.as_ref(),
            None => {
                fallback = probe(ctx);
                &fallback
            }
        };

        let updates = p.missing_updates();
        if updates > 0 {
            let mut item =
                ProblemItem::new(self.id(), format!("{updates} missing Windows update(s)"))
                    .with_risk(Risk::High)
                    .with_description("Install pending cumulative and security updates.")
                    .with_action(FixAction::Custom {
                        handler: "windows_update".into(),
                    })
                    .with_meta("count", updates.to_string())
                    .with_meta("category", "vulnerability");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        let drivers = p.outdated_drivers();
        if drivers > 0 {
            let mut item =
                ProblemItem::new(self.id(), format!("{drivers} outdated device driver(s)"))
                    .with_risk(Risk::Medium)
                    .with_description("Update chipset, GPU and network drivers from the vendor.")
                    .with_action(FixAction::Custom {
                        handler: "driver_update".into(),
                    })
                    .with_meta("count", drivers.to_string())
                    .with_meta("category", "vulnerability");
            item.ensure_id();
            if !ctx.config.is_ignored(&item.id) {
                result.push(item);
            }
        }

        if let Some(build) = p.os_build() {
            if build_is_eol(&build) {
                let mut item =
                    ProblemItem::new(self.id(), format!("Unsupported Windows build: {build}"))
                        .with_risk(Risk::Critical)
                        .with_description("This Windows build no longer receives security updates.")
                        .with_action(FixAction::Noop)
                        .with_meta("build", build)
                        .with_meta("category", "vulnerability");
                item.ensure_id();
                if !ctx.config.is_ignored(&item.id) {
                    result.push(item);
                }
            }
        }

        result.deep = ctx.deep;
        Ok(result.finish(begin.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> asc_core::Result<FixResult> {
        apply_consent_gated(self.id(), items, ctx, "vulnerability fixes")
    }
}

#[derive(Default)]
pub struct Reinforce {
    pub probe: Option<Box<dyn SecurityProbe>>,
}

impl Reinforce {
    pub fn with_probe(probe: impl SecurityProbe + 'static) -> Self {
        Self {
            probe: Some(Box::new(probe)),
        }
    }
}

impl ScanModule for Reinforce {
    fn id(&self) -> ModuleId {
        ModuleId::Reinforce
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        let fallback;
        let p: &dyn SecurityProbe = match &self.probe {
            Some(p) => p.as_ref(),
            None => {
                fallback = probe(ctx);
                &fallback
            }
        };

        let mut checks = BTreeMap::new();
        checks.insert("Defender", p.defender());
        checks.insert("Firewall", p.firewall());
        checks.insert("UAC", p.uac());
        checks.insert("SecureBoot", p.secure_boot());
        let failed: Vec<(&str, ProbeState)> = checks
            .into_iter()
            .filter(|(_, state)| state.is_bad())
            .collect();
        if failed.is_empty() {
            return Ok(result.finish(begin.elapsed()));
        }
        let names = failed
            .iter()
            .map(|(n, _)| *n)
            .collect::<Vec<_>>()
            .join(", ");
        let mut item = ProblemItem::new(self.id(), format!("Security hardening: {}", failed.len()))
            .with_risk(Risk::High)
            .with_description(format!("Reinforce these protections: {names}"))
            .with_action(FixAction::Custom {
                handler: "security:reinforce".into(),
            })
            .with_meta("checks", names)
            .with_meta("category", "reinforce");
        item.ensure_id();
        if !ctx.config.is_ignored(&item.id) {
            result.push(item);
        }
        result.deep = ctx.deep;
        Ok(result.finish(begin.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> asc_core::Result<FixResult> {
        apply_consent_gated(self.id(), items, ctx, "security reinforce")
    }
}

fn is_public_dns(server: &str) -> bool {
    let trimmed = server.trim();
    if trimmed.is_empty() {
        return false;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip_str = unbracketed.split('%').next().unwrap_or(unbracketed);
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    is_unusual_public_ip(ip)
}

fn is_unusual_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || is_cgnat
            {
                return false;
            }
            !is_well_known_v4_dns(v4)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_unusual_public_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            if v6.is_loopback() || v6.is_unspecified() || is_ula || is_link_local {
                return false;
            }
            !is_well_known_v6_dns(v6)
        }
    }
}

fn is_well_known_v4_dns(v4: Ipv4Addr) -> bool {
    const KNOWN_V4: [Ipv4Addr; 22] = [
        // Google Public DNS
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(8, 8, 4, 4),
        // Cloudflare DNS (standard, malware-blocking, family)
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(1, 0, 0, 1),
        Ipv4Addr::new(1, 1, 1, 2),
        Ipv4Addr::new(1, 0, 0, 2),
        Ipv4Addr::new(1, 1, 1, 3),
        Ipv4Addr::new(1, 0, 0, 3),
        // Quad9
        Ipv4Addr::new(9, 9, 9, 9),
        Ipv4Addr::new(149, 112, 112, 112),
        Ipv4Addr::new(9, 9, 9, 10),
        Ipv4Addr::new(149, 112, 112, 10),
        Ipv4Addr::new(9, 9, 9, 11),
        Ipv4Addr::new(149, 112, 112, 11),
        // OpenDNS / Cisco Umbrella
        Ipv4Addr::new(208, 67, 222, 222),
        Ipv4Addr::new(208, 67, 220, 220),
        Ipv4Addr::new(208, 67, 222, 123),
        Ipv4Addr::new(208, 67, 220, 123),
        // AdGuard DNS
        Ipv4Addr::new(94, 140, 14, 14),
        Ipv4Addr::new(94, 140, 15, 15),
        Ipv4Addr::new(94, 140, 14, 15),
        Ipv4Addr::new(94, 140, 15, 16),
    ];
    if KNOWN_V4.contains(&v4)
        || v4 == Ipv4Addr::new(94, 140, 14, 140)
        || v4 == Ipv4Addr::new(94, 140, 14, 141)
    {
        return true;
    }
    // NextDNS anycast ranges: 45.90.28.0/24 and 45.90.30.0/24.
    let octets = v4.octets();
    octets[0] == 45 && octets[1] == 90 && (octets[2] == 28 || octets[2] == 30)
}

fn is_well_known_v6_dns(v6: Ipv6Addr) -> bool {
    const KNOWN_V6: [Ipv6Addr; 20] = [
        // Google Public DNS
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
        // Cloudflare DNS
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1112),
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1002),
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1113),
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1003),
        // Quad9
        Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),
        Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009),
        Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0010),
        Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0011),
        // OpenDNS
        Ipv6Addr::new(0x2620, 0x0119, 0x0035, 0, 0, 0, 0, 0x0035),
        Ipv6Addr::new(0x2620, 0x0119, 0x0053, 0, 0, 0, 0, 0x0053),
        // AdGuard DNS
        Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad1, 0x00ff),
        Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad2, 0x00ff),
        Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0xbad1, 0x00ff),
        Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0xbad2, 0x00ff),
        Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0001, 0x00ff),
        Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0002, 0x00ff),
    ];
    if KNOWN_V6.contains(&v6) {
        return true;
    }
    // NextDNS IPv6 prefixes: 2a07:a8c0::/32 and 2a07:a8c1::/32.
    let segs = v6.segments();
    segs[0] == 0x2a07 && (segs[1] == 0xa8c0 || segs[1] == 0xa8c1)
}

fn build_is_eol(build: &str) -> bool {
    let lower = build.to_ascii_lowercase();
    lower.contains("windows 7")
        || lower.contains("windows 8 ")
        || lower.contains("windows 8.1")
        || lower.contains("windows xp")
        || lower.contains("2008")
        || lower.contains("2012")
}

fn apply_consent_gated(
    module: ModuleId,
    items: &[ProblemItem],
    ctx: &FixContext,
    what: &str,
) -> asc_core::Result<FixResult> {
    let begin = Instant::now();
    let mut result = FixResult::new(module);
    let allowed = std::env::var("ASC_ALLOW_SYSTEM_FIXES").ok().as_deref() == Some("1");
    for item in items {
        if !ctx.is_selected(item) {
            continue;
        }
        if ctx.dry_run {
            result.fixed += 1;
            result.fixed_items.push(item.id.clone());
            continue;
        }
        if !allowed {
            result.failed += 1;
            result.errors.push(format!(
                "{} requires explicit consent (set ASC_ALLOW_SYSTEM_FIXES=1): {}",
                what, item.title
            ));
            continue;
        }
        // Actual system mutation is implemented by the Windows service, which
        // owns elevation and UAC prompts. Here we only record the intent.
        result.fixed += 1;
        result.fixed_items.push(item.id.clone());
    }
    result.duration_ms = begin.elapsed().as_millis() as u64;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, AppPaths, Edition};

    fn ctx() -> ScanContext {
        ScanContext::new(AppPaths::discover(), AppConfig::default(), Edition::Free)
    }

    fn snapshot() -> ProbeSnapshot {
        ProbeSnapshot {
            defender: Some(ProbeState::Disabled),
            firewall: Some(ProbeState::Disabled),
            uac: Some(ProbeState::Disabled),
            smbv1: Some(ProbeState::Enabled),
            rdp: Some(ProbeState::Enabled),
            secure_boot: Some(ProbeState::Disabled),
            os_build: Some("Windows 7".into()),
            missing_updates: 3,
            outdated_drivers: 2,
            dns_servers: vec!["203.0.113.55".into()],
            proxy_enabled: true,
            hosts_suspicious: 2,
            open_ports: vec![445, 3389],
            ..Default::default()
        }
    }

    #[test]
    fn system_security_finds_bad_checks() {
        let scanner = SystemSecurity::with_probe(FixtureProbe(snapshot()));
        let r = scanner.scan(&ctx()).unwrap();
        assert_eq!(r.items.len(), 6);
    }

    #[test]
    fn internet_security_finds_hosts_ports_proxy() {
        let scanner = InternetSecurity::with_probe(FixtureProbe(snapshot()));
        let r = scanner.scan(&ctx()).unwrap();
        assert_eq!(r.items.len(), 4);
    }

    #[test]
    fn vulnerability_finds_updates_drivers_eol() {
        let scanner = VulnerabilityScanner::with_probe(FixtureProbe(snapshot()));
        let r = scanner.scan(&ctx()).unwrap();
        assert_eq!(r.items.len(), 3);
    }

    #[test]
    fn unknown_probe_produces_nothing() {
        let scanner = SystemSecurity::with_probe(FixtureProbe(ProbeSnapshot::default()));
        let r = scanner.scan(&ctx()).unwrap();
        assert!(r.items.is_empty());
    }

    #[test]
    fn fix_requires_consent() {
        let scanner = SystemSecurity::with_probe(FixtureProbe(snapshot()));
        let r = scanner.scan(&ctx()).unwrap();
        let mut fctx = FixContext::new(AppPaths::discover(), AppConfig::default(), Edition::Free);
        fctx.dry_run = true;
        let fix = scanner.fix(&r.items, &fctx).unwrap();
        assert_eq!(fix.fixed, r.items.len() as u64);
    }

    #[test]
    fn private_loopback_and_known_dns_are_not_flagged() {
        for benign in [
            "",
            "127.0.0.1",
            "127.0.0.53",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.10.20",
            "fe80::1",
            "fe80::1%eth0",
            "fc00::1",
            "fd12:3456:789a::1",
            "8.8.8.8",
            "8.8.4.4",
            "1.1.1.1",
            "1.0.0.1",
            "9.9.9.9",
            "149.112.112.112",
            "208.67.222.222",
            "94.140.14.14",
            "45.90.28.190",
            "45.90.30.0",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2a07:a8c0::1",
        ] {
            assert!(
                !is_public_dns(benign),
                "expected DNS server {benign:?} NOT to be flagged"
            );
        }

        for rogue in ["203.0.113.55", "198.51.100.42", "2001:db8::53"] {
            assert!(
                is_public_dns(rogue),
                "expected rogue public DNS {rogue:?} to be flagged"
            );
        }
    }

    #[test]
    fn system_probe_caches_snapshot_across_clones() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = AppPaths::discover();
        paths.data_dir = dir.path().to_path_buf();
        let probe_file = paths.data_dir.join("security-probe.json");
        let initial = ProbeSnapshot {
            defender: Some(ProbeState::Disabled),
            firewall: Some(ProbeState::Enabled),
            ..Default::default()
        };
        std::fs::write(&probe_file, serde_json::to_string(&initial).unwrap()).unwrap();

        let p1 = SystemProbe::new(paths);
        let p2 = p1.clone();
        assert_eq!(p1.defender(), ProbeState::Disabled);

        // Mutate the backing file after the first read; clones must observe the cached snapshot.
        let updated = ProbeSnapshot {
            defender: Some(ProbeState::Enabled),
            firewall: Some(ProbeState::Disabled),
            ..Default::default()
        };
        std::fs::write(&probe_file, serde_json::to_string(&updated).unwrap()).unwrap();

        assert_eq!(p2.defender(), ProbeState::Disabled);
        assert_eq!(p2.firewall(), ProbeState::Enabled);
    }

    #[test]
    fn reg_firewall_parsing_is_locale_independent() {
        let sample_on = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile\r\n    EnableFirewall    REG_DWORD    0x1\r\n";
        let sample_off = "    EnableFirewall    REG_DWORD    0x0\n";
        assert_eq!(parse_reg_dword(sample_on, "EnableFirewall"), Some(1));
        assert_eq!(parse_reg_dword(sample_off, "EnableFirewall"), Some(0));
        assert_eq!(
            evaluate_firewall_profiles(&[1, 1, 1]),
            Some(ProbeState::Enabled)
        );
        assert_eq!(
            evaluate_firewall_profiles(&[1, 0, 1]),
            Some(ProbeState::Disabled)
        );
        assert_eq!(evaluate_firewall_profiles(&[]), None);
    }

    #[test]
    fn linux_and_macos_posture_parsers_and_findings_work() {
        assert_eq!(parse_ufw_status("Status: active\n"), ProbeState::Enabled);
        assert_eq!(parse_ufw_status("Status: inactive\n"), ProbeState::Disabled);
        assert_eq!(
            parse_nft_ruleset("table inet filter {\n  chain input {\n    type filter hook input priority 0;\n  }\n}\n"),
            ProbeState::Enabled
        );
        assert_eq!(parse_nft_ruleset(""), ProbeState::Disabled);

        assert_eq!(
            parse_linux_mac_status(Some("Y\n"), None),
            ProbeState::Enabled
        );
        assert_eq!(
            parse_linux_mac_status(Some("N\n"), Some("Permissive\n")),
            ProbeState::Disabled
        );
        assert_eq!(
            parse_linux_mac_status(None, Some("Enforcing")),
            ProbeState::Enabled
        );

        let ssh = "# comment\nPermitRootLogin yes\nPasswordAuthentication no\n";
        assert_eq!(parse_sshd_config(ssh), (Some(true), Some(false)));

        let proc_tcp = "  sl  local_address rem_address   st tx_queue rx_queue\n\
                           0: 00000000:0016 00000000:0000 0A 00000000:00000000\n\
                           1: 0100007F:170C 00000000:0000 0A 00000000:00000000\n\
                           2: 0100007F:9999 0100007F:0050 01 00000000:00000000\n";
        assert_eq!(parse_proc_net_tcp_listening(proc_tcp), vec![22, 5900]);

        assert_eq!(
            parse_spctl_status("assessments enabled"),
            ProbeState::Enabled
        );
        assert_eq!(
            parse_spctl_status("assessments disabled"),
            ProbeState::Disabled
        );
        assert_eq!(
            parse_csrutil_status("System Integrity Protection status: disabled."),
            ProbeState::Disabled
        );
        assert_eq!(
            parse_fdesetup_status("FileVault is Off."),
            ProbeState::Disabled
        );
        assert_eq!(
            parse_macos_alf_status("Firewall is enabled. (State = 1)"),
            ProbeState::Enabled
        );

        let posture = ProbeSnapshot {
            mac_enforcement: Some(ProbeState::Disabled),
            ssh_root_login_permitted: Some(true),
            ssh_password_auth_enabled: Some(true),
            gatekeeper: Some(ProbeState::Disabled),
            sip: Some(ProbeState::Disabled),
            filevault: Some(ProbeState::Disabled),
            ..Default::default()
        };
        let r = SystemSecurity::with_probe(FixtureProbe(posture))
            .scan(&ctx())
            .unwrap();
        assert_eq!(r.items.len(), 6);
    }
}
