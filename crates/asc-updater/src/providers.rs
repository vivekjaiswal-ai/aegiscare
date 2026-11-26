//! Cross-platform native update providers (OS packages, applications,
//! language toolchains/libraries, and drivers/firmware).
//!
//! All checks are read-only by default, honour `offline_only`, use bounded
//! subprocess timeouts, and fail closed on missing tools. Applying updates
//! defaults to `dry_run = true` and requires explicit user consent.

use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Result, UpdaterError};

/// Default timeout applied to every native package manager query.
pub const DEFAULT_PROVIDER_TIMEOUT: Duration = Duration::from_secs(20);

/// High-level category of an available update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateKind {
    Os,
    Application,
    Library,
    DriverFirmware,
}

/// One pending update discovered by a native [`UpdateProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableUpdate {
    pub id: String,
    pub name: String,
    pub kind: UpdateKind,
    pub provider: String,
    pub current_version: String,
    pub available_version: String,
    pub source: String,
    pub advisory: Option<String>,
}

/// One step in a planned or executed update batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyStep {
    pub update_id: String,
    pub provider: String,
    pub program: String,
    pub args: Vec<String>,
    pub dry_run: bool,
    pub executed: bool,
    pub exit_code: Option<i32>,
    pub message: String,
}

/// Outcome of [`UpdateManager::apply_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyPlan {
    pub dry_run: bool,
    pub consent_granted: bool,
    pub steps: Vec<ApplyStep>,
}

/// Non-fatal diagnostic emitted by one provider during [`UpdateManager::check_all_detailed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderDiagnostic {
    pub provider: String,
    pub kind: UpdateKind,
    pub skipped: bool,
    pub message: String,
}

/// Detailed audit output from [`UpdateManager::check_all_detailed`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateAuditReport {
    pub offline_only: bool,
    pub updates: Vec<AvailableUpdate>,
    pub diagnostics: Vec<ProviderDiagnostic>,
}

/// Pluggable update discovery and command-plan provider.
pub trait UpdateProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn kind(&self) -> UpdateKind;
    fn is_available(&self) -> bool;
    /// Whether checking this provider requires network access.
    fn requires_network(&self) -> bool {
        true
    }
    fn check_updates(&self, offline_only: bool) -> Result<Vec<AvailableUpdate>>;
    fn apply_command(&self, update: &AvailableUpdate) -> Option<(String, Vec<String>)>;
}

/// Coordinates native OS, application, library, and driver/firmware providers.
pub struct UpdateManager {
    providers: Vec<Box<dyn UpdateProvider>>,
    timeout: Duration,
}

impl Default for UpdateManager {
    fn default() -> Self {
        Self::with_native_providers()
    }
}

impl UpdateManager {
    /// Manager wired with the host platform's native providers plus
    /// cross-platform developer toolchain providers.
    pub fn with_native_providers() -> Self {
        #[allow(unused_mut)]
        let mut providers: Vec<Box<dyn UpdateProvider>> = Vec::new();
        let timeout = DEFAULT_PROVIDER_TIMEOUT;

        #[cfg(windows)]
        {
            providers.push(Box::new(CliProvider::new(
                "winget",
                UpdateKind::Application,
                "winget",
                &["upgrade", "--accept-source-agreements"],
                true,
                timeout,
                parse_winget_output,
                |u| {
                    Some((
                        "winget".into(),
                        vec![
                            "upgrade".into(),
                            "--id".into(),
                            u.id.clone(),
                            "--exact".into(),
                        ],
                    ))
                },
            )));
            providers.push(Box::new(CliProvider::new(
                "choco",
                UpdateKind::Application,
                "choco",
                &["outdated", "-r"],
                true,
                timeout,
                parse_choco_output,
                |u| {
                    Some((
                        "choco".into(),
                        vec!["upgrade".into(), u.id.clone(), "-y".into()],
                    ))
                },
            )));
            providers.push(Box::new(CliProvider::new(
                "scoop",
                UpdateKind::Application,
                "scoop",
                &["status"],
                true,
                timeout,
                parse_scoop_output,
                |u| Some(("scoop".into(), vec!["update".into(), u.id.clone()])),
            )));
            providers.push(Box::new(CliProvider::new(
                "pnputil",
                UpdateKind::DriverFirmware,
                "pnputil",
                &["/enum-drivers"],
                false,
                timeout,
                parse_pnputil_drivers,
                |_| None,
            )));
        }

        #[cfg(target_os = "linux")]
        {
            providers.push(Box::new(CliProvider::new(
                "apt",
                UpdateKind::Os,
                "apt",
                &["list", "--upgradable"],
                false,
                timeout,
                parse_apt_upgradable,
                |u| {
                    Some((
                        "apt-get".into(),
                        vec![
                            "install".into(),
                            "--only-upgrade".into(),
                            "-y".into(),
                            u.id.clone(),
                        ],
                    ))
                },
            )));
            providers.push(Box::new(CliProvider::new(
                "dnf",
                UpdateKind::Os,
                "dnf",
                &["check-update", "-q"],
                true,
                timeout,
                parse_dnf_check_update,
                |u| {
                    Some((
                        "dnf".into(),
                        vec!["upgrade".into(), "-y".into(), u.id.clone()],
                    ))
                },
            )));
            providers.push(Box::new(CliProvider::new(
                "pacman",
                UpdateKind::Os,
                "checkupdates",
                &[],
                true,
                timeout,
                parse_pacman_checkupdates,
                |u| {
                    Some((
                        "pacman".into(),
                        vec!["-S".into(), "--noconfirm".into(), u.id.clone()],
                    ))
                },
            )));
            providers.push(Box::new(CliProvider::new(
                "zypper",
                UpdateKind::Os,
                "zypper",
                &["--non-interactive", "list-updates"],
                true,
                timeout,
                parse_zypper_list_updates,
                |u| {
                    Some((
                        "zypper".into(),
                        vec!["update".into(), "-y".into(), u.id.clone()],
                    ))
                },
            )));
            providers.push(Box::new(CliProvider::new(
                "flatpak",
                UpdateKind::Application,
                "flatpak",
                &[
                    "remote-ls",
                    "--updates",
                    "--columns=application,version,branch",
                ],
                true,
                timeout,
                parse_flatpak_updates,
                |u| {
                    Some((
                        "flatpak".into(),
                        vec!["update".into(), "-y".into(), u.id.clone()],
                    ))
                },
            )));
            providers.push(Box::new(CliProvider::new(
                "snap",
                UpdateKind::Application,
                "snap",
                &["refresh", "--list"],
                true,
                timeout,
                parse_snap_refresh_list,
                |u| Some(("snap".into(), vec!["refresh".into(), u.id.clone()])),
            )));
            providers.push(Box::new(CliProvider::new(
                "fwupdmgr",
                UpdateKind::DriverFirmware,
                "fwupdmgr",
                &["get-updates", "--json"],
                false,
                timeout,
                parse_fwupdmgr_json,
                |u| Some(("fwupdmgr".into(), vec!["update".into(), u.id.clone()])),
            )));
            providers.push(Box::new(CliProvider::new(
                "dkms",
                UpdateKind::DriverFirmware,
                "dkms",
                &["status"],
                false,
                timeout,
                parse_dkms_status,
                |_| None,
            )));
        }

        #[cfg(target_os = "macos")]
        {
            providers.push(Box::new(CliProvider::new(
                "brew",
                UpdateKind::Application,
                "brew",
                &["outdated", "--json=v2"],
                true,
                timeout,
                parse_brew_outdated_json,
                |u| Some(("brew".into(), vec!["upgrade".into(), u.id.clone()])),
            )));
            providers.push(Box::new(CliProvider::new(
                "mas",
                UpdateKind::Application,
                "mas",
                &["outdated"],
                true,
                timeout,
                parse_mas_outdated,
                |u| Some(("mas".into(), vec!["upgrade".into(), u.id.clone()])),
            )));
            providers.push(Box::new(CliProvider::new(
                "softwareupdate",
                UpdateKind::Os,
                "softwareupdate",
                &["--list"],
                true,
                timeout,
                parse_softwareupdate_list,
                |u| {
                    Some((
                        "softwareupdate".into(),
                        vec!["--install".into(), u.id.clone()],
                    ))
                },
            )));
        }

        // Cross-platform library & toolchain providers.
        providers.push(Box::new(CliProvider::new(
            "pip",
            UpdateKind::Library,
            "pip",
            &["list", "--outdated", "--format=json"],
            true,
            timeout,
            parse_pip_outdated_json,
            |u| {
                Some((
                    "pip".into(),
                    vec!["install".into(), "--upgrade".into(), u.id.clone()],
                ))
            },
        )));
        providers.push(Box::new(CliProvider::new(
            "npm",
            UpdateKind::Library,
            "npm",
            &["outdated", "-g", "--json"],
            true,
            timeout,
            parse_npm_outdated_json,
            |u| {
                Some((
                    "npm".into(),
                    vec![
                        "install".into(),
                        "-g".into(),
                        format!("{}@{}", u.id, u.available_version),
                    ],
                ))
            },
        )));
        providers.push(Box::new(CliProvider::new(
            "cargo",
            UpdateKind::Library,
            "cargo",
            &["outdated", "--root-deps-only"],
            true,
            timeout,
            parse_cargo_outdated_output,
            |u| {
                Some((
                    "cargo".into(),
                    vec!["update".into(), "-p".into(), u.id.clone()],
                ))
            },
        )));
        providers.push(Box::new(CliProvider::new(
            "rustup",
            UpdateKind::Library,
            "rustup",
            &["check"],
            true,
            timeout,
            parse_rustup_check,
            |_| Some(("rustup".into(), vec!["update".into()])),
        )));
        providers.push(Box::new(CliProvider::new(
            "go",
            UpdateKind::Library,
            "go",
            &["list", "-u", "-m", "all"],
            true,
            timeout,
            parse_go_list_updates,
            |u| {
                Some((
                    "go".into(),
                    vec!["get".into(), format!("{}@{}", u.id, u.available_version)],
                ))
            },
        )));

        Self { providers, timeout }
    }

    pub fn with_providers(providers: Vec<Box<dyn UpdateProvider>>) -> Self {
        Self {
            providers,
            timeout: DEFAULT_PROVIDER_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn provider_names(&self) -> Vec<&'static str> {
        self.providers.iter().map(|p| p.name()).collect()
    }

    /// Read-only audit across all registered providers.
    pub fn check_all(&self, offline_only: bool) -> Vec<AvailableUpdate> {
        self.check_all_detailed(offline_only).updates
    }

    /// Detailed read-only audit including per-provider diagnostics.
    pub fn check_all_detailed(&self, offline_only: bool) -> UpdateAuditReport {
        let mut report = UpdateAuditReport {
            offline_only,
            updates: Vec::new(),
            diagnostics: Vec::new(),
        };

        for provider in &self.providers {
            if offline_only && provider.requires_network() {
                report.diagnostics.push(ProviderDiagnostic {
                    provider: provider.name().to_string(),
                    kind: provider.kind(),
                    skipped: true,
                    message: "skipped in offline_only mode".to_string(),
                });
                continue;
            }
            if !provider.is_available() {
                report.diagnostics.push(ProviderDiagnostic {
                    provider: provider.name().to_string(),
                    kind: provider.kind(),
                    skipped: true,
                    message: "tool not installed on this host".to_string(),
                });
                continue;
            }
            match provider.check_updates(offline_only) {
                Ok(found) => {
                    let count = found.len();
                    report.updates.extend(found);
                    report.diagnostics.push(ProviderDiagnostic {
                        provider: provider.name().to_string(),
                        kind: provider.kind(),
                        skipped: false,
                        message: format!("{count} update(s) discovered"),
                    });
                }
                Err(err) => {
                    report.diagnostics.push(ProviderDiagnostic {
                        provider: provider.name().to_string(),
                        kind: provider.kind(),
                        skipped: false,
                        message: err.to_string(),
                    });
                }
            }
        }
        report
    }

    /// Build or execute an update apply plan.
    ///
    /// - When `dry_run == true`, never spawns any process and returns exact
    ///   commands for review.
    /// - When `dry_run == false`, requires `consent_granted == true`; otherwise
    ///   fails closed with [`UpdaterError::ConsentRequired`].
    pub fn apply_plan(
        &self,
        updates: &[AvailableUpdate],
        dry_run: bool,
        consent_granted: bool,
    ) -> Result<ApplyPlan> {
        if !dry_run && !consent_granted {
            return Err(UpdaterError::ConsentRequired(
                "applying native updates requires dry_run=false with explicit consent_granted=true"
                    .into(),
            ));
        }

        let mut steps = Vec::with_capacity(updates.len());
        for update in updates {
            let cmd = self
                .providers
                .iter()
                .find(|p| p.name().eq_ignore_ascii_case(&update.provider))
                .and_then(|p| p.apply_command(update))
                .or_else(|| default_apply_command(update));

            let Some((program, args)) = cmd else {
                steps.push(ApplyStep {
                    update_id: update.id.clone(),
                    provider: update.provider.clone(),
                    program: String::new(),
                    args: Vec::new(),
                    dry_run,
                    executed: false,
                    exit_code: None,
                    message: "provider is read-only / requires manual update".to_string(),
                });
                continue;
            };

            if dry_run {
                steps.push(ApplyStep {
                    update_id: update.id.clone(),
                    provider: update.provider.clone(),
                    program,
                    args,
                    dry_run: true,
                    executed: false,
                    exit_code: None,
                    message: "dry-run: command planned, not executed".to_string(),
                });
                continue;
            }

            match run_command_bounded(&program, &args, self.timeout) {
                Ok(out) => {
                    let ok = out.exit_code == Some(0);
                    steps.push(ApplyStep {
                        update_id: update.id.clone(),
                        provider: update.provider.clone(),
                        program,
                        args,
                        dry_run: false,
                        executed: true,
                        exit_code: out.exit_code,
                        message: if ok {
                            "update command completed".to_string()
                        } else {
                            format!(
                                "update command failed (exit {:?}): {}",
                                out.exit_code,
                                out.stderr.trim()
                            )
                        },
                    });
                }
                Err(err) => {
                    steps.push(ApplyStep {
                        update_id: update.id.clone(),
                        provider: update.provider.clone(),
                        program,
                        args,
                        dry_run: false,
                        executed: false,
                        exit_code: None,
                        message: err.to_string(),
                    });
                }
            }
        }

        Ok(ApplyPlan {
            dry_run,
            consent_granted,
            steps,
        })
    }
}

type OutputParser = fn(&str) -> Vec<AvailableUpdate>;
type ApplyBuilder = fn(&AvailableUpdate) -> Option<(String, Vec<String>)>;

struct CliProvider {
    name: &'static str,
    kind: UpdateKind,
    program: &'static str,
    args: &'static [&'static str],
    requires_network: bool,
    timeout: Duration,
    parser: OutputParser,
    apply: ApplyBuilder,
}

impl CliProvider {
    #[allow(clippy::too_many_arguments)]
    fn new(
        name: &'static str,
        kind: UpdateKind,
        program: &'static str,
        args: &'static [&'static str],
        requires_network: bool,
        timeout: Duration,
        parser: OutputParser,
        apply: ApplyBuilder,
    ) -> Self {
        Self {
            name,
            kind,
            program,
            args,
            requires_network,
            timeout,
            parser,
            apply,
        }
    }
}

impl UpdateProvider for CliProvider {
    fn name(&self) -> &'static str {
        self.name
    }

    fn kind(&self) -> UpdateKind {
        self.kind
    }

    fn is_available(&self) -> bool {
        command_exists(self.program)
    }

    fn requires_network(&self) -> bool {
        self.requires_network
    }

    fn check_updates(&self, offline_only: bool) -> Result<Vec<AvailableUpdate>> {
        if offline_only && self.requires_network {
            return Ok(Vec::new());
        }
        let args: Vec<String> = self.args.iter().map(|s| (*s).to_string()).collect();
        let output = run_command_bounded(self.program, &args, self.timeout)?;
        Ok((self.parser)(&output.stdout))
    }

    fn apply_command(&self, update: &AvailableUpdate) -> Option<(String, Vec<String>)> {
        (self.apply)(update)
    }
}

fn default_apply_command(update: &AvailableUpdate) -> Option<(String, Vec<String>)> {
    match update.provider.as_str() {
        "apt" => Some((
            "apt-get".into(),
            vec![
                "install".into(),
                "--only-upgrade".into(),
                "-y".into(),
                update.id.clone(),
            ],
        )),
        "winget" => Some((
            "winget".into(),
            vec![
                "upgrade".into(),
                "--id".into(),
                update.id.clone(),
                "--exact".into(),
            ],
        )),
        "brew" => Some(("brew".into(), vec!["upgrade".into(), update.id.clone()])),
        "pip" => Some((
            "pip".into(),
            vec!["install".into(), "--upgrade".into(), update.id.clone()],
        )),
        "npm" => Some((
            "npm".into(),
            vec![
                "install".into(),
                "-g".into(),
                format!("{}@{}", update.id, update.available_version),
            ],
        )),
        "fwupdmgr" => Some(("fwupdmgr".into(), vec!["update".into(), update.id.clone()])),
        _ => None,
    }
}

/// Captured bounded subprocess output.
#[derive(Debug, Clone)]
pub struct BoundedOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Maximum bytes captured per pipe (`stdout` / `stderr`) while still draining
/// any remaining output so the child never blocks on a full OS pipe buffer.
const MAX_CAPTURED_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

fn drain_pipe(mut pipe: impl Read) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if captured.len() < MAX_CAPTURED_OUTPUT_BYTES {
                    let room = MAX_CAPTURED_OUTPUT_BYTES - captured.len();
                    captured.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
        }
    }
    captured
}

/// Execute `program` with `args`, draining `stdout` and `stderr` concurrently
/// so large outputs cannot deadlock on OS pipe buffers, and killing the child
/// if it exceeds `timeout`.
pub fn run_command_bounded(
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<BoundedOutput> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| UpdaterError::Other(format!("failed to run {program}: {e}")))?;

    let stdout_handle = child
        .stdout
        .take()
        .map(|pipe| thread::spawn(move || drain_pipe(pipe)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|pipe| thread::spawn(move || drain_pipe(pipe)));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(UpdaterError::Other(format!(
                        "command `{program}` timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(UpdaterError::Other(format!(
                    "error waiting for `{program}`: {err}"
                )));
            }
        }
    };

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    Ok(BoundedOutput {
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
    })
}

fn command_exists(program: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                if dir.join(format!("{program}.{ext}")).is_file() {
                    return true;
                }
            }
        }
    }
    false
}

// --------------------------------------------------------------------------
// Output parsers (pure functions, unit-tested on fixture outputs across OSes)
// --------------------------------------------------------------------------

/// Parse `apt list --upgradable` output.
///
/// Example: `openssl/noble-updates 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]`
pub fn parse_apt_upgradable(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Listing") || trimmed.starts_with("WARNING") {
            continue;
        }
        let Some((pkg_part, rest)) = trimmed.split_once('/') else {
            continue;
        };
        let mut tokens = rest.split_whitespace();
        let source = tokens.next().unwrap_or("apt").to_string();
        let Some(available) = tokens.next() else {
            continue;
        };
        let current = trimmed
            .split("[upgradable from:")
            .nth(1)
            .and_then(|s| s.split(']').next())
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if pkg_part.is_empty() || available.is_empty() {
            continue;
        }
        let advisory = if source.contains("security") {
            Some("security-update".to_string())
        } else {
            None
        };
        updates.push(AvailableUpdate {
            id: pkg_part.trim().to_string(),
            name: pkg_part.trim().to_string(),
            kind: UpdateKind::Os,
            provider: "apt".to_string(),
            current_version: current,
            available_version: available.to_string(),
            source,
            advisory,
        });
    }
    updates
}

/// Parse `dnf check-update` output (`<pkg>.<arch>  <version>  <repo>`).
pub fn parse_dnf_check_update(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Last metadata")
            || trimmed.starts_with("Obsoleting")
            || trimmed.starts_with("Security:")
        {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let pkg = parts[0].split('.').next().unwrap_or(parts[0]);
        updates.push(AvailableUpdate {
            id: pkg.to_string(),
            name: pkg.to_string(),
            kind: UpdateKind::Os,
            provider: "dnf".to_string(),
            current_version: String::new(),
            available_version: parts[1].to_string(),
            source: parts[2].to_string(),
            advisory: None,
        });
    }
    updates
}

/// Parse `pacman` / `checkupdates` output (`<pkg> <old> -> <new>`).
pub fn parse_pacman_checkupdates(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 4 && parts[2] == "->" {
            updates.push(AvailableUpdate {
                id: parts[0].to_string(),
                name: parts[0].to_string(),
                kind: UpdateKind::Os,
                provider: "pacman".to_string(),
                current_version: parts[1].to_string(),
                available_version: parts[3].to_string(),
                source: "pacman".to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `zypper list-updates` pipe-delimited table.
pub fn parse_zypper_list_updates(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() >= 5 && cols[0] == "v" {
            updates.push(AvailableUpdate {
                id: cols[2].to_string(),
                name: cols[2].to_string(),
                kind: UpdateKind::Os,
                provider: "zypper".to_string(),
                current_version: cols[3].to_string(),
                available_version: cols[4].to_string(),
                source: cols[1].to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `flatpak remote-ls --updates --columns=application,version,branch`.
pub fn parse_flatpak_updates(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Application") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        let (id, ver, branch) = if cols.len() >= 2 {
            (
                cols[0].trim(),
                cols[1].trim(),
                cols.get(2).copied().unwrap_or("stable").trim(),
            )
        } else {
            let ws: Vec<&str> = trimmed.split_whitespace().collect();
            if ws.len() < 2 {
                continue;
            }
            (ws[0], ws[1], ws.get(2).copied().unwrap_or("stable"))
        };
        updates.push(AvailableUpdate {
            id: id.to_string(),
            name: id.to_string(),
            kind: UpdateKind::Application,
            provider: "flatpak".to_string(),
            current_version: String::new(),
            available_version: ver.to_string(),
            source: format!("flatpak/{branch}"),
            advisory: None,
        });
    }
    updates
}

/// Parse `snap refresh --list` table (`Name Version Rev Size Publisher Notes`).
pub fn parse_snap_refresh_list(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Name")
            || trimmed.starts_with("All snaps up to date")
        {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 2 {
            updates.push(AvailableUpdate {
                id: parts[0].to_string(),
                name: parts[0].to_string(),
                kind: UpdateKind::Application,
                provider: "snap".to_string(),
                current_version: String::new(),
                available_version: parts[1].to_string(),
                source: "snap".to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `winget upgrade` table output.
pub fn parse_winget_output(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    let mut in_table = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("---") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if trimmed.contains("upgrades available") || trimmed.starts_with("The following") {
            break;
        }
        // Columns separated by 2+ spaces: Name, Id, Version, Available, Source
        let cols: Vec<&str> = split_table_columns(trimmed);
        if cols.len() >= 4 {
            updates.push(AvailableUpdate {
                id: cols[1].to_string(),
                name: cols[0].to_string(),
                kind: UpdateKind::Application,
                provider: "winget".to_string(),
                current_version: cols[2].to_string(),
                available_version: cols[3].to_string(),
                source: cols.get(4).copied().unwrap_or("winget").to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `choco outdated -r` (`name|current|available|pinned`).
pub fn parse_choco_output(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.trim().split('|').collect();
        if cols.len() >= 3 && !cols[0].is_empty() {
            updates.push(AvailableUpdate {
                id: cols[0].to_string(),
                name: cols[0].to_string(),
                kind: UpdateKind::Application,
                provider: "choco".to_string(),
                current_version: cols[1].to_string(),
                available_version: cols[2].to_string(),
                source: "chocolatey".to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `scoop status` table (`Name  Installed Version  Latest Version  Missing Dependencies  Info`).
pub fn parse_scoop_output(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    let mut in_table = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("----") {
            in_table = true;
            continue;
        }
        if !in_table || trimmed.is_empty() {
            continue;
        }
        let cols = split_table_columns(trimmed);
        if cols.len() >= 3 {
            updates.push(AvailableUpdate {
                id: cols[0].to_string(),
                name: cols[0].to_string(),
                kind: UpdateKind::Application,
                provider: "scoop".to_string(),
                current_version: cols[1].to_string(),
                available_version: cols[2].to_string(),
                source: "scoop".to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `brew outdated --json=v2` output (`formulae` and `casks`).
pub fn parse_brew_outdated_json(output: &str) -> Vec<AvailableUpdate> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(output) else {
        return Vec::new();
    };
    let mut updates = Vec::new();
    for (section, source) in [("formulae", "homebrew-formula"), ("casks", "homebrew-cask")] {
        let Some(arr) = val.get(section).and_then(|v| v.as_array()) else {
            continue;
        };
        for item in arr {
            let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let current = item
                .get("installed_versions")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let available = item
                .get("current_version")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if available.is_empty() {
                continue;
            }
            updates.push(AvailableUpdate {
                id: name.to_string(),
                name: name.to_string(),
                kind: UpdateKind::Application,
                provider: "brew".to_string(),
                current_version: current,
                available_version: available,
                source: source.to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `mas outdated` output (`<id> <Name> (<current> -> <available>)`).
pub fn parse_mas_outdated(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some((id, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let rest = rest.trim();
        let Some(open) = rest.rfind('(') else {
            continue;
        };
        let name = rest[..open].trim();
        let versions = rest[open + 1..].trim_end_matches(')');
        let Some((cur, avail)) = versions.split_once("->") else {
            continue;
        };
        updates.push(AvailableUpdate {
            id: id.trim().to_string(),
            name: name.to_string(),
            kind: UpdateKind::Application,
            provider: "mas".to_string(),
            current_version: cur.trim().to_string(),
            available_version: avail.trim().to_string(),
            source: "mac-app-store".to_string(),
            advisory: None,
        });
    }
    updates
}

/// Parse macOS `softwareupdate --list` output.
pub fn parse_softwareupdate_list(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    let mut pending_label: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(label) = trimmed
            .strip_prefix("* Label:")
            .or_else(|| trimmed.strip_prefix("- Label:"))
        {
            pending_label = Some(label.trim().to_string());
        } else if trimmed.starts_with("Title:") {
            let label = pending_label
                .take()
                .unwrap_or_else(|| "macos-update".into());
            let mut title = label.clone();
            let mut version = String::new();
            for field in trimmed.split(',') {
                let field = field.trim();
                if let Some(t) = field.strip_prefix("Title:") {
                    title = t.trim().to_string();
                } else if let Some(v) = field.strip_prefix("Version:") {
                    version = v.trim().to_string();
                }
            }
            updates.push(AvailableUpdate {
                id: label,
                name: title,
                kind: UpdateKind::Os,
                provider: "softwareupdate".to_string(),
                current_version: String::new(),
                available_version: version,
                source: "apple-softwareupdate".to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `pip list --outdated --format=json` output.
pub fn parse_pip_outdated_json(output: &str) -> Vec<AvailableUpdate> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(output) else {
        return Vec::new();
    };
    let mut updates = Vec::new();
    for item in arr {
        let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let current = item
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let available = item
            .get("latest_version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if available.is_empty() {
            continue;
        }
        updates.push(AvailableUpdate {
            id: name.to_string(),
            name: name.to_string(),
            kind: UpdateKind::Library,
            provider: "pip".to_string(),
            current_version: current,
            available_version: available,
            source: "pypi".to_string(),
            advisory: None,
        });
    }
    updates
}

/// Parse `npm outdated -g --json` output.
pub fn parse_npm_outdated_json(output: &str) -> Vec<AvailableUpdate> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(output)
    else {
        return Vec::new();
    };
    let mut updates = Vec::new();
    for (name, entry) in map {
        let current = entry
            .get("current")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let latest = entry
            .get("latest")
            .or_else(|| entry.get("wanted"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if latest.is_empty() || latest == current {
            continue;
        }
        updates.push(AvailableUpdate {
            id: name.clone(),
            name,
            kind: UpdateKind::Library,
            provider: "npm".to_string(),
            current_version: current,
            available_version: latest,
            source: "npm".to_string(),
            advisory: None,
        });
    }
    updates
}

/// Parse `cargo outdated` table output (`Name  Project  Compat  Latest  Kind  Platform`).
pub fn parse_cargo_outdated_output(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    let mut in_table = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("----") {
            in_table = true;
            continue;
        }
        if !in_table || trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 4 && parts[1] != parts[3] {
            updates.push(AvailableUpdate {
                id: parts[0].to_string(),
                name: parts[0].to_string(),
                kind: UpdateKind::Library,
                provider: "cargo".to_string(),
                current_version: parts[1].to_string(),
                available_version: parts[3].to_string(),
                source: "crates.io".to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `rustup check` output (`stable-x86_64-... - Update available : 1.82.0 -> 1.83.0`).
pub fn parse_rustup_check(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some((target, rest)) = trimmed.split_once(" - Update available :") else {
            continue;
        };
        let Some((cur, avail)) = rest.split_once("->") else {
            continue;
        };
        let cur_ver = cur.split_whitespace().next().unwrap_or("").trim();
        let avail_ver = avail.split_whitespace().next().unwrap_or("").trim();
        updates.push(AvailableUpdate {
            id: target.trim().to_string(),
            name: target.trim().to_string(),
            kind: UpdateKind::Library,
            provider: "rustup".to_string(),
            current_version: cur_ver.to_string(),
            available_version: avail_ver.to_string(),
            source: "rustup".to_string(),
            advisory: None,
        });
    }
    updates
}

/// Parse `go list -u -m all` (`module/path v1.2.0 [v1.3.0]`).
pub fn parse_go_list_updates(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some((left, right)) = trimmed.split_once('[') else {
            continue;
        };
        let avail = right.trim_end_matches(']').trim();
        let parts: Vec<&str> = left.split_whitespace().collect();
        if parts.len() >= 2 && !avail.is_empty() {
            updates.push(AvailableUpdate {
                id: parts[0].to_string(),
                name: parts[0].to_string(),
                kind: UpdateKind::Library,
                provider: "go".to_string(),
                current_version: parts[1].to_string(),
                available_version: avail.to_string(),
                source: "go-modules".to_string(),
                advisory: None,
            });
        }
    }
    updates
}

/// Parse `fwupdmgr get-updates --json` output.
pub fn parse_fwupdmgr_json(output: &str) -> Vec<AvailableUpdate> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(output) else {
        return Vec::new();
    };
    let Some(devices) = val.get("Devices").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut updates = Vec::new();
    for dev in devices {
        let dev_id = dev
            .get("DeviceId")
            .and_then(|v| v.as_str())
            .unwrap_or("firmware");
        let dev_name = dev.get("Name").and_then(|v| v.as_str()).unwrap_or(dev_id);
        let current = dev
            .get("Version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let Some(releases) = dev.get("Releases").and_then(|v| v.as_array()) else {
            continue;
        };
        let Some(latest) = releases.first() else {
            continue;
        };
        let available = latest
            .get("Version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if available.is_empty() || available == current {
            continue;
        }
        let advisory = latest
            .get("Urgency")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                latest
                    .get("Summary")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
        updates.push(AvailableUpdate {
            id: dev_id.to_string(),
            name: dev_name.to_string(),
            kind: UpdateKind::DriverFirmware,
            provider: "fwupdmgr".to_string(),
            current_version: current,
            available_version: available,
            source: "lvfs".to_string(),
            advisory,
        });
    }
    updates
}

/// Parse `pnputil /enum-drivers` output (flags inbox/third-party drivers whose
/// date is older than 3 years as review advisories).
pub fn parse_pnputil_drivers(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    let mut published = String::new();
    let mut provider_name = String::new();
    let mut version = String::new();

    let flush = |published: &mut String,
                 provider_name: &mut String,
                 version: &mut String,
                 out: &mut Vec<AvailableUpdate>| {
        if !published.is_empty() && !version.is_empty() {
            // Version format: "MM/DD/YYYY 10.0.19041.1"
            let parts: Vec<&str> = version.split_whitespace().collect();
            let year = parts
                .first()
                .and_then(|d| d.rsplit('/').next())
                .and_then(|y| y.parse::<u32>().ok());
            if let Some(y) = year {
                if y <= 2022 {
                    out.push(AvailableUpdate {
                        id: published.clone(),
                        name: if provider_name.is_empty() {
                            published.clone()
                        } else {
                            format!("{provider_name} ({published})")
                        },
                        kind: UpdateKind::DriverFirmware,
                        provider: "pnputil".to_string(),
                        current_version: parts.get(1).copied().unwrap_or(version).to_string(),
                        available_version: "check-vendor".to_string(),
                        source: "windows-driver-store".to_string(),
                        advisory: Some(format!("driver dated {y}")),
                    });
                }
            }
        }
        published.clear();
        provider_name.clear();
        version.clear();
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(
                &mut published,
                &mut provider_name,
                &mut version,
                &mut updates,
            );
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "published name" {
                published = val.to_string();
            } else if key == "provider name" {
                provider_name = val.to_string();
            } else if key == "driver version" {
                version = val.to_string();
            }
        }
    }
    flush(
        &mut published,
        &mut provider_name,
        &mut version,
        &mut updates,
    );
    updates
}

/// Parse `dkms status` output, flagging modules that are added/built but not installed.
pub fn parse_dkms_status(output: &str) -> Vec<AvailableUpdate> {
    let mut updates = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.ends_with("installed") {
            continue;
        }
        if let Some((module_ver, rest)) = trimmed.split_once(',') {
            let (name, ver) = module_ver
                .split_once('/')
                .unwrap_or((module_ver.trim(), ""));
            updates.push(AvailableUpdate {
                id: name.trim().to_string(),
                name: name.trim().to_string(),
                kind: UpdateKind::DriverFirmware,
                provider: "dkms".to_string(),
                current_version: ver.trim().to_string(),
                available_version: "rebuild-required".to_string(),
                source: "dkms".to_string(),
                advisory: Some(rest.trim().to_string()),
            });
        }
    }
    updates
}

fn split_table_columns(line: &str) -> Vec<&str> {
    let mut cols = Vec::new();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b' ' {
            let space_start = i;
            while i < bytes.len() && bytes[i] == b' ' {
                i += 1;
            }
            if i - space_start >= 2 {
                let col = line[start..space_start].trim();
                if !col.is_empty() {
                    cols.push(col);
                }
                start = i;
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeProvider {
        name: &'static str,
        kind: UpdateKind,
        needs_net: bool,
        updates: Vec<AvailableUpdate>,
    }

    impl UpdateProvider for FakeProvider {
        fn name(&self) -> &'static str {
            self.name
        }
        fn kind(&self) -> UpdateKind {
            self.kind
        }
        fn is_available(&self) -> bool {
            true
        }
        fn requires_network(&self) -> bool {
            self.needs_net
        }
        fn check_updates(&self, offline_only: bool) -> Result<Vec<AvailableUpdate>> {
            if offline_only && self.needs_net {
                panic!("online provider must not be called in offline_only mode");
            }
            Ok(self.updates.clone())
        }
        fn apply_command(&self, update: &AvailableUpdate) -> Option<(String, Vec<String>)> {
            Some((self.name.into(), vec!["upgrade".into(), update.id.clone()]))
        }
    }

    #[test]
    fn parses_apt_winget_brew_pip_npm_and_fwupdmgr_fixtures() {
        let apt = parse_apt_upgradable(
            "Listing... Done\nopenssl/noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]\ncurl/noble-updates 8.5.0-2ubuntu10.4 amd64 [upgradable from: 8.5.0-2ubuntu10.1]\n",
        );
        assert_eq!(apt.len(), 2);
        assert_eq!(apt[0].id, "openssl");
        assert_eq!(apt[0].current_version, "3.0.13-0ubuntu3.1");
        assert_eq!(apt[0].available_version, "3.0.13-0ubuntu3.4");
        assert_eq!(apt[0].advisory.as_deref(), Some("security-update"));

        let winget = parse_winget_output(
            "Name               Id                     Version   Available  Source\n\
             ---------------------------------------------------------------------\n\
             7-Zip              7zip.7zip              23.01     24.08      winget\n\
             Git                Git.Git                2.45.0    2.47.1     winget\n\
             2 upgrades available.\n",
        );
        assert_eq!(winget.len(), 2);
        assert_eq!(winget[0].id, "7zip.7zip");
        assert_eq!(winget[0].current_version, "23.01");
        assert_eq!(winget[0].available_version, "24.08");

        let brew = parse_brew_outdated_json(
            r#"{"formulae":[{"name":"ripgrep","installed_versions":["14.0.3"],"current_version":"14.1.1"}],"casks":[{"name":"firefox","installed_versions":["130.0"],"current_version":"132.0"}]}"#,
        );
        assert_eq!(brew.len(), 2);
        assert_eq!(brew[0].id, "ripgrep");
        assert_eq!(brew[1].source, "homebrew-cask");

        let pip = parse_pip_outdated_json(
            r#"[{"name":"requests","version":"2.31.0","latest_version":"2.32.3"}]"#,
        );
        assert_eq!(pip.len(), 1);
        assert_eq!(pip[0].kind, UpdateKind::Library);
        assert_eq!(pip[0].available_version, "2.32.3");

        let npm = parse_npm_outdated_json(
            r#"{"typescript":{"current":"5.5.4","wanted":"5.6.3","latest":"5.6.3"}}"#,
        );
        assert_eq!(npm.len(), 1);
        assert_eq!(npm[0].id, "typescript");
        assert_eq!(npm[0].available_version, "5.6.3");

        let fw = parse_fwupdmgr_json(
            r#"{"Devices":[{"DeviceId":"dev-nvme0","Name":"Samsung SSD 990 PRO","Version":"3B2QJXD7","Releases":[{"Version":"4B2QJXD7","Urgency":"high"}]}]}"#,
        );
        assert_eq!(fw.len(), 1);
        assert_eq!(fw[0].kind, UpdateKind::DriverFirmware);
        assert_eq!(fw[0].available_version, "4B2QJXD7");
        assert_eq!(fw[0].advisory.as_deref(), Some("high"));

        let pnputil = parse_pnputil_drivers(
            "Published Name:     oem12.inf\nProvider Name:      Realtek\nDriver Version:     05/12/2021 10.0.19041.1\n\nPublished Name:     oem14.inf\nProvider Name:      NVIDIA\nDriver Version:     01/15/2026 32.0.15.6600\n",
        );
        assert_eq!(pnputil.len(), 1);
        assert_eq!(pnputil[0].id, "oem12.inf");
    }

    #[test]
    fn offline_mode_skips_network_providers_and_apply_requires_consent() {
        let local_update = AvailableUpdate {
            id: "openssl".into(),
            name: "openssl".into(),
            kind: UpdateKind::Os,
            provider: "apt".into(),
            current_version: "3.0.1".into(),
            available_version: "3.0.2".into(),
            source: "apt".into(),
            advisory: None,
        };
        let online_update = AvailableUpdate {
            id: "requests".into(),
            name: "requests".into(),
            kind: UpdateKind::Library,
            provider: "pip".into(),
            current_version: "2.31.0".into(),
            available_version: "2.32.3".into(),
            source: "pypi".into(),
            advisory: None,
        };

        let mgr = UpdateManager::with_providers(vec![
            Box::new(FakeProvider {
                name: "apt",
                kind: UpdateKind::Os,
                needs_net: false,
                updates: vec![local_update.clone()],
            }),
            Box::new(FakeProvider {
                name: "pip",
                kind: UpdateKind::Library,
                needs_net: true,
                updates: vec![online_update],
            }),
        ]);

        let offline = mgr.check_all_detailed(true);
        assert_eq!(offline.updates.len(), 1);
        assert_eq!(offline.updates[0].id, "openssl");
        assert!(offline
            .diagnostics
            .iter()
            .any(|d| d.provider == "pip" && d.skipped));

        let online = mgr.check_all(false);
        assert_eq!(online.len(), 2);

        // Dry-run returns planned commands without executing anything.
        let plan = mgr
            .apply_plan(std::slice::from_ref(&local_update), true, false)
            .expect("dry-run plan");
        assert!(plan.dry_run);
        assert_eq!(plan.steps.len(), 1);
        assert!(!plan.steps[0].executed);
        assert_eq!(plan.steps[0].program, "apt");
        assert_eq!(plan.steps[0].args, vec!["upgrade", "openssl"]);

        // Real apply without explicit consent must fail closed.
        let err = mgr
            .apply_plan(&[local_update], false, false)
            .expect_err("consent required");
        assert!(matches!(err, UpdaterError::ConsentRequired(_)));
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_drains_large_output_without_pipe_deadlock() {
        // Produce >128 KiB on stdout (exceeds Linux's 64 KiB pipe buffer) to
        // prove concurrent pipe draining avoids blocking in `try_wait`.
        let args = vec![
            "-c".to_string(),
            "dd if=/dev/zero bs=1024 count=160 2>/dev/null | tr '\\0' 'A'".to_string(),
        ];
        let out = run_command_bounded("sh", &args, Duration::from_secs(5))
            .expect("large stdout must complete without timing out");
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.stdout.len(), 160 * 1024);
    }
}
