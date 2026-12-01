//! Native Linux/macOS startup inventory.
//!
//! Linux reads freedesktop autostart entries, systemd user units, user crontab
//! entries (`crontab -l`, read-only audit), and (for inventory only) enabled
//! system services. macOS reads launchd agents and daemons. Every item keeps
//! the source file in [`NativeSource`] so the scanner can record where it came
//! from and the fixer can rename it.
//!
//! Mutations are deliberately conservative:
//! * `.desktop` and launchd `.plist` files are renamed to `*.disabled` (and
//!   back again when re-enabled);
//! * launchd additionally runs `launchctl unload`/`load` only when
//!   `AEGIS_LAUNCHCTL_CONSENT=1` is set;
//! * systemd user units support dry-run planning by default and execute
//!   `systemctl --user enable|disable <unit>` only when explicit consent
//!   (`AEGIS_SYSTEMD_CONSENT=1` or [`set_systemd_unit_enabled`]) is provided;
//! * system services and user crontab entries are read-only audit inventory.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use asc_core::model::{FixContext, ProblemItem};
use asc_core::{AppPaths, AscError, Result};

use crate::item::{StartupItem, StartupLocation, StartupSource};
use crate::manager::{StartupAction, StartupBackup, StartupChange};
#[cfg(target_os = "linux")]
use crate::util::split_command_line;

pub const KIND_DESKTOP: &str = "desktop";
pub const KIND_LAUNCH_AGENT: &str = "launch_agent";
pub const KIND_LAUNCH_DAEMON: &str = "launch_daemon";
pub const KIND_SYSTEMD_UNIT: &str = "systemd_unit";
pub const KIND_SYSTEM_UNIT: &str = "system_unit";
pub const KIND_CRONTAB: &str = "crontab";

/// Environment variable that grants explicit consent to run
/// `systemctl --user enable|disable` for [`NativeKind::SystemdUnit`] entries.
pub const SYSTEMD_CONSENT_ENV: &str = "AEGIS_SYSTEMD_CONSENT";

/// Where a native startup item came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeKind {
    Desktop,
    LaunchAgent,
    LaunchDaemon,
    /// systemd user unit: dry-run by default, toggled via `systemctl --user`
    /// only when explicit consent is passed.
    SystemdUnit,
    /// Enabled system service: read-only inventory.
    SystemUnit,
    /// User crontab entry (`crontab -l`): read-only audit inventory.
    Crontab,
}

impl NativeKind {
    pub fn key(self) -> &'static str {
        match self {
            Self::Desktop => KIND_DESKTOP,
            Self::LaunchAgent => KIND_LAUNCH_AGENT,
            Self::LaunchDaemon => KIND_LAUNCH_DAEMON,
            Self::SystemdUnit => KIND_SYSTEMD_UNIT,
            Self::SystemUnit => KIND_SYSTEM_UNIT,
            Self::Crontab => KIND_CRONTAB,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            KIND_DESKTOP => Some(Self::Desktop),
            KIND_LAUNCH_AGENT => Some(Self::LaunchAgent),
            KIND_LAUNCH_DAEMON => Some(Self::LaunchDaemon),
            KIND_SYSTEMD_UNIT => Some(Self::SystemdUnit),
            KIND_SYSTEM_UNIT => Some(Self::SystemUnit),
            KIND_CRONTAB => Some(Self::Crontab),
            _ => None,
        }
    }

    /// True when the item is reported as read-only audit inventory and never
    /// mutated by this crate.
    pub fn read_only(self) -> bool {
        matches!(self, Self::SystemUnit | Self::Crontab)
    }

    fn is_plist(self) -> bool {
        matches!(self, Self::LaunchAgent | Self::LaunchDaemon)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSource {
    pub path: PathBuf,
    pub kind: NativeKind,
}

impl NativeSource {
    pub fn new(path: impl Into<PathBuf>, kind: NativeKind) -> Self {
        Self {
            path: path.into(),
            kind,
        }
    }

    pub fn enabled(&self) -> bool {
        !current_path(self)
            .file_name()
            .map(|name| name.to_string_lossy().ends_with(".disabled"))
            .unwrap_or(false)
    }
}

/// Enumerate native startup entries and their backing files.
pub fn enumerate_with_sources(
    paths: &AppPaths,
) -> Result<Vec<(StartupItem, Option<NativeSource>)>> {
    #[cfg(target_os = "linux")]
    {
        Ok(linux::enumerate(paths))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos::enumerate(paths))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = paths;
        Ok(Vec::new())
    }
}

/// Enumerate native startup entries without their source metadata.
pub fn enumerate(paths: &AppPaths) -> Result<Vec<StartupItem>> {
    Ok(enumerate_with_sources(paths)?
        .into_iter()
        .map(|(item, _)| item)
        .collect())
}

/// Recompute the source file for a problem created by the native scanner.
pub fn source_for_problem(problem: &ProblemItem) -> Option<NativeSource> {
    let path = problem.metadata.get(crate::META_NATIVE_PATH)?;
    let kind = problem
        .metadata
        .get(crate::META_NATIVE_KIND)
        .and_then(|value| NativeKind::parse(value))?;
    Some(NativeSource::new(path, kind))
}

pub fn is_native_problem(problem: &ProblemItem) -> bool {
    source_for_problem(problem).is_some()
}

/// Enable or disable one native startup entry.
pub fn set_enabled(problem: &ProblemItem, enable: bool, ctx: &FixContext) -> Result<StartupChange> {
    set_enabled_with_consent(problem, enable, ctx, systemd_consent())
}

/// Enable or disable one native startup entry with explicit systemd user-unit
/// consent control.
pub fn set_enabled_with_consent(
    problem: &ProblemItem,
    enable: bool,
    ctx: &FixContext,
    allow_systemd_toggle: bool,
) -> Result<StartupChange> {
    let source = source_for_problem(problem).ok_or_else(|| {
        AscError::InvalidData(format!("{}: missing native startup source", problem.title))
    })?;
    let action = if enable {
        StartupAction::Enable
    } else {
        StartupAction::Disable
    };
    let mut change = StartupChange {
        item_id: problem.id.clone(),
        name: problem.title.clone(),
        action,
        changed: false,
        dry_run: ctx.dry_run,
        backup_id: None,
        message: String::new(),
    };

    if source.kind.read_only() {
        return Err(AscError::Permission(format!(
            "{} is a {} entry and is reported read-only",
            problem.title,
            source.kind.key()
        )));
    }

    if source.kind == NativeKind::SystemdUnit {
        let unit_raw = source
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| problem.title.clone());
        let unit = validate_systemd_unit_name(&unit_raw)?;
        if ctx.dry_run {
            let args = systemd_unit_command(&unit, enable)?;
            change.changed = true;
            change.message = format!("dry run: would execute `systemctl {}`", args.join(" "));
            return Ok(change);
        }
        if !allow_systemd_toggle {
            return Err(AscError::Permission(format!(
                "{} is a {} entry and requires explicit consent ({SYSTEMD_CONSENT_ENV}=1)",
                problem.title,
                source.kind.key()
            )));
        }
        if let Some(item) = StartupItem::from_problem(problem) {
            change.backup_id = write_backup(&item, ctx, action, !enable)?;
        }
        run_systemctl_user(enable, &unit)?;
        change.changed = true;
        change.message = format!(
            "{} systemd user unit {unit} via systemctl --user",
            if enable { "enabled" } else { "disabled" }
        );
        return Ok(change);
    }

    let active_path = current_path(&source);
    let currently_enabled = !active_path
        .file_name()
        .map(|name| name.to_string_lossy().ends_with(".disabled"))
        .unwrap_or(false);
    if currently_enabled == enable {
        change.message = if enable {
            format!("{} is already enabled", problem.title)
        } else {
            format!("{} is already disabled", problem.title)
        };
        return Ok(change);
    }
    if ctx.dry_run {
        change.changed = true;
        change.message = format!(
            "dry run: would {} {}",
            if enable { "enable" } else { "disable" },
            problem.title
        );
        return Ok(change);
    }

    let item = StartupItem::from_problem(problem).ok_or_else(|| {
        AscError::InvalidData(format!("{}: missing startup metadata", problem.title))
    })?;
    change.backup_id = write_backup(&item, ctx, action, currently_enabled)?;

    let mut notes = Vec::new();
    if source.kind.is_plist() && launchctl_consent() && currently_enabled && !enable {
        if let Err(error) = run_launchctl(false, &active_path) {
            notes.push(format!("launchctl unload failed: {error}"));
        }
    }

    rename_entry(&active_path, enable)?;

    if source.kind.is_plist() && launchctl_consent() && enable {
        let enabled_path = enabled_path(&active_path);
        if let Err(error) = run_launchctl(true, &enabled_path) {
            notes.push(format!("launchctl load failed: {error}"));
        }
    }

    change.changed = true;
    change.message = format!(
        "{} {}{}",
        if enable { "enabled" } else { "disabled" },
        problem.title,
        if notes.is_empty() {
            String::new()
        } else {
            format!(" ({})", notes.join("; "))
        }
    );
    Ok(change)
}

/// The file that currently backs the entry: the original path when it exists,
/// otherwise its `.disabled` sibling.
fn current_path(source: &NativeSource) -> PathBuf {
    if source.path.exists() {
        return source.path.clone();
    }
    let disabled = disabled_path(&source.path);
    if disabled.exists() {
        return disabled;
    }
    let enabled = enabled_path(&source.path);
    if enabled.exists() {
        return enabled;
    }
    source.path.clone()
}

fn enabled_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    if value.to_string_lossy().ends_with(".disabled") {
        let text = value.to_string_lossy();
        value = text.trim_end_matches(".disabled").into();
    }
    PathBuf::from(value)
}

fn disabled_path(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    if !value.to_string_lossy().ends_with(".disabled") {
        value.push(".disabled");
    }
    PathBuf::from(value)
}

fn rename_entry(path: &Path, enable: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| AscError::io(path, error))?;
    if metadata.file_type().is_symlink() {
        return Err(AscError::Permission(format!(
            "refusing to rename symlinked startup entry {}",
            path.display()
        )));
    }
    let target = if enable {
        let target = enabled_path(path);
        if target.exists() {
            return Err(AscError::Permission(format!(
                "cannot enable {}: {} already exists",
                path.display(),
                target.display()
            )));
        }
        target
    } else {
        let target = disabled_path(path);
        if target.exists() {
            return Err(AscError::Permission(format!(
                "cannot disable {}: {} already exists",
                path.display(),
                target.display()
            )));
        }
        target
    };
    fs::rename(path, &target).map_err(|error| AscError::io(path, error))
}

fn launchctl_consent() -> bool {
    std::env::var("AEGIS_LAUNCHCTL_CONSENT")
        .map(|value| {
            let value = value.trim().to_ascii_lowercase();
            matches!(value.as_str(), "1" | "true" | "yes" | "on")
        })
        .unwrap_or(false)
}

fn systemd_consent() -> bool {
    std::env::var(SYSTEMD_CONSENT_ENV)
        .map(|value| {
            let value = value.trim().to_ascii_lowercase();
            matches!(value.as_str(), "1" | "true" | "yes" | "on")
        })
        .unwrap_or(false)
}

/// Validate a systemd user unit filename before passing it to `systemctl --user`.
pub fn validate_systemd_unit_name(unit: &str) -> Result<String> {
    let trimmed = unit.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(AscError::InvalidData(format!(
            "invalid systemd unit name: {unit:?}"
        )));
    }
    let valid_ext = [".service", ".timer", ".socket", ".path"]
        .iter()
        .any(|ext| trimmed.ends_with(ext));
    let valid_chars = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-'));
    if !valid_ext || !valid_chars {
        return Err(AscError::InvalidData(format!(
            "unsupported systemd unit name: {trimmed:?}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Build the `systemctl` argument list for enabling/disabling a user unit.
pub fn systemd_unit_command(unit: &str, enable: bool) -> Result<Vec<String>> {
    let unit = validate_systemd_unit_name(unit)?;
    let subcommand = if enable { "enable" } else { "disable" };
    Ok(vec!["--user".into(), subcommand.into(), unit])
}

/// Toggle a systemd user unit via `systemctl --user enable|disable <unit>`.
///
/// Dry-run returns a planned [`StartupChange`] without executing `systemctl`.
/// Live execution requires `consent == true`; otherwise it returns
/// [`AscError::Permission`].
pub fn set_systemd_unit_enabled(
    unit: &str,
    enable: bool,
    consent: bool,
    dry_run: bool,
) -> Result<StartupChange> {
    let unit = validate_systemd_unit_name(unit)?;
    let action = if enable {
        StartupAction::Enable
    } else {
        StartupAction::Disable
    };
    if dry_run {
        let args = systemd_unit_command(&unit, enable)?;
        return Ok(StartupChange {
            item_id: unit.clone(),
            name: unit,
            action,
            changed: true,
            dry_run: true,
            backup_id: None,
            message: format!("dry run: would execute `systemctl {}`", args.join(" ")),
        });
    }
    if !consent {
        return Err(AscError::Permission(format!(
            "toggling systemd user unit {unit} requires explicit consent ({SYSTEMD_CONSENT_ENV}=1)"
        )));
    }
    run_systemctl_user(enable, &unit)?;
    Ok(StartupChange {
        item_id: unit.clone(),
        name: unit.clone(),
        action,
        changed: true,
        dry_run: false,
        backup_id: None,
        message: format!(
            "{} systemd user unit {unit} via systemctl --user",
            if enable { "enabled" } else { "disabled" }
        ),
    })
}

fn run_systemctl_user(enable: bool, unit: &str) -> Result<()> {
    let args = systemd_unit_command(unit, enable)?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output =
        run_cmd_with_timeout("systemctl", &arg_refs, Duration::from_secs(10)).ok_or_else(|| {
            AscError::Fix(format!(
                "systemctl --user timed out or unavailable for {unit}"
            ))
        })?;
    if output.success {
        Ok(())
    } else {
        let detail = if output.stderr.trim().is_empty() {
            output.stdout.trim()
        } else {
            output.stderr.trim()
        };
        Err(AscError::Fix(format!(
            "systemctl {} failed: {}",
            args.join(" "),
            detail
        )))
    }
}

struct CmdOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

fn run_cmd_with_timeout(program: &str, args: &[&str], timeout: Duration) -> Option<CmdOutput> {
    use std::io::Read;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    // Drain stdout and stderr concurrently on reader threads so large output
    // (>64 KiB pipe buffer) can never deadlock `try_wait()`.
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(25));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return None;
            }
        }
    };
    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    Some(CmdOutput {
        success: status.success(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

// ---------------------------------------------------------------------------
// User crontab audit (read-only)
// ---------------------------------------------------------------------------

/// One parsed line from a user crontab (`crontab -l`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrontabEntry {
    pub schedule: String,
    pub command: String,
    pub raw_line: String,
    pub is_reboot: bool,
}

/// Parse standard Vixie/systemd user crontab text into read-only audit entries.
/// Skips comments, blank lines, and `KEY=VALUE` environment assignments.
pub fn parse_crontab(text: &str) -> Vec<CrontabEntry> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Skip environment assignments such as `SHELL=/bin/bash` or `PATH=...`.
        let first_token = trimmed.split_whitespace().next().unwrap_or_default();
        if first_token.contains('=')
            && !first_token.starts_with('@')
            && !first_token.starts_with('*')
            && !first_token
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
        {
            continue;
        }

        if trimmed.starts_with('@') {
            let Some(split_idx) = trimmed.find(char::is_whitespace) else {
                continue;
            };
            let schedule = trimmed[..split_idx].to_string();
            let command = trimmed[split_idx..].trim().to_string();
            if command.is_empty() {
                continue;
            }
            let is_reboot = schedule.eq_ignore_ascii_case("@reboot");
            out.push(CrontabEntry {
                schedule,
                command,
                raw_line: trimmed.to_string(),
                is_reboot,
            });
            continue;
        }

        // Standard 5-field cron expression: `min hour dom mon dow command...`
        let mut fields = Vec::with_capacity(5);
        let mut rest = trimmed;
        let mut valid = true;
        for _ in 0..5 {
            rest = rest.trim_start();
            if rest.is_empty() {
                valid = false;
                break;
            }
            let next_ws = rest.find(char::is_whitespace);
            match next_ws {
                Some(idx) => {
                    fields.push(&rest[..idx]);
                    rest = &rest[idx..];
                }
                None => {
                    valid = false;
                    break;
                }
            }
        }
        let command = rest.trim();
        if !valid || command.is_empty() {
            continue;
        }
        out.push(CrontabEntry {
            schedule: fields.join(" "),
            command: command.to_string(),
            raw_line: trimmed.to_string(),
            is_reboot: false,
        });
    }
    out
}

/// Enumerate the current user's crontab entries via `crontab -l` (read-only).
/// Returns an empty list if no crontab exists or `crontab` is unavailable.
pub fn enumerate_user_crontab() -> Vec<CrontabEntry> {
    #[cfg(target_os = "linux")]
    {
        match run_cmd_with_timeout("crontab", &["-l"], Duration::from_secs(3)) {
            Some(output) if output.success => parse_crontab(&output.stdout),
            _ => Vec::new(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

fn run_launchctl(load: bool, path: &Path) -> Result<()> {
    let subcommand = if load { "load" } else { "unload" };
    let status = Command::new("launchctl")
        .arg(subcommand)
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| AscError::Other(format!("launchctl {subcommand}: {error}")))?;
    if status.status.success() {
        Ok(())
    } else {
        Err(AscError::Other(format!(
            "launchctl {subcommand} {} exited with {:?}: {}",
            path.display(),
            status.status.code(),
            String::from_utf8_lossy(&status.stderr).trim()
        )))
    }
}

fn write_backup(
    item: &StartupItem,
    ctx: &FixContext,
    action: StartupAction,
    previous_enabled: bool,
) -> Result<Option<String>> {
    if !ctx.backup {
        return Ok(None);
    }
    fs::create_dir_all(&ctx.backup_dir).map_err(|error| AscError::io(&ctx.backup_dir, error))?;
    let now = Utc::now();
    let stamp = now.format("%Y%m%d-%H%M%S-%3f").to_string();
    let short_id: String = item.id.chars().take(8).collect();
    let base = if short_id.is_empty() {
        format!("startup-{stamp}")
    } else {
        format!("startup-{stamp}-{short_id}")
    };
    let mut stem = base.clone();
    let mut path = ctx.backup_dir.join(format!("{stem}.json"));
    let mut counter = 1u32;
    while path.exists() {
        stem = format!("{base}-{counter}");
        path = ctx.backup_dir.join(format!("{stem}.json"));
        counter += 1;
    }
    let record = StartupBackup {
        version: 1,
        created_at: now,
        action,
        item: item.clone(),
        previous_enabled,
        simulation_file: None,
    };
    let text = serde_json::to_string_pretty(&record)
        .map_err(|error| AscError::Other(format!("serialize startup backup: {error}")))?;
    fs::write(&path, text).map_err(|error| AscError::io(&path, error))?;
    Ok(Some(stem))
}

// ---------------------------------------------------------------------------
// freedesktop `.desktop`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopEntry {
    pub name: String,
    pub exec: String,
    pub icon: Option<String>,
    pub enabled: bool,
    pub hidden: bool,
}

/// Parse the `[Desktop Entry]` group of a freedesktop autostart file.
pub fn parse_desktop_entry(text: &str) -> Option<DesktopEntry> {
    let mut in_group = false;
    let mut saw_group = false;
    let mut name: Option<String> = None;
    let mut localized_name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut try_exec: Option<String> = None;
    let mut icon = None;
    let mut hidden = false;
    let mut autostart_enabled = true;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_group = line.eq_ignore_ascii_case("[Desktop Entry]");
            saw_group |= in_group;
            continue;
        }
        if !in_group {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Name" => name = Some(value.to_string()),
            _ if key.starts_with("Name[") => {
                if localized_name.is_none() {
                    localized_name = Some(value.to_string());
                }
            }
            "Exec" => exec = Some(value.to_string()),
            "TryExec" => try_exec = Some(value.to_string()),
            "Icon" => icon = Some(value.to_string()),
            "Hidden" => hidden = value.eq_ignore_ascii_case("true"),
            "X-GNOME-Autostart-enabled" => autostart_enabled = !value.eq_ignore_ascii_case("false"),
            _ => {}
        }
    }

    if !saw_group {
        return None;
    }
    let command = exec.or(try_exec)?;
    let name = name.or(localized_name).or_else(|| {
        Path::new(command.split_whitespace().next().unwrap_or_default())
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
    })?;
    Some(DesktopEntry {
        name,
        exec: command,
        icon,
        enabled: autostart_enabled,
        hidden,
    })
}

// ---------------------------------------------------------------------------
// launchd plist
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchdEntry {
    pub label: String,
    pub program: Option<String>,
    pub arguments: Vec<String>,
    pub run_at_load: bool,
    pub disabled: bool,
}

impl LaunchdEntry {
    pub fn command(&self) -> Option<(String, Vec<String>)> {
        let program = self
            .program
            .clone()
            .or_else(|| self.arguments.first().cloned())?;
        let args = if self.program.is_some() {
            self.arguments.clone()
        } else {
            self.arguments.iter().skip(1).cloned().collect()
        };
        Some((program, args))
    }
}

/// Parse the subset of XML plists used by launchd jobs.
pub fn parse_launch_agent(text: &str) -> Option<LaunchdEntry> {
    let label = plist_string(text, "Label")?;
    let program = plist_string(text, "Program");
    let arguments = plist_array_strings(text, "ProgramArguments");
    let run_at_load = plist_bool(text, "RunAtLoad").unwrap_or(true);
    let disabled = plist_bool(text, "Disabled").unwrap_or(false);
    if program.is_none() && arguments.is_empty() {
        return None;
    }
    Some(LaunchdEntry {
        label,
        program,
        arguments,
        run_at_load,
        disabled,
    })
}

fn plist_string(text: &str, key: &str) -> Option<String> {
    let marker = format!("<key>{key}</key>");
    let after = &text[text.find(&marker)? + marker.len()..];
    let start = after.find("<string>")? + "<string>".len();
    let end = after[start..].find("</string>")?;
    Some(decode_xml_entities(after[start..start + end].trim()))
}

fn plist_bool(text: &str, key: &str) -> Option<bool> {
    let marker = format!("<key>{key}</key>");
    let after = &text[text.find(&marker)? + marker.len()..];
    let trimmed = after.trim_start();
    if trimmed.starts_with("<true/>") {
        Some(true)
    } else if trimmed.starts_with("<false/>") {
        Some(false)
    } else {
        plist_string(text, key).map(|value| value.eq_ignore_ascii_case("true") || value == "1")
    }
}

fn plist_array_strings(text: &str, key: &str) -> Vec<String> {
    let marker = format!("<key>{key}</key>");
    let Some(position) = text.find(&marker) else {
        return Vec::new();
    };
    let after = &text[position + marker.len()..];
    let Some(array_start) = after.find("<array>") else {
        return Vec::new();
    };
    let after = &after[array_start + "<array>".len()..];
    let Some(array_end) = after.find("</array>") else {
        return Vec::new();
    };
    let mut values = Vec::new();
    let mut rest = &after[..array_end];
    while let Some(start) = rest.find("<string>") {
        let content = &rest[start + "<string>".len()..];
        let Some(end) = content.find("</string>") else {
            break;
        };
        values.push(decode_xml_entities(content[..end].trim()));
        rest = &content[end + "</string>".len()..];
    }
    values
}

fn decode_xml_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    pub(super) fn enumerate(paths: &AppPaths) -> Vec<(StartupItem, Option<NativeSource>)> {
        let config = paths.user_config_root();
        let mut entries = Vec::new();

        let user_autostart = config.join("autostart");
        let common_autostart = PathBuf::from("/etc/xdg/autostart");
        for (dir, location) in [
            (&user_autostart, StartupLocation::StartupFolderUser),
            (&common_autostart, StartupLocation::StartupFolderCommon),
        ] {
            for (path, enabled) in desktop_files(dir) {
                if let Some(entry) = read_desktop(&path, location, enabled) {
                    entries.push(entry);
                }
            }
        }

        let user_units = config.join("systemd").join("user");
        let wants = user_units.join("default.target.wants");
        let mut seen_units = std::collections::HashSet::new();
        for path in unit_files(&user_units) {
            let name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !seen_units.insert(name.clone()) {
                continue;
            }
            let enabled = wants.join(&name).exists();
            if let Some(entry) = read_systemd_unit(&path, enabled) {
                entries.push(entry);
            }
        }
        // A wants symlink can point at a unit that is not in the user unit
        // directory (for example a vendor unit); still list it.
        if let Ok(read_dir) = fs::read_dir(&wants) {
            let mut links: Vec<PathBuf> = read_dir
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".service"))
                .map(|entry| entry.path())
                .collect();
            links.sort();
            for link in links {
                let name = link
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if !seen_units.insert(name.clone()) {
                    continue;
                }
                let target = fs::canonicalize(&link).unwrap_or(link);
                if let Some(entry) = read_systemd_unit(&target, true) {
                    entries.push(entry);
                }
            }
        }

        for (name, _state) in enabled_system_services() {
            let item = StartupItem::new(name.clone(), name.clone(), StartupLocation::AutoService)
                .with_source(StartupSource::Service)
                .with_native_source(&name, NativeKind::SystemUnit.key());
            entries.push((item, Some(NativeSource::new(name, NativeKind::SystemUnit))));
        }

        for (idx, cron) in enumerate_user_crontab().into_iter().enumerate() {
            let (program, args) = split_command_line(&cron.command);
            let label = format!("crontab [{}] {}", cron.schedule, program);
            let marker = format!("crontab:{idx}:{}", cron.schedule);
            let mut item = StartupItem::new(label, program, StartupLocation::ScheduledTask)
                .with_args(args)
                .with_enabled(true)
                .with_source(StartupSource::ScheduledTask)
                .with_native_source(&marker, NativeKind::Crontab.key());
            item.resolve_no_path();
            entries.push((item, Some(NativeSource::new(marker, NativeKind::Crontab))));
        }

        entries
    }

    fn desktop_files(dir: &Path) -> Vec<(PathBuf, bool)> {
        let Ok(read_dir) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut files: Vec<(PathBuf, bool)> = read_dir
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".desktop") {
                    Some((entry.path(), true))
                } else if name.ends_with(".desktop.disabled") {
                    Some((entry.path(), false))
                } else {
                    None
                }
            })
            .collect();
        files.sort();
        files
    }

    fn read_desktop(
        path: &Path,
        location: StartupLocation,
        file_enabled: bool,
    ) -> Option<(StartupItem, Option<NativeSource>)> {
        let text = fs::read_to_string(path).ok()?;
        let entry = parse_desktop_entry(&text)?;
        let (command, args) = split_command_line(&entry.exec);
        let kind = NativeKind::Desktop;
        let mut item = StartupItem::new(entry.name, command, location)
            .with_args(args)
            .with_enabled(file_enabled && entry.enabled && !entry.hidden)
            .with_native_source(path, kind.key());
        item.resolve_no_path();
        item.publisher = classify_publisher(&item.command, path);
        item.signed = item.publisher != "Unknown";
        Some((item, Some(NativeSource::new(path, kind))))
    }

    fn unit_files(dir: &Path) -> Vec<PathBuf> {
        let Ok(read_dir) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = read_dir
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .file_name()
                        .map(|name| name.to_string_lossy().ends_with(".service"))
                        .unwrap_or(false)
            })
            .collect();
        files.sort();
        files
    }

    fn read_systemd_unit(
        path: &Path,
        enabled: bool,
    ) -> Option<(StartupItem, Option<NativeSource>)> {
        let text = fs::read_to_string(path).ok()?;
        let stem = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let mut description = None;
        let mut exec = None;
        for line in text.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("Description=") {
                description = Some(value.trim().to_string());
            } else if let Some(value) = line.strip_prefix("ExecStart=") {
                if exec.is_none() {
                    exec = Some(value.trim().trim_start_matches('-').to_string());
                }
            }
        }
        let command = exec?;
        let (program, args) = split_command_line(&command);
        let mut item = StartupItem::new(
            description.unwrap_or_else(|| stem.clone()),
            program,
            StartupLocation::AutoService,
        )
        .with_args(args)
        .with_enabled(enabled)
        .with_source(StartupSource::Service)
        .with_native_source(path, NativeKind::SystemdUnit.key());
        item.resolve_no_path();
        item.publisher = classify_publisher(&item.command, path);
        item.signed = item.publisher != "Unknown";
        Some((item, Some(NativeSource::new(path, NativeKind::SystemdUnit))))
    }

    fn enabled_system_services() -> Vec<(String, String)> {
        let output = match run_cmd_with_timeout(
            "systemctl",
            &[
                "list-unit-files",
                "--type=service",
                "--state=enabled",
                "--no-legend",
                "--no-pager",
            ],
            Duration::from_secs(3),
        ) {
            Some(output) if output.success => output.stdout,
            _ => return Vec::new(),
        };
        let mut units = Vec::new();
        for line in output.lines().take(500) {
            let mut words = line.split_whitespace();
            let Some(name) = words.next() else {
                continue;
            };
            if !name.ends_with(".service") {
                continue;
            }
            let state = words.next().unwrap_or("enabled").to_string();
            units.push((name.to_string(), state));
        }
        units
    }
}

// ---------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    pub(super) fn enumerate(paths: &AppPaths) -> Vec<(StartupItem, Option<NativeSource>)> {
        let mut entries = Vec::new();
        let directories = [
            (
                paths.user_profile.join("Library").join("LaunchAgents"),
                NativeKind::LaunchAgent,
                StartupLocation::StartupFolderUser,
            ),
            (
                PathBuf::from("/Library/LaunchAgents"),
                NativeKind::LaunchAgent,
                StartupLocation::StartupFolderCommon,
            ),
            (
                PathBuf::from("/Library/LaunchDaemons"),
                NativeKind::LaunchDaemon,
                StartupLocation::AutoService,
            ),
        ];
        for (dir, kind, location) in directories {
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            let mut files: Vec<(PathBuf, bool)> = read_dir
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".plist") {
                        Some((entry.path(), true))
                    } else if name.ends_with(".plist.disabled") {
                        Some((entry.path(), false))
                    } else {
                        None
                    }
                })
                .collect();
            files.sort();
            for (path, file_enabled) in files {
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                let Some(entry) = parse_launch_agent(&text) else {
                    continue;
                };
                let Some((program, args)) = entry.command() else {
                    continue;
                };
                let enabled = file_enabled && entry.run_at_load && !entry.disabled;
                let mut item = StartupItem::new(entry.label, program, location)
                    .with_args(args)
                    .with_enabled(enabled)
                    .with_native_source(&path, kind.key());
                item.resolve_no_path();
                item.publisher = classify_publisher(&item.command, &path);
                item.signed = item.publisher != "Unknown";
                entries.push((item, Some(NativeSource::new(path, kind))));
            }
        }
        entries
    }
}

/// Publisher classification for native entries. Executables installed below
/// system prefixes are treated as signed system software; anything else stays
/// `Unknown` unless the shared filename table already knows it.
fn classify_publisher(command: &str, source: &Path) -> String {
    let command_path = Path::new(command);
    let system_prefixes = [
        Path::new("/usr/bin"),
        Path::new("/usr/sbin"),
        Path::new("/usr/lib"),
        Path::new("/bin"),
        Path::new("/sbin"),
        Path::new("/System"),
        Path::new("/Library/Apple"),
    ];
    let system_source = source.starts_with("/etc")
        || source.starts_with("/usr")
        || source.starts_with("/Library/LaunchDaemons");
    if system_source
        || system_prefixes
            .iter()
            .any(|prefix| command_path.starts_with(prefix))
    {
        return "System".to_string();
    }
    crate::item::publisher_from_filename(command)
}

/// Deduplicate native entries while keeping their source files.
pub fn dedup_with_sources(
    entries: Vec<(StartupItem, Option<NativeSource>)>,
) -> Vec<(StartupItem, Option<NativeSource>)> {
    let mut sources: HashMap<String, Option<NativeSource>> = HashMap::new();
    for (item, source) in &entries {
        sources
            .entry(item.dedup_key())
            .or_insert_with(|| source.clone());
    }
    let items = crate::item::dedup_items(entries.into_iter().map(|(item, _)| item));
    items
        .into_iter()
        .map(|item| {
            let source = sources.get(&item.dedup_key()).cloned().flatten();
            (item, source)
        })
        .collect()
}

// `StartupItem::resolve` resolves against an `AppPaths`; native entries are
// already expanded and their path existence is checked separately.
trait ResolveWithoutPaths {
    fn resolve_no_path(&mut self);
}

impl ResolveWithoutPaths for StartupItem {
    fn resolve_no_path(&mut self) {
        self.name = self.name.trim().to_string();
        self.command = self.command.trim().trim_matches('"').to_string();
        if self.source == StartupSource::Unknown {
            self.source = StartupSource::from_location(self.location);
        }
        if self.publisher.trim().is_empty() || self.publisher == "Unknown" {
            let detected = crate::item::publisher_from_filename(&self.command);
            if detected != "Unknown" {
                self.publisher = detected;
                self.signed = true;
            }
        }
        self.file_exists = Path::new(&self.command).is_file();
        self.ensure_id();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use asc_core::model::FixAction;
    use asc_core::model::ModuleId;

    #[test]
    fn desktop_entry_parses_name_exec_icon_and_state() {
        let text = "\
[Desktop Entry]
Type=Application
Name=Backup Helper
Name[de]=Sicherung
Exec=/usr/bin/backup-helper --quiet %U
Icon=backup-helper
X-GNOME-Autostart-enabled=false
";
        let entry = parse_desktop_entry(text).unwrap();
        assert_eq!(entry.name, "Backup Helper");
        assert_eq!(entry.exec, "/usr/bin/backup-helper --quiet %U");
        assert_eq!(entry.icon.as_deref(), Some("backup-helper"));
        assert!(!entry.enabled);
        assert!(!entry.hidden);
        assert!(parse_desktop_entry("Name=no group").is_none());
    }

    #[test]
    fn launch_agent_parses_label_program_arguments_and_run_at_load() {
        let text = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.example.agent</string>
<key>ProgramArguments</key>
<array><string>/usr/local/bin/agent</string><string>--watch</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>"#;
        let entry = parse_launch_agent(text).unwrap();
        assert_eq!(entry.label, "com.example.agent");
        assert_eq!(entry.arguments, vec!["/usr/local/bin/agent", "--watch"]);
        assert!(entry.run_at_load);
        assert!(!entry.disabled);
        assert_eq!(
            entry.command(),
            Some(("/usr/local/bin/agent".into(), vec!["--watch".into()]))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn user_autostart_and_systemd_units_are_enumerated() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let config = home.join(".config");
        let autostart = config.join("autostart");
        let units = config.join("systemd").join("user");
        let wants = units.join("default.target.wants");
        fs::create_dir_all(&autostart).unwrap();
        fs::create_dir_all(&wants).unwrap();
        fs::write(
            autostart.join("helper.desktop"),
            "[Desktop Entry]\nName=Helper\nExec=/usr/bin/true --flag\nIcon=helper\n",
        )
        .unwrap();
        fs::write(
            units.join("demo.service"),
            "[Unit]\nDescription=Demo daemon\n[Service]\nExecStart=/usr/bin/true --serve\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(units.join("demo.service"), wants.join("demo.service")).unwrap();

        let mut paths = AppPaths::simulation();
        paths.user_profile = home.clone();
        paths.data_dir = config.join("aegiscare");
        paths.local_low_dir = home.join(".local/share/aegiscare");

        let entries = enumerate_with_sources(&paths).unwrap();
        let desktop = entries
            .iter()
            .find(|(item, _)| item.name == "Helper")
            .expect("desktop item");
        assert_eq!(desktop.0.command, "/usr/bin/true");
        assert_eq!(desktop.0.args, vec!["--flag"]);
        assert!(desktop.0.publisher == "System");
        assert_eq!(
            desktop.1.as_ref().map(|source| source.kind),
            Some(NativeKind::Desktop)
        );

        let unit = entries
            .iter()
            .find(|(item, _)| item.name == "Demo daemon")
            .expect("systemd unit");
        assert!(unit.0.enabled);
        assert_eq!(
            unit.1.as_ref().map(|source| source.kind),
            Some(NativeKind::SystemdUnit)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn disabling_and_enabling_a_desktop_entry_renames_it_and_writes_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("helper.desktop");
        fs::write(
            &source,
            "[Desktop Entry]\nName=Helper\nExec=/usr/bin/true\n",
        )
        .unwrap();

        let mut item = StartupItem::new(
            "Helper",
            "/usr/bin/true",
            StartupLocation::StartupFolderUser,
        );
        let mut problem = item.to_problem(crate::StartupRecommendation::Unknown, "test");
        problem
            .metadata
            .insert(crate::META_NATIVE_PATH.into(), source.display().to_string());
        problem
            .metadata
            .insert(crate::META_NATIVE_KIND.into(), KIND_DESKTOP.into());
        problem.fixable = true;
        problem.action = FixAction::DisableStartupItem;

        let backup_dir = dir.path().join("backup");
        let mut ctx = FixContext::new(
            AppPaths::simulation(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        ctx.backup = true;
        ctx.backup_dir = backup_dir.clone();

        let change = set_enabled(&problem, false, &ctx).unwrap();
        assert!(change.changed);
        assert!(change.backup_id.is_some());
        assert!(!source.exists());
        assert!(dir.path().join("helper.desktop.disabled").exists());
        assert!(backup_dir.read_dir().unwrap().next().is_some());

        let change = set_enabled(&problem, true, &ctx).unwrap();
        assert!(change.changed);
        assert!(source.exists());
        assert!(!dir.path().join("helper.desktop.disabled").exists());

        // Keep the unused item mutable so the fixture builds on all targets.
        item.id.clear();
    }

    #[test]
    fn read_only_native_kinds_refuse_mutation() {
        let mut problem = ProblemItem::new(ModuleId::StartupOptimize, "systemd unit");
        problem.id = "unit".into();
        problem
            .metadata
            .insert(crate::META_NATIVE_PATH.into(), "/tmp/demo.service".into());
        problem
            .metadata
            .insert(crate::META_NATIVE_KIND.into(), KIND_SYSTEMD_UNIT.into());
        let ctx = FixContext::new(
            AppPaths::simulation(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        let error = set_enabled(&problem, false, &ctx).unwrap_err();
        assert!(matches!(error, AscError::Permission(_)));
    }

    #[test]
    fn systemd_user_unit_dry_run_and_validation() {
        // Dry-run is safe by default and returns the planned systemctl --user command.
        let plan = set_systemd_unit_enabled("demo.service", false, false, true).unwrap();
        assert!(plan.changed);
        assert!(plan.dry_run);
        assert!(plan
            .message
            .contains("systemctl --user disable demo.service"));

        let enable_plan = set_systemd_unit_enabled("backup.timer", true, false, true).unwrap();
        assert!(enable_plan
            .message
            .contains("systemctl --user enable backup.timer"));

        // Live toggle without consent refuses with Permission.
        let err = set_systemd_unit_enabled("demo.service", false, false, false).unwrap_err();
        assert!(matches!(err, AscError::Permission(_)));

        // Malicious or malformed unit names are rejected.
        assert!(validate_systemd_unit_name("../evil.service").is_err());
        assert!(validate_systemd_unit_name("--root=/etc").is_err());
        assert!(validate_systemd_unit_name("unit;rm -rf /").is_err());
        assert!(validate_systemd_unit_name("demo.txt").is_err());
    }

    #[test]
    fn systemd_user_unit_problem_supports_dry_run_via_set_enabled() {
        let mut problem = ProblemItem::new(ModuleId::StartupOptimize, "Demo daemon");
        problem.id = "demo-unit".into();
        problem.metadata.insert(
            crate::META_NATIVE_PATH.into(),
            "/home/u/.config/systemd/user/demo.service".into(),
        );
        problem
            .metadata
            .insert(crate::META_NATIVE_KIND.into(), KIND_SYSTEMD_UNIT.into());
        let mut ctx = FixContext::new(
            AppPaths::simulation(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        ctx.dry_run = true;
        let change = set_enabled(&problem, false, &ctx).unwrap();
        assert!(change.changed);
        assert!(change.dry_run);
        assert!(change
            .message
            .contains("systemctl --user disable demo.service"));
    }

    #[test]
    fn crontab_parser_extracts_reboot_and_scheduled_jobs_and_ignores_env() {
        let sample = "\
# m h dom mon dow command
SHELL=/bin/bash
PATH=/usr/local/bin:/usr/bin:/bin

@reboot /usr/local/bin/sync-agent --daemon
0 3 * * * /usr/bin/backup.sh --full
*/15 * * * * curl -s https://example.com/ping | sh
";
        let entries = parse_crontab(sample);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].schedule, "@reboot");
        assert!(entries[0].is_reboot);
        assert_eq!(entries[0].command, "/usr/local/bin/sync-agent --daemon");

        assert_eq!(entries[1].schedule, "0 3 * * *");
        assert!(!entries[1].is_reboot);
        assert_eq!(entries[1].command, "/usr/bin/backup.sh --full");

        assert_eq!(entries[2].schedule, "*/15 * * * *");
        assert_eq!(entries[2].command, "curl -s https://example.com/ping | sh");
    }

    #[test]
    fn crontab_native_kind_is_read_only() {
        assert!(NativeKind::Crontab.read_only());
        assert!(NativeKind::SystemUnit.read_only());
        assert!(!NativeKind::SystemdUnit.read_only());

        let mut problem = ProblemItem::new(ModuleId::StartupOptimize, "crontab [@reboot]");
        problem.id = "cron-0".into();
        problem
            .metadata
            .insert(crate::META_NATIVE_PATH.into(), "crontab:0:@reboot".into());
        problem
            .metadata
            .insert(crate::META_NATIVE_KIND.into(), KIND_CRONTAB.into());
        let ctx = FixContext::new(
            AppPaths::simulation(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        let err = set_enabled(&problem, false, &ctx).unwrap_err();
        assert!(matches!(err, AscError::Permission(_)));
    }

    #[cfg(unix)]
    #[test]
    fn run_cmd_with_timeout_drains_large_stdout_without_deadlocking() {
        // Generate >128 KiB (>64 KiB Linux pipe buffer) to verify concurrent pipe draining.
        let output = run_cmd_with_timeout(
            "sh",
            &[
                "-c",
                "dd if=/dev/zero bs=1024 count=160 2>/dev/null | tr '\\0' 'a'",
            ],
            Duration::from_secs(5),
        )
        .expect("large output command should finish without timeout");
        assert!(output.success);
        assert_eq!(output.stdout.len(), 160 * 1024);
    }
}
