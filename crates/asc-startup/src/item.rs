//! Startup items, locations and classification helpers.

use std::path::PathBuf;

use asc_core::model::ProblemItem;
use asc_core::AppPaths;
use asc_core::ModuleId;
use serde::{Deserialize, Serialize};

use crate::util::{base_name, command_line, expand_env, norm_key, parse_args, split_command_line};

/// Every startup location inspected by Advanced SystemCare's Startup
/// Optimize module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum StartupLocation {
    HkcuRun,
    HklmRun,
    HkcuRunOnce,
    HklmRunOnce,
    HklmRunServices,
    StartupFolderUser,
    StartupFolderCommon,
    WinlogonShell,
    WinlogonUserinit,
    ScheduledTask,
    AutoService,
    UwpStartup,
    DriverService,
}

impl StartupLocation {
    pub const ALL: [StartupLocation; 13] = [
        Self::HkcuRun,
        Self::HklmRun,
        Self::HkcuRunOnce,
        Self::HklmRunOnce,
        Self::HklmRunServices,
        Self::StartupFolderUser,
        Self::StartupFolderCommon,
        Self::WinlogonShell,
        Self::WinlogonUserinit,
        Self::ScheduledTask,
        Self::AutoService,
        Self::UwpStartup,
        Self::DriverService,
    ];

    /// Stable identifier used in JSON and [`ProblemItem`] metadata.
    pub fn key(self) -> &'static str {
        match self {
            Self::HkcuRun => "hkcu_run",
            Self::HklmRun => "hklm_run",
            Self::HkcuRunOnce => "hkcu_run_once",
            Self::HklmRunOnce => "hklm_run_once",
            Self::HklmRunServices => "hklm_run_services",
            Self::StartupFolderUser => "startup_folder_user",
            Self::StartupFolderCommon => "startup_folder_common",
            Self::WinlogonShell => "winlogon_shell",
            Self::WinlogonUserinit => "winlogon_userinit",
            Self::ScheduledTask => "scheduled_task",
            Self::AutoService => "auto_service",
            Self::UwpStartup => "uwp_startup",
            Self::DriverService => "driver_service",
        }
    }

    /// Human readable label used by the UI and log lines.
    pub fn label(self) -> &'static str {
        match self {
            Self::HkcuRun => "Current user Run key",
            Self::HklmRun => "All users Run key",
            Self::HkcuRunOnce => "Current user RunOnce key",
            Self::HklmRunOnce => "All users RunOnce key",
            Self::HklmRunServices => "RunServices key",
            Self::StartupFolderUser => "User Startup folder",
            Self::StartupFolderCommon => "Common Startup folder",
            Self::WinlogonShell => "Winlogon shell",
            Self::WinlogonUserinit => "Winlogon userinit",
            Self::ScheduledTask => "Scheduled task",
            Self::AutoService => "Automatic service",
            Self::UwpStartup => "UWP startup app",
            Self::DriverService => "Driver service",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        let key = norm_key(value);
        let location = match key.as_str() {
            "hkcurun" => Self::HkcuRun,
            "hklmrun" => Self::HklmRun,
            "hkcurunonce" => Self::HkcuRunOnce,
            "hklmrunonce" => Self::HklmRunOnce,
            "hklmrunningservices" | "hklmruns" | "hklmrunningserviceskey" => Self::HklmRunServices,
            "startupfolderuser" | "startupfolder" => Self::StartupFolderUser,
            "startupfoldercommon" | "commonstartupfolder" => Self::StartupFolderCommon,
            "winlogonshell" => Self::WinlogonShell,
            "winlogonuserinit" => Self::WinlogonUserinit,
            "scheduledtask" | "task" => Self::ScheduledTask,
            "autoservice" | "service" => Self::AutoService,
            "uwpstartup" | "uwp" => Self::UwpStartup,
            "driverservice" | "driver" => Self::DriverService,
            _ => return None,
        };
        Some(location)
    }

    pub fn is_registry(self) -> bool {
        matches!(
            self,
            Self::HkcuRun
                | Self::HklmRun
                | Self::HkcuRunOnce
                | Self::HklmRunOnce
                | Self::HklmRunServices
        )
    }

    pub fn is_run_once(self) -> bool {
        matches!(self, Self::HkcuRunOnce | Self::HklmRunOnce)
    }

    pub fn is_startup_folder(self) -> bool {
        matches!(self, Self::StartupFolderUser | Self::StartupFolderCommon)
    }

    pub fn is_service(self) -> bool {
        matches!(self, Self::AutoService | Self::DriverService)
    }

    pub fn is_winlogon(self) -> bool {
        matches!(self, Self::WinlogonShell | Self::WinlogonUserinit)
    }

    pub fn is_task(self) -> bool {
        matches!(self, Self::ScheduledTask)
    }

    fn rank(self) -> u8 {
        match self {
            Self::HkcuRun => 0,
            Self::HkcuRunOnce => 1,
            Self::HklmRun => 2,
            Self::HklmRunOnce => 3,
            Self::HklmRunServices => 4,
            Self::StartupFolderUser => 5,
            Self::StartupFolderCommon => 6,
            Self::WinlogonShell => 7,
            Self::WinlogonUserinit => 8,
            Self::ScheduledTask => 9,
            Self::AutoService => 10,
            Self::DriverService => 11,
            Self::UwpStartup => 12,
        }
    }
}

impl From<StartupLocation> for String {
    fn from(value: StartupLocation) -> Self {
        value.key().to_string()
    }
}

impl TryFrom<String> for StartupLocation {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or_else(|| format!("unknown startup location: {value}"))
    }
}

/// Estimated boot-time impact shown in the Startup list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(try_from = "String", into = "String")]
pub enum StartupImpact {
    Low,
    #[default]
    Medium,
    High,
}

impl StartupImpact {
    pub fn key(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }

    pub fn score(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match norm_key(value).as_str() {
            "low" | "0" | "1" => Some(Self::Low),
            "medium" | "med" | "2" => Some(Self::Medium),
            "high" | "3" => Some(Self::High),
            _ => None,
        }
    }
}

impl From<StartupImpact> for String {
    fn from(value: StartupImpact) -> Self {
        value.key().to_string()
    }
}

impl TryFrom<String> for StartupImpact {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or_else(|| format!("unknown startup impact: {value}"))
    }
}

/// Where the item was obtained from. This is deliberately coarser than
/// [`StartupLocation`] (all Run keys share [`StartupSource::Registry`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(try_from = "String", into = "String")]
pub enum StartupSource {
    Registry,
    StartupFolder,
    ScheduledTask,
    Service,
    Winlogon,
    Uwp,
    Simulation,
    #[default]
    Unknown,
}

impl StartupSource {
    pub fn key(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::StartupFolder => "startup_folder",
            Self::ScheduledTask => "scheduled_task",
            Self::Service => "service",
            Self::Winlogon => "winlogon",
            Self::Uwp => "uwp",
            Self::Simulation => "simulation",
            Self::Unknown => "unknown",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Registry => "Registry",
            Self::StartupFolder => "Startup folder",
            Self::ScheduledTask => "Scheduled task",
            Self::Service => "Service",
            Self::Winlogon => "Winlogon",
            Self::Uwp => "UWP app",
            Self::Simulation => "Simulation",
            Self::Unknown => "Unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match norm_key(value).as_str() {
            "registry" | "run" | "runonce" => Some(Self::Registry),
            "startupfolder" | "folder" => Some(Self::StartupFolder),
            "scheduledtask" | "task" | "schtasks" => Some(Self::ScheduledTask),
            "service" | "autoservice" | "driverservice" => Some(Self::Service),
            "winlogon" => Some(Self::Winlogon),
            "uwp" | "uwpstartup" => Some(Self::Uwp),
            "simulation" => Some(Self::Simulation),
            "unknown" | "" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn from_location(location: StartupLocation) -> Self {
        match location {
            StartupLocation::HkcuRun
            | StartupLocation::HklmRun
            | StartupLocation::HkcuRunOnce
            | StartupLocation::HklmRunOnce
            | StartupLocation::HklmRunServices => Self::Registry,
            StartupLocation::StartupFolderUser | StartupLocation::StartupFolderCommon => {
                Self::StartupFolder
            }
            StartupLocation::WinlogonShell | StartupLocation::WinlogonUserinit => Self::Winlogon,
            StartupLocation::ScheduledTask => Self::ScheduledTask,
            StartupLocation::AutoService | StartupLocation::DriverService => Self::Service,
            StartupLocation::UwpStartup => Self::Uwp,
        }
    }
}

impl From<StartupSource> for String {
    fn from(value: StartupSource) -> Self {
        value.key().to_string()
    }
}

impl TryFrom<String> for StartupSource {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or_else(|| format!("unknown startup source: {value}"))
    }
}

/// A single entry in the startup inventory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    /// Executable path (environment variables expanded where possible).
    pub command: String,
    pub args: Vec<String>,
    pub location: StartupLocation,
    pub enabled: bool,
    pub publisher: String,
    pub file_exists: bool,
    pub signed: bool,
    pub impact: StartupImpact,
    pub source: StartupSource,
    /// Backing file for a native Linux/macOS startup entry (e.g. `.desktop` or `.plist`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_path: Option<PathBuf>,
    /// Native entry kind key (`desktop`, `launch_agent`, `launch_daemon`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_kind: Option<String>,
}

impl StartupItem {
    pub fn new(
        name: impl Into<String>,
        command: impl Into<String>,
        location: StartupLocation,
    ) -> Self {
        let name = name.into();
        let raw = command.into();
        let (exe, args) = split_command_line(&raw);
        let mut item = Self {
            id: String::new(),
            name,
            command: exe,
            args,
            location,
            enabled: true,
            publisher: "Unknown".into(),
            file_exists: false,
            signed: false,
            impact: Self::estimate_impact(location, ""),
            source: StartupSource::from_location(location),
            native_path: None,
            native_kind: None,
        };
        item.impact = Self::estimate_impact(location, &item.name);
        let publisher = publisher_from_filename(&item.command);
        if publisher != "Unknown" {
            item.publisher = publisher;
            item.signed = true;
        }
        item.ensure_id();
        item
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn with_publisher(mut self, publisher: impl Into<String>) -> Self {
        self.publisher = publisher.into();
        self.signed = !self.publisher.is_empty() && self.publisher != "Unknown";
        self
    }

    pub fn with_args(mut self, args: Vec<String>) -> Self {
        self.args = args;
        self
    }

    pub fn with_impact(mut self, impact: StartupImpact) -> Self {
        self.impact = impact;
        self
    }

    pub fn with_source(mut self, source: StartupSource) -> Self {
        self.source = source;
        self
    }

    pub fn with_native_source(mut self, path: impl Into<PathBuf>, kind: impl Into<String>) -> Self {
        self.native_path = Some(path.into());
        self.native_kind = Some(kind.into());
        self
    }

    /// Expand environment variables, classify the publisher and compute
    /// file-existence / stable-id fields. Safe to call more than once.
    pub fn resolve(&mut self, paths: &AppPaths) {
        self.name = self.name.trim().to_string();
        self.command = expand_env(paths, self.command.trim_matches('"'));
        for arg in &mut self.args {
            *arg = expand_env(paths, arg);
        }
        if self.source == StartupSource::Unknown {
            self.source = StartupSource::from_location(self.location);
        }
        if self.publisher.trim().is_empty() || self.publisher == "Unknown" {
            let detected = publisher_from_filename(&self.command);
            if detected != "Unknown" {
                self.publisher = detected;
                self.signed = true;
            }
        }
        if self.impact == StartupImpact::Medium && self.location.is_service() {
            self.impact = StartupImpact::High;
        }
        let resolved = resolve_command_path(paths, &self.command);
        self.file_exists = resolved.is_some();
        if let Some(path) = resolved {
            let expanded = path.to_string_lossy().into_owned();
            if !expanded.is_empty() {
                self.command = expanded;
            }
        }
        self.ensure_id();
    }

    pub fn ensure_id(&mut self) {
        if !self.id.is_empty() {
            return;
        }
        let basis = format!(
            "startup\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
            self.location.key(),
            self.name.to_lowercase(),
            self.command.to_lowercase(),
            self.args.join("\u{1f}").to_lowercase()
        );
        self.id = asc_core::util::stable_id(&basis);
    }

    pub fn file_name(&self) -> String {
        base_name(&self.command)
    }

    pub fn command_line(&self) -> String {
        command_line(&self.command, &self.args)
    }

    /// Deduplication key: tasks and services are identified by name (several
    /// services legitimately share `svchost.exe`), everything else by the full
    /// command line.
    pub fn dedup_key(&self) -> String {
        if self.location.is_task()
            || self.location.is_service()
            || self.location == StartupLocation::UwpStartup
        {
            format!("{}|{}", self.location.key(), norm_key(&self.name))
        } else {
            let line = self.command_line();
            if line.trim().is_empty() {
                format!("{}|{}", self.location.key(), norm_key(&self.name))
            } else {
                norm_key(&line)
            }
        }
    }

    fn dedup_preference(&self) -> u32 {
        let mut score = 0;
        if self.enabled {
            score += 100;
        }
        if self.file_exists {
            score += 50;
        }
        score + (20 - self.location.rank() as u32)
    }

    /// Impact heuristic used when the scanner cannot measure boot timings.
    pub fn estimate_impact(location: StartupLocation, name: &str) -> StartupImpact {
        let lower = name.to_ascii_lowercase();
        let updater = [
            "update",
            "updater",
            "helper",
            "telemetry",
            "crashpad",
            "report",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
        let base = match location {
            StartupLocation::AutoService
            | StartupLocation::DriverService
            | StartupLocation::WinlogonShell
            | StartupLocation::WinlogonUserinit => StartupImpact::High,
            StartupLocation::ScheduledTask
            | StartupLocation::HkcuRun
            | StartupLocation::HklmRun
            | StartupLocation::HklmRunServices => StartupImpact::Medium,
            StartupLocation::HkcuRunOnce
            | StartupLocation::HklmRunOnce
            | StartupLocation::StartupFolderUser
            | StartupLocation::StartupFolderCommon
            | StartupLocation::UwpStartup => StartupImpact::Low,
        };
        if updater {
            match base {
                StartupImpact::High => StartupImpact::Medium,
                _ => StartupImpact::Low,
            }
        } else {
            base
        }
    }

    pub fn to_problem(
        &self,
        recommendation: crate::StartupRecommendation,
        reason: &str,
    ) -> ProblemItem {
        use asc_core::model::{FixAction, Risk};

        let risk = match recommendation {
            crate::StartupRecommendation::Safe => Risk::Low,
            crate::StartupRecommendation::Unknown => Risk::Medium,
            crate::StartupRecommendation::Risky => Risk::High,
            crate::StartupRecommendation::Blacklisted => Risk::Critical,
        };
        let (fixable, action) = if self.enabled {
            if self.location.is_winlogon() || self.location == StartupLocation::UwpStartup {
                (false, FixAction::Noop)
            } else {
                (true, FixAction::DisableStartupItem)
            }
        } else {
            // Already disabled entries are listed for visibility; enabling is
            // an explicit, user-driven action and is never part of auto-fix.
            (false, FixAction::EnableStartupItem)
        };
        let description = format!(
            "{} — {} ({})",
            self.location.label(),
            recommendation.label(),
            reason
        );
        let mut problem = ProblemItem::new(ModuleId::StartupOptimize, self.name.clone())
            .with_description(description)
            .with_risk(risk)
            .with_action(action);
        problem.id = self.id.clone();
        problem.fixable = fixable;
        if let Some(path) = resolve_problem_path(&self.command) {
            problem.path = Some(path);
        }
        problem
            .metadata
            .insert(crate::META_LOCATION.into(), self.location.key().into());
        problem
            .metadata
            .insert(crate::META_COMMAND.into(), self.command.clone());
        problem.metadata.insert(
            crate::META_ARGS.into(),
            serde_json::to_string(&self.args).unwrap_or_default(),
        );
        problem
            .metadata
            .insert(crate::META_ENABLED.into(), bool_str(self.enabled));
        problem
            .metadata
            .insert(crate::META_PUBLISHER.into(), self.publisher.clone());
        problem
            .metadata
            .insert(crate::META_SIGNED.into(), bool_str(self.signed));
        problem
            .metadata
            .insert(crate::META_FILE_EXISTS.into(), bool_str(self.file_exists));
        problem
            .metadata
            .insert(crate::META_IMPACT.into(), self.impact.key().into());
        problem
            .metadata
            .insert(crate::META_SOURCE.into(), self.source.key().into());
        problem.metadata.insert(
            crate::META_RECOMMENDATION.into(),
            recommendation.key().into(),
        );
        problem
            .metadata
            .insert(crate::META_REASON.into(), reason.to_string());
        if let Some(path) = &self.native_path {
            problem.metadata.insert(
                crate::META_NATIVE_PATH.into(),
                path.to_string_lossy().into_owned(),
            );
        }
        if let Some(kind) = &self.native_kind {
            problem
                .metadata
                .insert(crate::META_NATIVE_KIND.into(), kind.clone());
        }
        problem
    }

    /// Reconstruct an item from a [`ProblemItem`] produced by
    /// [`StartupItem::to_problem`]. Used by the `ScanModule::fix` bridge.
    pub fn from_problem(problem: &ProblemItem) -> Option<Self> {
        let location = problem
            .metadata
            .get(crate::META_LOCATION)
            .and_then(|value| StartupLocation::parse(value))?;
        let command = problem
            .metadata
            .get(crate::META_COMMAND)
            .cloned()
            .or_else(|| {
                problem
                    .path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
            })
            .unwrap_or_default();
        let args = problem
            .metadata
            .get(crate::META_ARGS)
            .and_then(|value| serde_json::from_str(value).ok())
            .unwrap_or_default();
        let enabled = problem
            .metadata
            .get(crate::META_ENABLED)
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(true);
        let publisher = problem
            .metadata
            .get(crate::META_PUBLISHER)
            .cloned()
            .unwrap_or_else(|| "Unknown".into());
        let signed = problem
            .metadata
            .get(crate::META_SIGNED)
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let file_exists = problem
            .metadata
            .get(crate::META_FILE_EXISTS)
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let impact = problem
            .metadata
            .get(crate::META_IMPACT)
            .and_then(|value| StartupImpact::parse(value))
            .unwrap_or_else(|| Self::estimate_impact(location, &problem.title));
        let source = problem
            .metadata
            .get(crate::META_SOURCE)
            .and_then(|value| StartupSource::parse(value))
            .unwrap_or_else(|| StartupSource::from_location(location));
        let native_path = problem
            .metadata
            .get(crate::META_NATIVE_PATH)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let native_kind = problem
            .metadata
            .get(crate::META_NATIVE_KIND)
            .filter(|value| !value.is_empty())
            .cloned();
        Some(Self {
            id: problem.id.clone(),
            name: problem.title.clone(),
            command,
            args,
            location,
            enabled,
            publisher,
            file_exists,
            signed,
            impact,
            source,
            native_path,
            native_kind,
        })
    }
}

fn bool_str(value: bool) -> String {
    if value {
        "1".into()
    } else {
        "0".into()
    }
}

fn resolve_problem_path(command: &str) -> Option<PathBuf> {
    if command.trim().is_empty() {
        return None;
    }
    let path = PathBuf::from(command);
    if path.exists() {
        Some(path)
    } else {
        None
    }
}

/// Remove duplicate startup entries while preferring enabled entries, entries
/// whose executable exists and the most user-controlled location.
pub fn dedup_items<I>(items: I) -> Vec<StartupItem>
where
    I: IntoIterator<Item = StartupItem>,
{
    let mut unique: Vec<StartupItem> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for mut item in items {
        item.ensure_id();
        let key = item.dedup_key();
        if let Some(&existing) = index.get(&key) {
            if item.dedup_preference() > unique[existing].dedup_preference() {
                unique[existing] = item;
            }
            continue;
        }
        index.insert(key, unique.len());
        unique.push(item);
    }
    unique.sort_by(|a, b| {
        a.location
            .rank()
            .cmp(&b.location.rank())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    unique
}

/// Resolve an executable path: absolute paths are expanded, bare names are
/// looked up in `%SystemRoot%\System32`, `%SystemRoot%` and `PATH`.
pub fn resolve_command_path(paths: &AppPaths, command: &str) -> Option<PathBuf> {
    let command = command.trim().trim_matches('"');
    if command.is_empty() {
        return None;
    }
    let expanded = expand_env(paths, command);
    let candidate = PathBuf::from(&expanded);
    if candidate.exists() {
        return Some(candidate);
    }
    if command.contains('/') || command.contains('\\') {
        return None;
    }
    for dir in [
        paths.windows_dir.join("System32"),
        paths.windows_dir.clone(),
        paths.program_files.clone(),
        paths.program_files_x86.clone(),
    ] {
        let candidate = dir.join(command);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(command);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

const KNOWN_EXECUTABLES: &[(&str, &str)] = &[
    ("onedrive.exe", "Microsoft Corporation"),
    ("microsoftedge.exe", "Microsoft Corporation"),
    ("msedge.exe", "Microsoft Corporation"),
    ("msedgewebview2.exe", "Microsoft Corporation"),
    ("teams.exe", "Microsoft Corporation"),
    ("ms-teams.exe", "Microsoft Corporation"),
    ("skype.exe", "Microsoft Corporation"),
    ("explorer.exe", "Microsoft Corporation"),
    ("userinit.exe", "Microsoft Corporation"),
    ("pcalua.exe", "Microsoft Corporation"),
    ("credentialenrollmentmanager.exe", "Microsoft Corporation"),
    ("securityhealthsystray.exe", "Microsoft Corporation"),
    ("chrome.exe", "Google LLC"),
    ("googleupdate.exe", "Google LLC"),
    ("firefox.exe", "Mozilla"),
    ("steam.exe", "Valve Corporation"),
    ("discord.exe", "Discord Inc."),
    ("spotify.exe", "Spotify AB"),
    ("dropbox.exe", "Dropbox, Inc."),
    ("zoom.exe", "Zoom Video Communications, Inc."),
    ("slack.exe", "Slack Technologies, LLC"),
    ("notion.exe", "Notion Labs, Inc."),
    ("acrobat.exe", "Adobe Inc."),
    ("acrord32.exe", "Adobe Inc."),
    ("java.exe", "Oracle Corporation"),
    ("javaw.exe", "Oracle Corporation"),
    ("epicgameslauncher.exe", "Epic Games, Inc."),
    ("battle.net.exe", "Blizzard Entertainment"),
    ("origin.exe", "Electronic Arts"),
    ("eadesktop.exe", "Electronic Arts"),
    ("utorrent.exe", "BitTorrent"),
    ("vlc.exe", "VideoLAN"),
    ("7zfm.exe", "Igor Pavlov"),
    ("asc.exe", "IObit"),
    ("asctray.exe", "IObit"),
    ("ascservice.exe", "IObit"),
    ("autocare.exe", "IObit"),
    ("autosweep.exe", "IObit"),
    ("driverbooster.exe", "IObit"),
    ("smartdefrag.exe", "IObit"),
    ("uninstallinfo.exe", "IObit"),
];

/// Publisher heuristic based on the executable name and install path. The
/// original verifies Authenticode; this rebuild is portable and uses the same
/// observable publisher labels (`MFName` in `startupWhite.db`).
pub fn publisher_from_filename(file: &str) -> String {
    let trimmed = file.trim().trim_matches('"');
    let mut name = base_name(trimmed).to_ascii_lowercase();
    if name.ends_with(".lnk") {
        name.truncate(name.len() - 4);
        name.push_str(".exe");
    }
    if let Some((_, publisher)) = KNOWN_EXECUTABLES
        .iter()
        .find(|(executable, _)| *executable == name)
    {
        return (*publisher).to_string();
    }
    let lower = trimmed.to_ascii_lowercase().replace('/', "\\");
    let path_hints: &[(&str, &str)] = &[
        ("\\iobit\\", "IObit"),
        ("\\microsoft\\", "Microsoft Corporation"),
        ("\\windows\\", "Microsoft Corporation"),
        ("\\google\\", "Google LLC"),
        ("\\mozilla\\", "Mozilla"),
        ("\\nvidia", "NVIDIA Corporation"),
        ("\\intel\\", "Intel Corporation"),
        ("\\amd\\", "Advanced Micro Devices, Inc."),
        ("\\realtek\\", "Realtek Semiconductor Corp."),
    ];
    for (needle, publisher) in path_hints {
        if lower.contains(needle) {
            return (*publisher).to_string();
        }
    }
    let prefixes: &[(&str, &str)] = &[
        ("nvidia", "NVIDIA Corporation"),
        ("igfx", "Intel Corporation"),
        ("rtk", "Realtek Semiconductor Corp."),
        ("amd", "Advanced Micro Devices, Inc."),
    ];
    for (prefix, publisher) in prefixes {
        if name.starts_with(prefix) {
            return (*publisher).to_string();
        }
    }
    "Unknown".to_string()
}

/// A tiny helper used by the simulation loader when `args` is supplied as a
/// plain string rather than an array.
pub fn args_from_text(text: &str) -> Vec<String> {
    parse_args(text)
}
