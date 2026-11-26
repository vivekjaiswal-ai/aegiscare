//! Public data types used by the ASC-RS SQLite store.
//!
//! The types intentionally stay close to the observable files shipped with
//! Advanced SystemCare 20: whitelist kinds map to the bundled
//! `Database/*.db` / `*.dbd` lists, history entries mirror the scan and fix
//! log lines, and seed reports describe how much bundled data was ingested.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use asc_core::error::AscError;
use asc_core::model::ModuleId;

/// Logical list stored in the `whitelist(kind, key, value)` table.
///
/// The keys are normalised to lower case on insert and lookup because the
/// original product compares startup names, MD5s, domains and signatures
/// case-insensitively (Windows semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum WhitelistKind {
    /// `startupWhite.db` `whiteList` rows, keyed by MD5.
    StartupWhite,
    /// `startupBlack.db` `blackList` rows, keyed by MD5.
    StartupBlack,
    /// `startupSignature.db` and the signature table in `startupWhite.db`.
    StartupSignature,
    /// `startupService.db` ratings. Canonical keys are service names; the
    /// qualified form is `section|service` (for example `win10|dnscache`).
    StartupService,
    /// `StartupInfoBlack.db` lines (`exe_publisher_type`).
    StartupInfoBlack,
    /// `HomepageWhite.dbd` domains/tokens.
    HomepageWhite,
    /// `HomepageWhiteExe.dbd` executable names.
    HomepageWhiteExe,
    /// `ignore.dbd` domains.
    Ignore,
    /// `defaultProgramTzm.db` byte patterns, keyed by `section|index`.
    DefaultProgram,
    /// `InBoxDriverFeature/*.ini` entries, keyed by `arch|section`.
    DriverFeature,
}

impl WhitelistKind {
    pub const ALL: [WhitelistKind; 10] = [
        Self::StartupWhite,
        Self::StartupBlack,
        Self::StartupSignature,
        Self::StartupService,
        Self::StartupInfoBlack,
        Self::HomepageWhite,
        Self::HomepageWhiteExe,
        Self::Ignore,
        Self::DefaultProgram,
        Self::DriverFeature,
    ];

    /// Stable name written into `whitelist.kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StartupWhite => "startup_white",
            Self::StartupBlack => "startup_black",
            Self::StartupSignature => "startup_signature",
            Self::StartupService => "startup_service",
            Self::StartupInfoBlack => "startup_info_black",
            Self::HomepageWhite => "homepage_white",
            Self::HomepageWhiteExe => "homepage_white_exe",
            Self::Ignore => "ignore",
            Self::DefaultProgram => "default_program",
            Self::DriverFeature => "driver_feature",
        }
    }

    /// Human-readable description used by reports and the UI.
    pub fn label(self) -> &'static str {
        match self {
            Self::StartupWhite => "Startup whitelist",
            Self::StartupBlack => "Startup blacklist",
            Self::StartupSignature => "Trusted publisher signatures",
            Self::StartupService => "Windows service recommendations",
            Self::StartupInfoBlack => "Startup blacklist by file name",
            Self::HomepageWhite => "Homepage protection whitelist",
            Self::HomepageWhiteExe => "Homepage protection executables",
            Self::Ignore => "Ignored domains",
            Self::DefaultProgram => "Default program byte patterns",
            Self::DriverFeature => "In-box driver features",
        }
    }
}

impl fmt::Display for WhitelistKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WhitelistKind {
    type Err = AscError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let lower = value.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == lower)
            .ok_or_else(|| AscError::InvalidData(format!("unknown whitelist kind: {value}")))
    }
}

/// Which history table an entry came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HistoryKind {
    Scan,
    Fix,
}

impl HistoryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Fix => "fix",
        }
    }
}

impl fmt::Display for HistoryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A unified row from `scan_history` or `fix_history`, newest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// Row id inside its own history table (scan and fix ids can collide).
    pub id: i64,
    pub kind: HistoryKind,
    /// `finished_at` for scans, `fixed_at` for fixes.
    pub timestamp: DateTime<Utc>,
    /// Module for a fix, or `None` for a multi-module scan summary.
    pub module: Option<ModuleId>,
    /// Number of problems found (scan) or 0 for a fix.
    pub problems: u64,
    /// Bytes found (scan) or 0 for a fix.
    pub bytes: u64,
    pub fixed: u64,
    pub failed: u64,
    pub deep: bool,
    pub backup_id: Option<String>,
}

impl HistoryEntry {
    pub fn is_scan(&self) -> bool {
        self.kind == HistoryKind::Scan
    }

    pub fn is_fix(&self) -> bool {
        self.kind == HistoryKind::Fix
    }

    /// Short line suitable for `History.txt`-style event logs.
    pub fn summary(&self) -> String {
        match self.kind {
            HistoryKind::Scan => format!(
                "scan finished: {} problems, {} bytes (deep={})",
                self.problems, self.bytes, self.deep
            ),
            HistoryKind::Fix => format!(
                "fix {}: {} fixed, {} failed, {} bytes freed",
                self.module.map(ModuleId::key).unwrap_or("unknown"),
                self.fixed,
                self.failed,
                self.bytes
            ),
        }
    }
}

/// Result of [`crate::Db::seed_from_resources`].
///
/// `files` counts bundled database files that were parsed and `rows` counts
/// logical source records (one per SQLite row, text line, INI value or driver
/// section). It is not the number of physical SQLite upserts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedReport {
    pub files: usize,
    pub rows: usize,
}

impl SeedReport {
    pub fn is_empty(&self) -> bool {
        self.files == 0 && self.rows == 0
    }
}

/// A cached file identity used by the junk scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub size: u64,
}

/// One row from `startup_cache`.
///
/// MD5 rows come from `startupWhite.db`, `startupBlack.db` and
/// `StartupDRate.db`; file-name rows come from `StartupInfoBlack.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupRecord {
    pub key: String,
    pub kind: String,
    pub md5: Option<String>,
    pub name: Option<String>,
    pub file_name: Option<String>,
    pub publisher: Option<String>,
    /// Recommendation from `StartupDRate.db` (`1` .. `3` in the shipped data).
    pub recommendation: Option<i64>,
    /// Disable rate string from `StartupDRate.db`, for example `0.13%`.
    pub rate: Option<String>,
    pub payload_json: String,
}

impl StartupRecord {
    pub fn is_blacklisted(&self) -> bool {
        self.kind.split('+').any(|part| part == "black")
    }

    pub fn is_whitelisted(&self) -> bool {
        self.kind.split('+').any(|part| part == "white")
    }
}

/// A startup disable-rate row from `StartupDRate.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupRate {
    pub md5: String,
    pub rate: String,
    pub recommendation: i64,
}

/// Generic backup manifest row kept in sync with `Backup/` contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRecord {
    pub id: String,
    pub kind: String,
    pub root: String,
    pub created_at: DateTime<Utc>,
    pub items: u64,
    pub bytes: u64,
    pub manifest_json: String,
}

/// A performance sample persisted in `monitor_samples`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorSnapshot {
    pub sampled_at: DateTime<Utc>,
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub disk_percent: f64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub health_level: u8,
    pub payload_json: String,
    #[serde(default)]
    pub swap_percent: f64,
    #[serde(default)]
    pub load_1m: f64,
    #[serde(default)]
    pub cpu_temp_c: Option<f64>,
    #[serde(default)]
    pub disk_temp_c: Option<f64>,
    #[serde(default = "default_empty_json_array")]
    pub top_processes_json: String,
}

impl Default for MonitorSnapshot {
    fn default() -> Self {
        Self {
            sampled_at: Utc::now(),
            cpu_percent: 0.0,
            memory_percent: 0.0,
            disk_percent: 0.0,
            net_rx_bytes: 0,
            net_tx_bytes: 0,
            health_level: 100,
            payload_json: "{}".to_string(),
            swap_percent: 0.0,
            load_1m: 0.0,
            cpu_temp_c: None,
            disk_temp_c: None,
            top_processes_json: "[]".to_string(),
        }
    }
}

fn default_empty_json_array() -> String {
    "[]".to_string()
}

/// Structured audit trail entry persisted in `audit_log` (schema v2).
///
/// Shared across CLI, GUI, MCP server and B2B server agent so every mutation
/// or dry-run plan leaves an attributable record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub dry_run: bool,
    pub backup_id: Option<String>,
    pub outcome: String,
    pub details_json: String,
}

impl AuditEntry {
    pub fn new(
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        dry_run: bool,
        outcome: impl Into<String>,
    ) -> Self {
        Self {
            id: 0,
            timestamp: Utc::now(),
            actor: actor.into(),
            action: action.into(),
            target: target.into(),
            dry_run,
            backup_id: None,
            outcome: outcome.into(),
            details_json: "{}".to_string(),
        }
    }

    pub fn with_backup_id(mut self, backup_id: impl Into<String>) -> Self {
        self.backup_id = Some(backup_id.into());
        self
    }

    pub fn with_details_json(mut self, details_json: impl Into<String>) -> Self {
        self.details_json = details_json.into();
        self
    }
}

/// Persisted malware/vault quarantine record in `quarantine_records` (schema v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub original_path: String,
    pub threat_name: String,
    pub sha256: String,
    pub size: u64,
    pub vault_file: String,
    pub restored: bool,
}

/// Persisted policy execution summary in `policy_runs` (schema v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRunRecord {
    pub id: i64,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub policy_name: String,
    pub profile: String,
    pub dry_run: bool,
    pub status: String,
    pub summary_json: String,
}
