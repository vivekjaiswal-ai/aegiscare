//! Startup Optimize for the ASC-RS clean-room rebuild.
//!
//! This crate implements the `wmStartupOptimize` module:
//!
//! * enumerate Run/RunOnce/RunServices values, startup folders, Winlogon
//!   values, scheduled tasks and automatic services;
//! * recommend Safe/Unknown/Risky/Blacklisted using the bundled
//!   `startupWhite.db`, `startupBlack.db`, `startupService.db`,
//!   `startupSignature.db` and UTF-16 `StartupInfoBlack.db`;
//! * disable/enable entries with a backup manifest and `dry_run` safety;
//! * parse `smBootTime.log` into [`BootSample`] values.
//!
//! On Windows the scanner and manager use the registry and service APIs. On
//! other platforms (and whenever `ASC_ROOT` is set) they use the JSON
//! simulation at `$ASC_ROOT/startup.json` so the full pipeline runs in CI.

pub mod boot;
pub mod item;
pub mod manager;
#[cfg(not(windows))]
pub mod native;
pub mod recommend;
pub mod rules;
pub mod scanner;
pub mod schtasks;
pub mod util;

#[cfg(windows)]
mod winops;

pub use boot::{latest_boot_sample, parse_boot_log, parse_boot_report, BootReport, BootSample};
pub use item::{
    dedup_items, publisher_from_filename, resolve_command_path, StartupImpact, StartupItem,
    StartupLocation, StartupSource,
};
pub use manager::{
    list_backups, restore_from_backup, StartupAction, StartupBackup, StartupChange, StartupManager,
};
#[cfg(not(windows))]
pub use native::{
    enumerate_user_crontab, parse_crontab, set_enabled_with_consent, set_systemd_unit_enabled,
    systemd_unit_command, validate_systemd_unit_name, CrontabEntry, NativeKind, NativeSource,
    KIND_CRONTAB, KIND_DESKTOP, KIND_LAUNCH_AGENT, KIND_LAUNCH_DAEMON, KIND_SYSTEMD_UNIT,
    KIND_SYSTEM_UNIT, SYSTEMD_CONSENT_ENV,
};
pub use recommend::{StartupAssessment, StartupDatabase, StartupRecommendation};
pub use rules::{
    rules_dir as startup_rules_dir, KnownProcess, KnownPublisher, StartupKnownPack,
    StartupKnownRules, SuspiciousIndicator, STARTUP_RULES_FILE,
};
pub use scanner::{scan_with_database, StartupScanner};
pub use schtasks::parse_schtasks_output;

/// Metadata keys attached to [`asc_core::model::ProblemItem`] so the fixer can
/// reconstruct a [`StartupItem`] without keeping scanner state.
pub const META_LOCATION: &str = "startup.location";
pub const META_COMMAND: &str = "startup.command";
pub const META_ARGS: &str = "startup.args";
pub const META_ENABLED: &str = "startup.enabled";
pub const META_PUBLISHER: &str = "startup.publisher";
pub const META_SIGNED: &str = "startup.signed";
pub const META_FILE_EXISTS: &str = "startup.file_exists";
pub const META_IMPACT: &str = "startup.impact";
pub const META_SOURCE: &str = "startup.source";
pub const META_RECOMMENDATION: &str = "startup.recommendation";
pub const META_REASON: &str = "startup.reason";
/// Backing file for a native Linux/macOS startup entry.
pub const META_NATIVE_PATH: &str = "startup.native_path";
/// [`native::NativeKind`] key for a native Linux/macOS startup entry.
pub const META_NATIVE_KIND: &str = "startup.native_kind";
