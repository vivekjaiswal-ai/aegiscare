//! Browser privacy traces and secure deletion for the ASC-RS rebuild.
//!
//! The shipped product scans these categories under the `wmPrivacySweep`
//! module (see `ASC.log`: `wmPrivacySweep Problems: 10649`,
//! `BrowserCleaner.log`: `2_GC - Internet Cache`, `16_Edge - Internet Cache`).
//! This crate reproduces the observable behaviour without copying any
//! proprietary rule set:
//!
//! * [`PrivacyScanner`] discovers Chromium-family and Firefox profiles and
//!   turns their history, cookies, caches, sessions and site data into
//!   [`asc_core::ProblemItem`]s.
//! * [`PrivacyCleaner`] applies those items with dry-run, backup, selection
//!   and ignore-list support. SQLite history/cookie databases are cleaned with
//!   targeted `DELETE` statements rather than being removed.
//! * [`secure_delete`] optionally overwrites file contents before removing
//!   them. It is off by default.
//! * DNS-cache flushing is available on Windows, Linux and macOS through
//!   [`flush_dns_cache`]; clipboard clearing is Windows-only and reports a
//!   simulation elsewhere.

mod util;

pub mod browser;
pub mod cleaner;
pub mod extensions;
pub mod profiles;
pub mod rules;
pub mod scanner;
pub mod secure;
pub mod sqlite;
pub mod system;
pub mod traces;

pub use browser::{
    detect_running_browsers_from_names, is_browser_running, running_browsers, BrowserFamily,
    BrowserKind, BrowserProfile,
};
pub use cleaner::{CleanPolicy, PrivacyBackupEntry, PrivacyBackupManifest, PrivacyCleaner};
pub use extensions::{
    default_extension_rules, evaluate_extension, load_extension_rules,
    load_extension_rules_from_dir, BrowserExtensionInfo, BrowserExtensionScanner,
    ExtensionRedFlagMatch, ExtensionRedFlagRule, PluginClean, MALWARE_HEURISTICS_FILE,
};
pub use profiles::{
    linux_flatpak_roots, linux_snap_roots, macos_browser_roots, BrowserProfileDetector, BrowserRoot,
};
pub use rules::{
    rules_dir, PrivacyDefaults, PrivacyExclusion, PrivacyFileTrace, PrivacyProfileTemplate,
    PrivacyRulePack, PrivacySqliteTrace, PrivacyTraceDefinition, PRIVACY_RULES_FILE, RULES_DIR_ENV,
};
pub use scanner::{PrivacyOptions, PrivacyScanner};
pub use secure::{secure_delete, SecureDeleteReport};
pub use sqlite::{
    clean_sqlite, clean_sqlite_specs, SqliteCleanReport, SqliteCleanSpec, SqliteDelete,
    TableCleanReport,
};
pub use system::{clear_clipboard, delete_registry_key, flush_dns_cache, SystemActionReport};
pub use traces::{safari_history_spec, BrowserTrace, TraceKind, TraceSelection};

use asc_core::ModuleId;

/// Scan modules implemented by this crate.
pub const PRIVACY_MODULE: ModuleId = ModuleId::PrivacySweep;
pub const PLUGIN_CLEAN_MODULE: ModuleId = ModuleId::PluginClean;

/// Secure deletion is disabled unless the caller explicitly asks for passes.
pub const DEFAULT_SECURE_DELETE_PASSES: u32 = 0;

/// Sub-directory of `AppPaths::backup_dir()` used for privacy backups.
pub const BACKUP_SUBDIR: &str = "privacy";
