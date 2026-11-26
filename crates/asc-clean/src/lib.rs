//! Junk-file scanning and cleaning for the ASC-RS clean-room rebuild.
//!
//! [`JunkScanner`] implements [`asc_core::model::ScanModule`] for
//! `wmJunkFilesClean`. It walks the cache locations named in the original
//! product's logs/strings, applies `Ignore.ini` ids and produces one
//! [`asc_core::model::ProblemItem`] per file, per cache directory or per
//! recycle bin.
//!
//! [`Cleaner`] applies those items with dry-run/backup support and can restore
//! a backup from its on-disk mirror and `manifest.json`.
//!
//! The v20 Custom Clean feature has its own read-only result sets in
//! [`custom`]: [`LargeFileScanner`] and [`DuplicateScanner`], combined by
//! [`plan`]. [`custom_cleaner`] applies them with the same dry-run and backup
//! guarantees as [`Cleaner`].
//!
//! Locations are data driven. [`JunkRules::for_paths`] resolves
//! `ASC_RULES_DIR` / `<resources_dir>/rules/junk.json`; a valid pack takes
//! precedence and the hardcoded [`junk_rules`] table is the fallback when the
//! file is missing or invalid.

pub mod category;
pub mod cleaner;
pub mod custom;
pub mod custom_cleaner;
pub mod recycle;
pub mod rules;
pub mod scanner;
pub mod server_clean;

pub use category::JunkCategory;
pub use cleaner::{item_category, BackupItem, BackupKind, BackupManifest, Cleaner, RestoreReport};
pub use custom::{
    plan, CustomCleanOptions, CustomCleanPlan, DuplicateFile, DuplicateGroup, DuplicateScanner,
    LargeFile, LargeFileScanner, DEFAULT_MAX_DEPTH, DEFAULT_MAX_FILES, DEFAULT_MIN_DUPLICATE_BYTES,
    DEFAULT_MIN_LARGE_BYTES,
};
pub use custom_cleaner::{apply_duplicate_plan, delete_large, DuplicatePolicy};
pub use recycle::{bin_roots, default_bin_root, empty as empty_recycle_bin, query_size};
pub use rules::{
    junk_rules, resolved_junk_rules, JunkRule, JunkRuleKind, JunkRules, JUNK_PACK_FILE,
    MAX_RULE_AGE_DAYS, MAX_RULE_DEPTH,
};
pub use scanner::{category_summaries, CategorySummary, JunkScanOptions, JunkScanner};
pub use server_clean::{
    analyze_containers, check_inode_usage, check_mount_inodes, dism_cleanup_command,
    inode_alert_items, journald_usage, list_tmutil_snapshots, parse_container_system_df,
    parse_human_bytes, parse_journalctl_disk_usage, parse_tmutil_snapshots, prune_containers,
    tmutil_thin_plan, vacuum_journald, CommandCleanReport, ContainerDiskSummary, ContainerRuntime,
    DismCleanupSpec, InodeMountStatus, JournaldVacuumSpec, TimeMachineSnapshot,
    INODE_CRITICAL_THRESHOLD_PERCENT, INODE_WARNING_THRESHOLD_PERCENT,
};
