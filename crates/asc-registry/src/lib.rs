//! `asc-registry` — registry access, scan/fix, defrag estimation and `.reg`
//! backup/restore for the Advanced SystemCare clean-room rebuild.
//!
//! The crate is built around [`RegistryBackend`]. Windows uses the real
//! `advapi32.dll` registry; every other target (and tests) uses [`SimRegistry`],
//! a file-backed JSON simulation at `ASC_ROOT/registry.json`.
//!
//! Consistency checks are data driven. [`RegistryRules::for_paths`] resolves
//! `ASC_RULES_DIR` / `<resources_dir>/rules/registry.json`; a valid pack takes
//! precedence and the hardcoded checks in [`RegistryScanner`] are the fallback
//! when the file is missing or invalid.
//!
//! ```no_run
//! use std::sync::Arc;
//! use asc_core::{AppConfig, Edition, ScanContext, AppPaths};
//! use asc_registry::{RegistryScanner, ScanModule, SimRegistry};
//!
//! let sim = Arc::new(SimRegistry::in_memory());
//! let scanner = RegistryScanner::with_backend(sim);
//! let ctx = ScanContext::new(AppPaths::discover(), AppConfig::default(), Edition::Free);
//! let result = scanner.scan(&ctx).unwrap();
//! println!("{} registry problems", result.problems);
//! ```

pub mod backend;
pub mod backup;
pub mod command;
pub mod defrag;
pub mod key;
pub mod rules;
pub mod scanner;
pub mod sim;

#[cfg(windows)]
pub mod windows_reg;

use std::sync::Arc;

use asc_core::model::{ScanResult, ScanSummary};
use asc_core::{AppPaths, Result};

pub use asc_core::model::ScanModule;
pub use backend::RegistryBackend;
pub use backup::{
    export_reg_file, exported_key_index, keys_for_items, parse_reg_file, parse_reg_text,
    restore_entries, restore_reg, restore_reg_default, restore_reg_text, BackupFile, RegEntry,
    RegFile, RegistryBackup, RestoreReport,
};
pub use command::{looks_like_path, split_command, CommandLine};
pub use defrag::{default_view, read_dword, DefragEstimate, HiveStats, RegistryDefrag};
pub use key::{
    display_value_name, normalize_registry_path, RegistryHive, RegistryKey, RegistryValue,
    RegistryView, DEFAULT_VALUE_NAME,
};
pub use rules::{
    PathSource, RegistryFixKind, RegistryRule, RegistryRuleCategory, RegistryRules, Requirement,
    RuleEnumeration, SubkeySelect, ValueFilter, REGISTRY_PACK_FILE,
};
pub use scanner::{expand_registry_path, RegistryCategory, RegistryScanner};
pub use sim::SimRegistry;

#[cfg(windows)]
pub use windows_reg::WindowsRegistry;

/// Platform default registry backend.
///
/// On Windows this is the live registry. On other platforms it is the
/// file-backed [`SimRegistry`] at `ASC_ROOT/registry.json`.
pub fn platform_backend() -> Result<Arc<dyn RegistryBackend>> {
    #[cfg(windows)]
    {
        Ok(Arc::new(windows_reg::WindowsRegistry::new()))
    }
    #[cfg(not(windows))]
    {
        Ok(Arc::new(SimRegistry::open_default()?))
    }
}

/// Platform backend bound to an application layout.
pub fn platform_backend_for(paths: &AppPaths) -> Result<Arc<dyn RegistryBackend>> {
    #[cfg(windows)]
    {
        let _ = paths;
        Ok(Arc::new(windows_reg::WindowsRegistry::new()))
    }
    #[cfg(not(windows))]
    {
        Ok(Arc::new(SimRegistry::open(SimRegistry::path_for(paths))?))
    }
}

/// Backend used by infallible constructors (`RegistryScanner::new`).
/// Falls back to an in-memory simulation only when the platform backend cannot
/// be opened.
pub fn platform_backend_or_simulated() -> Arc<dyn RegistryBackend> {
    platform_backend().unwrap_or_else(|_| Arc::new(SimRegistry::in_memory()))
}

/// Build a [`ScanSummary`] from registry module results.
///
/// `asc-scan` uses the same helper for every module family; keeping it here
/// makes `asc registry scan` and the GUI summary agree.
pub fn scan_summary(results: Vec<ScanResult>, deep: bool) -> ScanSummary {
    scan_summary_since(results, chrono::Utc::now(), deep)
}

/// Like [`scan_summary`] but with an explicit start timestamp.
pub fn scan_summary_since(
    results: Vec<ScanResult>,
    started_at: chrono::DateTime<chrono::Utc>,
    deep: bool,
) -> ScanSummary {
    ScanSummary::from_results(results, started_at, deep)
}

/// Convenience: run a module and wrap its result in a one-module summary.
pub fn module_summary(module: &dyn ScanModule, ctx: &asc_core::ScanContext) -> Result<ScanSummary> {
    let started_at = chrono::Utc::now();
    let result = module.scan(ctx)?;
    Ok(scan_summary_since(vec![result], started_at, ctx.deep))
}
