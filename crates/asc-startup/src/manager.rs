//! Enable/disable support for startup items.
//!
//! Each mutation is preceded by a JSON backup manifest containing the item and
//! its prior state (unless `FixContext::backup` is explicitly disabled).
//! `dry_run` never writes a backup and never mutates anything.
//!
//! Windows strategy:
//! * `Run`/`RunOnce`/`RunServices` values are toggled via the standard Task
//!   Manager `StartupApproved` binary flag (restoring any legacy `*Backup`
//!   values on enable).
//! * Startup-folder entries are renamed to `*.disabled`.
//! * Scheduled tasks use `schtasks /Change /DISABLE|/ENABLE`.
//! * Services use `ChangeServiceConfigW` (auto ↔ disabled).
//!
//! Native Linux/macOS strategy: delegate to [`crate::native::set_enabled`] to
//! toggle `.desktop`/`.plist` entries (`*.disabled`). Explicit simulation (or
//! non-native `AppPaths`) mutates `enabled` in `$ASC_ROOT/startup.json`.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use asc_core::model::FixContext;
use asc_core::{AppPaths, AscError, Result};

use crate::item::{StartupItem, StartupLocation};
use crate::util::norm_key;
use crate::util::{simulation_path, split_command_line};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StartupAction {
    Disable,
    Enable,
}

/// Result of one enable/disable operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupChange {
    pub item_id: String,
    pub name: String,
    pub action: StartupAction,
    pub changed: bool,
    pub dry_run: bool,
    pub backup_id: Option<String>,
    pub message: String,
}

/// On-disk backup manifest. One file per operation keeps restore trivial even
/// when several items are fixed in one scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupBackup {
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub action: StartupAction,
    pub item: StartupItem,
    pub previous_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulation_file: Option<PathBuf>,
}

/// Mutates startup items through the platform API or the JSON simulation.
#[derive(Debug, Clone, Default)]
pub struct StartupManager {
    simulation: Option<PathBuf>,
}

impl StartupManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Use the JSON simulation regardless of the host OS.
    pub fn with_simulation(path: impl Into<PathBuf>) -> Self {
        Self {
            simulation: Some(path.into()),
        }
    }

    pub fn disable(&self, item: &StartupItem, ctx: &FixContext) -> Result<StartupChange> {
        self.toggle(item, ctx, StartupAction::Disable)
    }

    pub fn enable(&self, item: &StartupItem, ctx: &FixContext) -> Result<StartupChange> {
        self.toggle(item, ctx, StartupAction::Enable)
    }

    fn toggle(
        &self,
        item: &StartupItem,
        ctx: &FixContext,
        action: StartupAction,
    ) -> Result<StartupChange> {
        let target_enabled = action == StartupAction::Enable;
        let simulation = self.effective_simulation(ctx);

        #[cfg(not(windows))]
        if simulation.is_none() {
            let problem = self.native_problem(item, ctx)?;
            return crate::native::set_enabled(&problem, target_enabled, ctx);
        }

        let mut change = StartupChange {
            item_id: item.id.clone(),
            name: item.name.clone(),
            action,
            changed: false,
            dry_run: ctx.dry_run,
            backup_id: None,
            message: String::new(),
        };

        let actual_enabled = self.current_enabled(item, ctx).unwrap_or(item.enabled);
        if actual_enabled == target_enabled {
            change.message = if target_enabled {
                format!("{} is already enabled", item.name)
            } else {
                format!("{} is already disabled", item.name)
            };
            return Ok(change);
        }

        if ctx.dry_run {
            change.changed = true;
            change.message = format!("dry run: would {} {}", verb(action), item.name);
            return Ok(change);
        }

        change.backup_id =
            self.write_backup(item, ctx, action, simulation.as_deref(), actual_enabled)?;

        if let Some(path) = &simulation {
            simulation_set_enabled(path, item, target_enabled)?;
        } else {
            #[cfg(windows)]
            {
                crate::winops::set_enabled(item, &ctx.paths, target_enabled)?;
            }
        }

        change.changed = true;
        change.message = format!(
            "{} {}",
            if target_enabled {
                "enabled"
            } else {
                "disabled"
            },
            item.name
        );
        Ok(change)
    }

    #[cfg(not(windows))]
    fn native_problem(
        &self,
        item: &StartupItem,
        ctx: &FixContext,
    ) -> Result<asc_core::model::ProblemItem> {
        let mut problem = item.to_problem(crate::StartupRecommendation::Unknown, "startup manager");
        if crate::native::source_for_problem(&problem).is_some() {
            return Ok(problem);
        }
        let entries = crate::native::enumerate_with_sources(&ctx.paths)?;
        let target_key = norm_key(&item.name);
        let matched = entries
            .iter()
            .find(|(candidate, _)| !item.id.is_empty() && candidate.id == item.id)
            .or_else(|| {
                entries.iter().find(|(candidate, _)| {
                    candidate.location == item.location && norm_key(&candidate.name) == target_key
                })
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|(candidate, _)| norm_key(&candidate.name) == target_key)
            });
        let Some((candidate, Some(source))) = matched else {
            return Err(AscError::NotFound(format!(
                "native startup entry {}",
                item.name
            )));
        };
        if problem.id.is_empty() {
            problem.id = candidate.id.clone();
        }
        problem.metadata.insert(
            crate::META_NATIVE_PATH.into(),
            source.path.to_string_lossy().into_owned(),
        );
        problem
            .metadata
            .insert(crate::META_NATIVE_KIND.into(), source.kind.key().into());
        Ok(problem)
    }

    fn effective_simulation(&self, ctx: &FixContext) -> Option<PathBuf> {
        if let Some(path) = &self.simulation {
            return Some(path.clone());
        }
        if !ctx.paths.is_native() {
            return Some(simulation_path(&ctx.paths));
        }
        None
    }

    /// Read the current state from the simulation file so a caller can reuse a
    /// `StartupItem` across disable/enable without re-enumerating. Windows
    /// callers fall back to the scanner-provided `enabled` flag.
    fn current_enabled(&self, item: &StartupItem, ctx: &FixContext) -> Option<bool> {
        let path = self.effective_simulation(ctx)?;
        let text = fs::read_to_string(&path).ok()?;
        let root: serde_json::Value = serde_json::from_str(&text).ok()?;
        let entries: &Vec<serde_json::Value> = if let Some(list) = root.as_array() {
            list
        } else {
            let object = root.as_object()?;
            object
                .get("items")
                .or_else(|| object.get("StartupItems"))
                .or_else(|| object.get("startup"))
                .and_then(|value| value.as_array())?
        };
        let entry = entries
            .iter()
            .find(|entry| simulation_entry_matches(entry, item))?;
        entry
            .as_object()?
            .get("enabled")
            .and_then(|value| value.as_bool())
            .or(Some(true))
    }

    fn write_backup(
        &self,
        item: &StartupItem,
        ctx: &FixContext,
        action: StartupAction,
        simulation: Option<&Path>,
        previous_enabled: bool,
    ) -> Result<Option<String>> {
        if !ctx.backup {
            return Ok(None);
        }
        fs::create_dir_all(&ctx.backup_dir)
            .map_err(|error| AscError::io(&ctx.backup_dir, error))?;
        let now = Utc::now();
        let stamp = now.format("%Y%m%d-%H%M%S-%3f").to_string();
        let short_id: String = item.id.chars().take(8).collect();
        let base_stem = if short_id.is_empty() {
            format!("startup-{stamp}")
        } else {
            format!("startup-{stamp}-{short_id}")
        };
        let mut stem = base_stem.clone();
        let mut path = ctx.backup_dir.join(format!("{stem}.json"));
        let mut counter = 1u32;
        while path.exists() {
            stem = format!("{base_stem}-{counter}");
            path = ctx.backup_dir.join(format!("{stem}.json"));
            counter += 1;
        }
        let record = StartupBackup {
            version: 1,
            created_at: now,
            action,
            item: item.clone(),
            previous_enabled,
            simulation_file: simulation.map(Path::to_path_buf),
        };
        let text = serde_json::to_string_pretty(&record)
            .map_err(|error| AscError::Other(format!("serialize startup backup: {error}")))?;
        fs::write(&path, text).map_err(|error| AscError::io(&path, error))?;
        Ok(Some(stem))
    }
}

fn verb(action: StartupAction) -> &'static str {
    match action {
        StartupAction::Disable => "disable",
        StartupAction::Enable => "enable",
    }
}

// ---------------------------------------------------------------------------
// Simulation mutation
// ---------------------------------------------------------------------------

fn simulation_set_enabled(path: &Path, item: &StartupItem, enabled: bool) -> Result<()> {
    if !path.is_file() {
        return Err(AscError::NotFound(format!(
            "startup simulation file {}",
            path.display()
        )));
    }
    let text = crate::util::read_text_file(path).map_err(|error| AscError::io(path, error))?;
    let mut root: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| AscError::InvalidData(format!("{}: {error}", path.display())))?;
    let entries = simulation_entries_mut(&mut root).ok_or_else(|| {
        AscError::InvalidData(format!(
            "{}: expected an array or an object with an items array",
            path.display()
        ))
    })?;

    let index = entries
        .iter()
        .position(|entry| simulation_entry_matches(entry, item))
        .ok_or_else(|| {
            AscError::NotFound(format!(
                "startup item {} ({}) in {}",
                item.name,
                item.location.key(),
                path.display()
            ))
        })?;
    let object = entries[index].as_object_mut().ok_or_else(|| {
        AscError::InvalidData(format!(
            "{}: startup entry is not an object",
            path.display()
        ))
    })?;
    object.insert("enabled".into(), serde_json::Value::Bool(enabled));

    let text = serde_json::to_string_pretty(&root)
        .map_err(|error| AscError::Other(format!("serialize startup simulation: {error}")))?;
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, text).map_err(|error| AscError::io(&temp, error))?;
    if fs::rename(&temp, path).is_err() {
        // Windows cannot rename over an existing file; fall back to a direct
        // write after removing the temporary copy.
        let _ = fs::remove_file(&temp);
        let text = serde_json::to_string_pretty(&root)
            .map_err(|error| AscError::Other(format!("serialize startup simulation: {error}")))?;
        fs::write(path, text).map_err(|error| AscError::io(path, error))?;
    }
    Ok(())
}

fn simulation_entries_mut(root: &mut serde_json::Value) -> Option<&mut Vec<serde_json::Value>> {
    if root.is_array() {
        return root.as_array_mut();
    }
    let object = root.as_object_mut()?;
    for key in ["items", "StartupItems", "startup"] {
        let is_array = object
            .get(key)
            .map(|value| value.is_array())
            .unwrap_or(false);
        if is_array {
            return object.get_mut(key).and_then(|value| value.as_array_mut());
        }
    }
    None
}

fn simulation_entry_matches(entry: &serde_json::Value, item: &StartupItem) -> bool {
    let Some(object) = entry.as_object() else {
        return false;
    };
    let id = object
        .get("id")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    if !id.is_empty() && !item.id.is_empty() && id == item.id {
        return true;
    }
    let name = object
        .get("name")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    let location = object
        .get("location")
        .and_then(|value| value.as_str())
        .and_then(StartupLocation::parse);
    if location == Some(item.location) && norm_key(name) == norm_key(&item.name) {
        return true;
    }
    let command = object
        .get("command")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    if !command.trim().is_empty() {
        let (exe, args) = split_command_line(command);
        let mut normalized = norm_key(&exe);
        for arg in args {
            normalized.push_str(&norm_key(&arg));
        }
        let mut expected = norm_key(&item.command);
        for arg in &item.args {
            expected.push_str(&norm_key(arg));
        }
        if normalized == expected {
            return true;
        }
    }
    false
}

/// Restore an item from a backup manifest (simulation friendly).
pub fn restore_from_backup(
    manifest_path: impl AsRef<Path>,
    ctx: &FixContext,
) -> Result<StartupChange> {
    let path = manifest_path.as_ref();
    let text = fs::read_to_string(path).map_err(|error| AscError::io(path, error))?;
    let backup: StartupBackup = serde_json::from_str(&text)
        .map_err(|error| AscError::InvalidData(format!("{}: {error}", path.display())))?;
    let manager = match &backup.simulation_file {
        Some(sim) => StartupManager::with_simulation(sim.clone()),
        None => StartupManager::new(),
    };
    let mut item = backup.item;
    item.enabled = !backup.previous_enabled;
    if backup.previous_enabled {
        manager.enable(&item, ctx)
    } else {
        manager.disable(&item, ctx)
    }
}

/// Convenience for the CLI: list the backup manifests in a directory.
pub fn list_backups(backup_dir: impl AsRef<Path>) -> Result<Vec<PathBuf>> {
    let dir = backup_dir.as_ref();
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).map_err(|error| AscError::io(dir, error))? {
        let entry = entry.map_err(|error| AscError::io(dir, error))?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .map(|name| name.starts_with("startup-") && name.ends_with(".json"))
                .unwrap_or(false)
        {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

/// Re-export used by [`crate::StartupScanner`] callers that want the effective
/// simulation path on the current platform.
pub fn effective_simulation_for(paths: &AppPaths) -> PathBuf {
    simulation_path(paths)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvGuard {
        fn capture(names: &[&'static str]) -> Self {
            let saved = names
                .iter()
                .map(|name| (*name, std::env::var_os(name)))
                .collect();
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (name, value) in &self.saved {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    #[test]
    fn native_manager_toggles_desktop_entry_and_restores_backup() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::capture(&[
            "ASC_ROOT",
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
        ]);
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let config = temp.path().join("xdg-config");
        let data = temp.path().join("xdg-data");
        let cache = temp.path().join("xdg-cache");
        let autostart = config.join("autostart");
        fs::create_dir_all(&autostart).unwrap();

        let desktop = autostart.join("demo-helper.desktop");
        fs::write(
            &desktop,
            "[Desktop Entry]\nType=Application\nName=Demo Helper\nExec=/usr/bin/true --demo\n",
        )
        .unwrap();

        std::env::remove_var("ASC_ROOT");
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", &config);
        std::env::set_var("XDG_DATA_HOME", &data);
        std::env::set_var("XDG_CACHE_HOME", &cache);

        let paths = AppPaths::native();
        assert!(
            paths.is_native(),
            "expected native paths in temp XDG layout"
        );

        let scan_ctx = asc_core::ScanContext::new(
            paths.clone(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        let scanner = crate::StartupScanner::new();
        let item = scanner
            .enumerate(&scan_ctx)
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == "Demo Helper")
            .expect("native desktop item enumerated");
        assert_eq!(item.native_path.as_deref(), Some(desktop.as_path()));
        assert_eq!(
            item.native_kind.as_deref(),
            Some(crate::native::KIND_DESKTOP)
        );

        // Round-trip native metadata through ProblemItem.
        let problem = item.to_problem(crate::StartupRecommendation::Unknown, "test");
        let round_tripped = StartupItem::from_problem(&problem).unwrap();
        assert_eq!(round_tripped.native_path, item.native_path);
        assert_eq!(round_tripped.native_kind, item.native_kind);

        let mut fix_ctx = FixContext::new(
            paths.clone(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        fix_ctx.backup = true;
        fix_ctx.backup_dir = temp.path().join("backups");

        let manager = StartupManager::new();
        assert!(manager.effective_simulation(&fix_ctx).is_none());

        let disabled = manager.disable(&item, &fix_ctx).unwrap();
        assert!(disabled.changed);
        assert!(disabled.backup_id.is_some());
        assert!(!desktop.exists());
        let disabled_path = autostart.join("demo-helper.desktop.disabled");
        assert!(disabled_path.exists());

        // Re-enable via lookup even when native_path/native_kind are omitted.
        let mut bare_item = item.clone();
        bare_item.native_path = None;
        bare_item.native_kind = None;
        let enabled = manager.enable(&bare_item, &fix_ctx).unwrap();
        assert!(enabled.changed);
        assert!(desktop.exists());
        assert!(!disabled_path.exists());

        // Disable again and verify backup manifest restore works natively.
        let disabled_again = manager.disable(&item, &fix_ctx).unwrap();
        assert!(disabled_again.changed);
        assert!(disabled_path.exists());
        let backup_id = disabled_again.backup_id.unwrap();
        let manifest = fix_ctx.backup_dir.join(format!("{backup_id}.json"));
        let restored = restore_from_backup(&manifest, &fix_ctx).unwrap();
        assert!(restored.changed);
        assert!(desktop.exists());
        assert!(!disabled_path.exists());
    }
}
