//! Privacy fix pipeline: dry-run, backup, selection, sensitive-data policy
//! and targeted SQLite deletion.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use asc_core::model::{FixAction, FixContext, FixResult, ModuleId, ProblemItem};
use asc_core::{AscError, Result};

use crate::browser::BrowserKind;
use crate::secure::secure_delete;
use crate::sqlite::{clean_sqlite_specs, SqliteCleanSpec};
use crate::util;
use crate::BACKUP_SUBDIR;

/// Safety switches for the cleaner. Every sensitive category is off by
/// default; secure deletion is also off (plain removal is used).
#[derive(Debug, Clone)]
pub struct CleanPolicy {
    pub allow_passwords: bool,
    pub allow_bookmarks: bool,
    /// Allow DNS-cache/clipboard system actions. The scanner marks those
    /// traces report-only, so this only matters for explicit CLI calls.
    pub allow_system_actions: bool,
    /// 0 = regular delete, otherwise number of overwrite passes.
    pub secure_delete_passes: u32,
    /// Run `VACUUM` after targeted row deletion.
    pub vacuum: bool,
    /// Check running OS processes before cleaning live browser profiles that
    /// lock SQLite databases or session files. Defaults to `true`.
    pub check_running_browsers: bool,
    /// Optional explicit set of running browsers (useful for tests or callers
    /// that already sampled running processes).
    pub running_browsers_override: Option<HashSet<BrowserKind>>,
}

impl Default for CleanPolicy {
    fn default() -> Self {
        Self {
            allow_passwords: false,
            allow_bookmarks: false,
            allow_system_actions: false,
            secure_delete_passes: crate::DEFAULT_SECURE_DELETE_PASSES,
            vacuum: false,
            check_running_browsers: true,
            running_browsers_override: None,
        }
    }
}

impl CleanPolicy {
    pub fn with_running_browsers(mut self, browsers: HashSet<BrowserKind>) -> Self {
        self.running_browsers_override = Some(browsers);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyBackupEntry {
    pub item_id: String,
    pub original_path: PathBuf,
    pub backup_path: PathBuf,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyBackupManifest {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub module: String,
    pub entries: Vec<PrivacyBackupEntry>,
}

/// Executes privacy [`ProblemItem`]s.
pub struct PrivacyCleaner;

impl PrivacyCleaner {
    /// Clean with the default policy: no passwords, no bookmarks, no secure
    /// overwrite, no system actions.
    pub fn clean(items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        Self::clean_with_policy(items, ctx, &CleanPolicy::default())
    }

    pub fn clean_with_policy(
        items: &[ProblemItem],
        ctx: &FixContext,
        policy: &CleanPolicy,
    ) -> Result<FixResult> {
        let started = Instant::now();
        let mut result = FixResult::new(ModuleId::PrivacySweep);
        let mut backup_id: Option<String> = None;
        let mut backup_entries: Vec<PrivacyBackupEntry> = Vec::new();
        let mut running_cache: Option<HashSet<BrowserKind>> = None;

        for item in items {
            if !ctx.is_selected(item) {
                continue;
            }
            if ctx.config.is_ignored(&item.id) {
                continue;
            }

            let method = clean_method(item);
            if method == CleanMethod::ReportOnly {
                continue;
            }

            if let Some(kind) = sensitive_kind(item) {
                let explicit = explicitly_selected(&item.id, ctx);
                let allowed = match kind {
                    SensitiveKind::Password => policy.allow_passwords,
                    SensitiveKind::Bookmark => policy.allow_bookmarks,
                };
                if !explicit || !allowed {
                    result.errors.push(format!(
                        "refused sensitive item {} ({})",
                        item.id,
                        match kind {
                            SensitiveKind::Password => "password",
                            SensitiveKind::Bookmark => "bookmark",
                        }
                    ));
                    continue;
                }
            }

            if let Some(browser) = item_browser_kind(item) {
                if item_requires_browser_closed(item, &method) {
                    let is_simulated = item
                        .metadata
                        .get("simulated")
                        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                        || !ctx.paths.is_native();
                    let locked = if let Some(override_set) = &policy.running_browsers_override {
                        override_set.contains(&browser)
                    } else if policy.check_running_browsers && !is_simulated {
                        running_cache
                            .get_or_insert_with(crate::browser::running_browsers)
                            .contains(&browser)
                    } else {
                        false
                    };
                    if locked {
                        result.errors.push(format!(
                            "skipped {}: {} is currently running; close it before cleaning",
                            item.id,
                            browser.display_name()
                        ));
                        continue;
                    }
                }
            }

            let units = item.weight.max(1);
            if ctx.dry_run {
                result.fixed += units;
                result.fixed_items.push(item.id.clone());
                result.bytes_freed = result.bytes_freed.saturating_add(item.size);
                continue;
            }

            let outcome = (|| -> Result<u64> {
                // Filesystem traces are copied before modification. Registry
                // MRU items have no file path; their keys are only touched
                // through the validated `reg delete` helper.
                if ctx.backup && item.path.is_some() {
                    let id = backup_id.get_or_insert_with(new_backup_id).clone();
                    let entry = backup_item(item, ctx, &id)?;
                    backup_entries.push(entry);
                }
                clean_one(item, &method, ctx, policy)
            })();

            match outcome {
                Ok(bytes) => {
                    result.fixed += units;
                    result.fixed_items.push(item.id.clone());
                    result.bytes_freed = result.bytes_freed.saturating_add(bytes);
                }
                Err(error) => {
                    result.failed += 1;
                    result.errors.push(format!("{}: {error}", item.id));
                }
            }
        }

        if let Some(id) = &backup_id {
            result.backup_id = Some(id.clone());
            let manifest = PrivacyBackupManifest {
                id: id.clone(),
                created_at: Utc::now(),
                module: ModuleId::PrivacySweep.key().to_string(),
                entries: backup_entries,
            };
            let root = ctx.backup_dir.join(BACKUP_SUBDIR).join(id);
            if let Err(error) = write_manifest(&root, &manifest) {
                result.errors.push(format!("backup manifest: {error}"));
            }
        }

        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }
}

fn write_manifest(root: &Path, manifest: &PrivacyBackupManifest) -> Result<()> {
    std::fs::create_dir_all(root).map_err(|e| AscError::io(root, e))?;
    let path = root.join("manifest.json");
    let bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|e| AscError::Other(format!("backup manifest: {e}")))?;
    std::fs::write(&path, bytes).map_err(|e| AscError::io(&path, e))
}

fn new_backup_id() -> String {
    let now = Utc::now();
    let stamp = now
        .timestamp_nanos_opt()
        .unwrap_or_else(|| now.timestamp_micros());
    format!("privacy-{stamp}")
}

fn explicitly_selected(id: &str, ctx: &FixContext) -> bool {
    ctx.selected
        .as_ref()
        .is_some_and(|ids| ids.iter().any(|selected| selected == id))
}

fn item_browser_kind(item: &ProblemItem) -> Option<BrowserKind> {
    item.metadata
        .get("browser_key")
        .or_else(|| item.metadata.get("browser"))
        .and_then(|value| BrowserKind::from_key(value))
}

fn item_requires_browser_closed(item: &ProblemItem, method: &CleanMethod) -> bool {
    if let Some(raw) = item.metadata.get("requires_browser_closed") {
        return raw == "1" || raw.eq_ignore_ascii_case("true");
    }
    matches!(method, CleanMethod::Sqlite)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SensitiveKind {
    Password,
    Bookmark,
}

fn sensitive_kind(item: &ProblemItem) -> Option<SensitiveKind> {
    match item.metadata.get("sensitive").map(String::as_str) {
        Some("password") => Some(SensitiveKind::Password),
        Some("bookmark") => Some(SensitiveKind::Bookmark),
        _ => match item.metadata.get("trace_kind").map(String::as_str) {
            Some("password_store") => Some(SensitiveKind::Password),
            Some("bookmarks") => Some(SensitiveKind::Bookmark),
            _ => None,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanMethod {
    Sqlite,
    File,
    Directory,
    RecentFiles,
    GlobFiles,
    Registry,
    System,
    ReportOnly,
    Unknown,
}

fn clean_method(item: &ProblemItem) -> CleanMethod {
    let report_only = item
        .metadata
        .get("report_only")
        .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
    if report_only || !item.fixable {
        return CleanMethod::ReportOnly;
    }
    if let Some(raw) = item.metadata.get("clean_method").map(String::as_str) {
        return match raw {
            "sqlite" | "sqlite_delete" => CleanMethod::Sqlite,
            "file" => CleanMethod::File,
            "directory" | "dir" => CleanMethod::Directory,
            "recent_files" => CleanMethod::RecentFiles,
            "glob_files" => CleanMethod::GlobFiles,
            "registry" | "registry_delete" => CleanMethod::Registry,
            "system" => CleanMethod::System,
            "report_only" => CleanMethod::ReportOnly,
            _ => CleanMethod::Unknown,
        };
    }
    match &item.action {
        FixAction::DeleteFile => CleanMethod::File,
        FixAction::DeleteDirectory => CleanMethod::Directory,
        FixAction::Noop => CleanMethod::ReportOnly,
        FixAction::Custom { handler } => match handler.as_str() {
            "privacy.sqlite_delete" => CleanMethod::Sqlite,
            "privacy.directory" => CleanMethod::Directory,
            "privacy.recent_files" => CleanMethod::RecentFiles,
            "privacy.glob_files" => CleanMethod::GlobFiles,
            "privacy.registry_delete" => CleanMethod::Registry,
            "privacy.dns_flush" | "privacy.clipboard_clear" => CleanMethod::System,
            _ => CleanMethod::Unknown,
        },
        _ => CleanMethod::Unknown,
    }
}

fn clean_one(
    item: &ProblemItem,
    method: &CleanMethod,
    ctx: &FixContext,
    policy: &CleanPolicy,
) -> Result<u64> {
    match method {
        CleanMethod::Sqlite => clean_sqlite_item(item, ctx, policy),
        CleanMethod::File | CleanMethod::Directory => {
            let path = require_path(item)?;
            guard_path(&path, ctx)?;
            if !path.exists() {
                return Err(AscError::NotFound(path.display().to_string()));
            }
            delete_path(&path, policy.secure_delete_passes)
        }
        CleanMethod::RecentFiles => {
            let path = require_path(item)?;
            guard_path(&path, ctx)?;
            clean_recent_files(item, &path, policy)
        }
        CleanMethod::GlobFiles => {
            let path = require_path(item)?;
            guard_path(&path, ctx)?;
            clean_glob_files(item, &path, policy)
        }
        CleanMethod::Registry => {
            let key = item
                .metadata
                .get("registry_key")
                .ok_or_else(|| AscError::InvalidData("missing registry_key".into()))?;
            let report = crate::system::delete_registry_key(key)?;
            if report.performed || report.simulated {
                Ok(0)
            } else {
                Err(AscError::Fix(report.message))
            }
        }
        CleanMethod::System => {
            if !policy.allow_system_actions {
                return Err(AscError::Fix(
                    "system action requires allow_system_actions".into(),
                ));
            }
            let action = item
                .metadata
                .get("system_action")
                .map(String::as_str)
                .unwrap_or_default();
            let report = match action {
                "dns_flush" => crate::system::flush_dns_cache()?,
                "clipboard_clear" => crate::system::clear_clipboard()?,
                other => {
                    return Err(AscError::InvalidData(format!(
                        "unknown system action: {other}"
                    )))
                }
            };
            if report.performed || report.simulated {
                Ok(0)
            } else {
                Err(AscError::Fix(report.message))
            }
        }
        CleanMethod::ReportOnly => Ok(0),
        CleanMethod::Unknown => Err(AscError::Unsupported(format!(
            "unsupported privacy clean method for {}",
            item.id
        ))),
    }
}

fn require_path(item: &ProblemItem) -> Result<PathBuf> {
    item.path
        .clone()
        .ok_or_else(|| AscError::InvalidData(format!("item {} has no path", item.id)))
}

/// Refuse empty/relative paths, `..` traversal, symlinks/reparse points,
/// `reference/`, critical OS directories, and application/profile roots.
fn guard_path(path: &Path, ctx: &FixContext) -> Result<()> {
    if path.as_os_str().is_empty() || !path.is_absolute() || path.parent().is_none() {
        return Err(AscError::Permission(format!(
            "refusing to modify unsafe path {}",
            path.display()
        )));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(AscError::Permission(format!(
            "refusing path containing '..': {}",
            path.display()
        )));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            return Err(AscError::Permission(format!(
                "refusing to modify symlink/reparse point {}",
                path.display()
            )));
        }
    }
    let resolved = canonicalize_with_tail(path);
    for candidate in [path, resolved.as_path()] {
        if contains_reference_component(candidate) {
            return Err(AscError::Permission(format!(
                "refusing to modify read-only reference path {}",
                path.display()
            )));
        }
        if is_critical_os_path(candidate) {
            return Err(AscError::Permission(format!(
                "refusing to modify critical OS path {}",
                path.display()
            )));
        }
    }
    for protected_root in [
        &ctx.paths.user_profile,
        &ctx.paths.install_dir,
        &ctx.paths.data_dir,
        &ctx.paths.local_low_dir,
        &ctx.backup_dir,
    ] {
        let protected_resolved = canonicalize_with_tail(protected_root);
        if path == protected_root
            || resolved == protected_resolved
            || (protected_root == &ctx.paths.install_dir
                && (path.starts_with(protected_root) || resolved.starts_with(&protected_resolved)))
            || (protected_root == &ctx.backup_dir
                && (path.starts_with(protected_root) || resolved.starts_with(&protected_resolved)))
        {
            return Err(AscError::Permission(format!(
                "refusing to modify protected application/profile path {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn canonicalize_with_tail(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut current = path;
    loop {
        if let Ok(canonical) = std::fs::canonicalize(current) {
            let mut out = canonical;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        let Some(name) = current.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name.to_os_string());
        match current.parent() {
            Some(parent) => current = parent,
            None => return path.to_path_buf(),
        }
    }
}

fn contains_reference_component(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|part| part.eq_ignore_ascii_case("reference"))
    })
}

fn is_critical_os_path(path: &Path) -> bool {
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if normalized.is_empty() || normalized == "/" {
        return true;
    }
    let bytes = normalized.as_bytes();
    if normalized.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    if normalized.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &normalized[2..];
        if rest == "/windows"
            || rest.starts_with("/windows/")
            || rest == "/program files"
            || rest.starts_with("/program files/")
            || rest == "/program files (x86)"
            || rest.starts_with("/program files (x86)/")
            || rest == "/programdata"
            || rest == "/users"
            || rest == "/system volume information"
            || rest.starts_with("/system volume information/")
        {
            return true;
        }
    }
    const CRITICAL_SUBTREES: &[&str] = &[
        "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys",
        "/system",
    ];
    if CRITICAL_SUBTREES
        .iter()
        .any(|root| normalized == *root || normalized.starts_with(&format!("{root}/")))
    {
        return true;
    }
    const CRITICAL_EXACT: &[&str] = &[
        "/var",
        "/home",
        "/root",
        "/tmp",
        "/opt",
        "/library",
        "/applications",
        "/users",
    ];
    CRITICAL_EXACT.contains(&normalized.as_str())
}

fn delete_path(path: &Path, passes: u32) -> Result<u64> {
    if passes > 0 {
        return secure_delete(path, passes);
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| AscError::io(path, e))?;
    let size = util::path_size(path);
    if meta.is_dir() {
        std::fs::remove_dir_all(path).map_err(|e| AscError::io(path, e))?;
    } else {
        std::fs::remove_file(path).map_err(|e| AscError::io(path, e))?;
    }
    Ok(size)
}

fn clean_sqlite_item(item: &ProblemItem, ctx: &FixContext, policy: &CleanPolicy) -> Result<u64> {
    let path = require_path(item)?;
    guard_path(&path, ctx)?;
    let raw = item
        .metadata
        .get("sqlite_spec")
        .ok_or_else(|| AscError::InvalidData(format!("item {} has no sqlite_spec", item.id)))?;
    let mut spec: SqliteCleanSpec = serde_json::from_str(raw)
        .map_err(|e| AscError::InvalidData(format!("sqlite spec: {e}")))?;
    if policy.vacuum {
        spec.vacuum = true;
    }
    clean_sqlite_specs(&path, &spec)?;
    Ok(item.size)
}

fn clean_recent_files(item: &ProblemItem, path: &Path, policy: &CleanPolicy) -> Result<u64> {
    let preserve: HashSet<String> = item
        .metadata
        .get("preserve_subdirs")
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    let entries = std::fs::read_dir(path).map_err(|e| AscError::io(path, e))?;
    let mut bytes = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if preserve.contains(&name) {
            continue;
        }
        let entry_path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            // Only the documented jump-list directories are skipped; other
            // directories in Recent belong to shell providers and are left.
            continue;
        }
        bytes += delete_path(&entry_path, policy.secure_delete_passes)?;
    }
    Ok(bytes)
}

fn clean_glob_files(item: &ProblemItem, path: &Path, policy: &CleanPolicy) -> Result<u64> {
    let prefix = item
        .metadata
        .get("file_prefix")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let suffix = item
        .metadata
        .get("file_suffix")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if prefix.is_empty() && suffix.is_empty() {
        return Err(AscError::InvalidData(
            "glob_files needs a file_prefix or file_suffix".into(),
        ));
    }
    let entries = std::fs::read_dir(path).map_err(|e| AscError::io(path, e))?;
    let mut bytes = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.starts_with(&prefix) || !name.ends_with(&suffix) {
            continue;
        }
        let entry_path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        bytes += delete_path(&entry_path, policy.secure_delete_passes)?;
    }
    Ok(bytes)
}

fn backup_item(
    item: &ProblemItem,
    ctx: &FixContext,
    backup_id: &str,
) -> Result<PrivacyBackupEntry> {
    let path = require_path(item)?;
    guard_path(&path, ctx)?;
    if !path.exists() {
        return Err(AscError::NotFound(path.display().to_string()));
    }
    let root = ctx.backup_dir.join(BACKUP_SUBDIR).join(backup_id);
    let item_dir = root.join(&item.id);
    let destination = item_dir.join(util::path_name(&path));
    let bytes = util::copy_tree(&path, &destination).map_err(|e| AscError::io(&destination, e))?;

    if path.is_file() {
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = append_suffix(&path, suffix);
            if sidecar.is_file() {
                let sidecar_destination = append_suffix(&destination, suffix);
                util::copy_tree(&sidecar, &sidecar_destination)
                    .map_err(|e| AscError::io(&sidecar_destination, e))?;
            }
        }
    }

    Ok(PrivacyBackupEntry {
        item_id: item.id.clone(),
        original_path: path,
        backup_path: destination,
        bytes,
    })
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, AppPaths, Edition};
    use std::path::Path;

    fn paths(root: &Path) -> AppPaths {
        let mut paths = AppPaths::discover();
        paths.install_dir = root.join("install");
        paths.user_profile = root.join("home");
        paths
    }

    fn ctx(root: &Path) -> FixContext {
        FixContext::new(paths(root), AppConfig::default(), Edition::Free)
    }

    fn write(path: &Path, data: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, data).unwrap();
    }

    fn file_item(path: &Path) -> ProblemItem {
        let mut item = ProblemItem::new(ModuleId::PrivacySweep, "Session file")
            .with_path(path)
            .with_size(std::fs::metadata(path).map(|m| m.len()).unwrap_or(0))
            .with_action(FixAction::DeleteFile);
        item.metadata.insert("clean_method".into(), "file".into());
        item.ensure_id();
        item
    }

    #[cfg(feature = "sqlite")]
    fn sqlite_item(path: &Path, spec: SqliteCleanSpec) -> ProblemItem {
        let mut item = ProblemItem::new(ModuleId::PrivacySweep, "History")
            .with_path(path)
            .with_size(std::fs::metadata(path).map(|m| m.len()).unwrap_or(0))
            .with_action(FixAction::Custom {
                handler: "privacy.sqlite_delete".into(),
            });
        item.metadata.insert("clean_method".into(), "sqlite".into());
        item.metadata
            .insert("sqlite_spec".into(), serde_json::to_string(&spec).unwrap());
        item.ensure_id();
        item
    }

    #[test]
    fn dry_run_reports_without_changing_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("session/Last Session");
        write(&file, b"tabs");
        let item = file_item(&file);
        let mut context = ctx(dir.path());
        context.dry_run = true;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 1);
        assert_eq!(result.bytes_freed, 4);
        assert!(file.exists());
        assert!(result.backup_id.is_none());
    }

    #[test]
    fn backup_is_written_before_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profile/Current Session");
        write(&file, b"session payload");
        let item = file_item(&file);
        let mut context = ctx(dir.path());
        context.backup = true;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 1);
        assert!(!file.exists());

        let backup_id = result.backup_id.unwrap();
        let root = context.backup_dir.join(BACKUP_SUBDIR).join(&backup_id);
        let manifest = std::fs::read(root.join("manifest.json")).unwrap();
        let manifest: PrivacyBackupManifest = serde_json::from_slice(&manifest).unwrap();
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(
            std::fs::read(&manifest.entries[0].backup_path).unwrap(),
            b"session payload"
        );
    }

    #[test]
    fn selected_ids_limit_the_clean() {
        let dir = tempfile::tempdir().unwrap();
        let one = dir.path().join("one");
        let two = dir.path().join("two");
        write(&one, b"1");
        write(&two, b"2");
        let one_item = file_item(&one);
        let two_item = file_item(&two);
        let mut context = ctx(dir.path());
        context.backup = false;
        context.selected = Some(vec![one_item.id.clone()]);
        let result = PrivacyCleaner::clean(&[one_item, two_item], &context).unwrap();
        assert_eq!(result.fixed, 1);
        assert!(!one.exists());
        assert!(two.exists());
    }

    #[test]
    fn ignore_list_blocks_cleaning() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("keep");
        write(&file, b"keep");
        let item = file_item(&file);
        let mut context = ctx(dir.path());
        context.config.ignored_ids.push(item.id.clone());
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 0);
        assert!(file.exists());
    }

    #[test]
    fn session_directory_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("profile/Sessions");
        write(&sessions.join("Session_133"), b"one");
        write(&sessions.join("Session_134"), b"two");
        let mut item = ProblemItem::new(ModuleId::PrivacySweep, "Sessions")
            .with_path(&sessions)
            .with_size(6)
            .with_action(FixAction::DeleteDirectory);
        item.metadata
            .insert("clean_method".into(), "directory".into());
        item.ensure_id();
        let mut context = ctx(dir.path());
        context.backup = false;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 1);
        assert!(!sessions.exists());
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_history_is_deleted_row_wise_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("profile/History");
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);
             CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER);
             CREATE TABLE downloads (id INTEGER PRIMARY KEY);
             INSERT INTO urls (url) VALUES ('https://example.com');
             INSERT INTO visits (url) VALUES (1);
             INSERT INTO downloads DEFAULT VALUES;",
        )
        .unwrap();
        drop(conn);

        let item = sqlite_item(&db, crate::traces::chromium_history_spec());
        let mut context = ctx(dir.path());
        context.backup = true;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 1);
        assert!(db.is_file());

        let conn = rusqlite::Connection::open(&db).unwrap();
        let urls: i64 = conn
            .query_row("SELECT COUNT(*) FROM urls", [], |r| r.get(0))
            .unwrap();
        let downloads: i64 = conn
            .query_row("SELECT COUNT(*) FROM downloads", [], |r| r.get(0))
            .unwrap();
        assert_eq!((urls, downloads), (0, 1));

        // The database was backed up before the row deletion.
        let backup_id = result.backup_id.unwrap();
        let backup = context
            .backup_dir
            .join(BACKUP_SUBDIR)
            .join(backup_id)
            .join(&result.fixed_items[0])
            .join("History");
        assert!(backup.is_file());
        let backup_conn = rusqlite::Connection::open(&backup).unwrap();
        let urls: i64 = backup_conn
            .query_row("SELECT COUNT(*) FROM urls", [], |r| r.get(0))
            .unwrap();
        assert_eq!(urls, 1);
    }

    #[test]
    fn password_store_refused_without_policy_and_explicit_selection() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profile/Login Data");
        write(&file, b"passwords");
        let mut item = file_item(&file);
        item.metadata.insert("sensitive".into(), "password".into());
        item.metadata
            .insert("trace_kind".into(), "password_store".into());
        let mut context = ctx(dir.path());
        context.backup = false;

        // Even explicitly selected, the default policy refuses passwords.
        context.selected = Some(vec![item.id.clone()]);
        let result = PrivacyCleaner::clean(std::slice::from_ref(&item), &context).unwrap();
        assert_eq!(result.fixed, 0);
        assert!(file.exists());
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("refused sensitive")));

        // Explicit selection plus policy allows the targeted delete.
        let policy = CleanPolicy {
            allow_passwords: true,
            ..CleanPolicy::default()
        };
        let result =
            PrivacyCleaner::clean_with_policy(std::slice::from_ref(&item), &context, &policy)
                .unwrap();
        assert_eq!(result.fixed, 1);
        assert!(!file.exists());
    }

    #[test]
    fn bookmarks_need_explicit_selection_even_when_policy_allows() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profile/Bookmarks");
        write(&file, b"{}");
        let mut item = file_item(&file);
        item.metadata.insert("sensitive".into(), "bookmark".into());
        let policy = CleanPolicy {
            allow_bookmarks: true,
            ..CleanPolicy::default()
        };

        let mut context = ctx(dir.path());
        context.backup = false;
        let result =
            PrivacyCleaner::clean_with_policy(std::slice::from_ref(&item), &context, &policy)
                .unwrap();
        assert_eq!(result.fixed, 0);
        assert!(file.exists());

        context.selected = Some(vec![item.id.clone()]);
        let result =
            PrivacyCleaner::clean_with_policy(std::slice::from_ref(&item), &context, &policy)
                .unwrap();
        assert_eq!(result.fixed, 1);
        assert!(!file.exists());
    }

    #[test]
    fn report_only_items_are_not_touched() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profile/History");
        write(&file, b"x");
        let mut item = file_item(&file);
        item.fixable = false;
        item.action = FixAction::Noop;
        item.metadata.insert("report_only".into(), "1".into());
        let mut context = ctx(dir.path());
        context.backup = false;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 0);
        assert!(file.exists());
    }

    #[test]
    fn recent_documents_preserve_jump_lists() {
        let dir = tempfile::tempdir().unwrap();
        let recent = dir.path().join("Recent");
        write(&recent.join("doc.lnk"), b"lnk");
        write(&recent.join("AutomaticDestinations/app.bin"), b"jump");
        let mut item = ProblemItem::new(ModuleId::PrivacySweep, "Recent Documents")
            .with_path(&recent)
            .with_size(3)
            .with_action(FixAction::Custom {
                handler: "privacy.recent_files".into(),
            });
        item.metadata
            .insert("clean_method".into(), "recent_files".into());
        item.metadata.insert(
            "preserve_subdirs".into(),
            "AutomaticDestinations,CustomDestinations".into(),
        );
        item.ensure_id();
        let mut context = ctx(dir.path());
        context.backup = false;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 1);
        assert!(!recent.join("doc.lnk").exists());
        assert!(recent.join("AutomaticDestinations/app.bin").exists());
    }

    #[test]
    fn glob_files_delete_only_matching_thumbnail_cache_files() {
        let dir = tempfile::tempdir().unwrap();
        let explorer = dir.path().join("Explorer");
        write(&explorer.join("thumbcache_96.db"), b"one");
        write(&explorer.join("thumbcache_256.db"), b"two");
        write(&explorer.join("iconcache_96.db"), b"keep");
        write(&explorer.join("notes.txt"), b"keep");
        let mut item = ProblemItem::new(ModuleId::PrivacySweep, "Thumbnail Cache")
            .with_path(&explorer)
            .with_size(6)
            .with_action(FixAction::Custom {
                handler: "privacy.glob_files".into(),
            });
        item.metadata
            .insert("clean_method".into(), "glob_files".into());
        item.metadata
            .insert("file_prefix".into(), "thumbcache_".into());
        item.metadata.insert("file_suffix".into(), ".db".into());
        item.ensure_id();
        let mut context = ctx(dir.path());
        context.backup = false;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 1);
        assert!(!explorer.join("thumbcache_96.db").exists());
        assert!(!explorer.join("thumbcache_256.db").exists());
        assert!(explorer.join("iconcache_96.db").exists());
        assert!(explorer.join("notes.txt").exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn registry_items_need_no_filesystem_backup() {
        let dir = tempfile::tempdir().unwrap();
        let mut item = ProblemItem::new(ModuleId::PrivacySweep, "Run dialog history (RunMRU)")
            .with_action(FixAction::Custom {
                handler: "privacy.registry_delete".into(),
            });
        item.metadata
            .insert("clean_method".into(), "registry_delete".into());
        item.metadata.insert(
            "registry_key".into(),
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU".into(),
        );
        item.ensure_id();
        let mut context = ctx(dir.path());
        context.backup = true;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.fixed, 1);
        assert!(result.backup_id.is_none());
        assert!(result.errors.is_empty());
    }

    #[test]
    fn unrecognised_clean_method_fails_gracefully() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x");
        write(&file, b"x");
        let mut item = ProblemItem::new(ModuleId::PrivacySweep, "Unknown").with_path(&file);
        item.metadata
            .insert("clean_method".into(), "nonsense".into());
        item.ensure_id();
        let mut context = ctx(dir.path());
        context.backup = false;
        let result = PrivacyCleaner::clean(&[item], &context).unwrap();
        assert_eq!(result.failed, 1);
        assert!(file.exists());
    }

    #[test]
    fn running_browser_lock_skips_clean_and_closed_browser_cleans_with_backup() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("profile/Current Session");
        write(&file, b"live session");
        let mut item = file_item(&file);
        item.metadata.insert("browser_key".into(), "GC".into());
        item.metadata
            .insert("requires_browser_closed".into(), "1".into());

        let mut context = ctx(dir.path());
        context.backup = true;

        // While Chrome is running, both dry-run and live clean refuse to touch the file.
        let mut locked_browsers = HashSet::new();
        locked_browsers.insert(BrowserKind::Chrome);
        let locked_policy = CleanPolicy::default().with_running_browsers(locked_browsers);
        let mut dry_ctx = context.clone();
        dry_ctx.dry_run = true;
        let dry_skipped = PrivacyCleaner::clean_with_policy(
            std::slice::from_ref(&item),
            &dry_ctx,
            &locked_policy,
        )
        .unwrap();
        assert_eq!(dry_skipped.fixed, 0);
        assert!(dry_skipped
            .errors
            .iter()
            .any(|msg| msg.contains("Google Chrome is currently running")));

        let skipped = PrivacyCleaner::clean_with_policy(
            std::slice::from_ref(&item),
            &context,
            &locked_policy,
        )
        .unwrap();
        assert_eq!(skipped.fixed, 0);
        assert!(file.exists());
        assert!(skipped
            .errors
            .iter()
            .any(|msg| msg.contains("Google Chrome is currently running")));

        // Once closed, the cleaner backs up and cleans the item.
        let unlocked_policy = CleanPolicy::default().with_running_browsers(HashSet::new());
        let cleaned =
            PrivacyCleaner::clean_with_policy(&[item], &context, &unlocked_policy).unwrap();
        assert_eq!(cleaned.fixed, 1);
        assert!(!file.exists());
        assert!(cleaned.backup_id.is_some());
    }

    #[test]
    fn guard_path_rejects_traversal_symlinks_reference_and_os_directories() {
        let dir = tempfile::tempdir().unwrap();
        let context = ctx(dir.path());

        assert!(guard_path(Path::new("/etc/passwd"), &context).is_err());
        assert!(guard_path(Path::new("/usr/bin/env"), &context).is_err());
        assert!(guard_path(Path::new("/bin/sh"), &context).is_err());
        assert!(guard_path(Path::new(r"C:\Windows\System32\cmd.exe"), &context).is_err());
        assert!(guard_path(&dir.path().join("profile/../escape"), &context).is_err());
        assert!(guard_path(&dir.path().join("reference/asc/file.db"), &context).is_err());
        assert!(guard_path(&context.paths.install_dir.join("res.json"), &context).is_err());

        #[cfg(unix)]
        {
            let real_file = dir.path().join("real.txt");
            write(&real_file, b"keep");
            let link = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&real_file, &link).unwrap();
            assert!(guard_path(&link, &context).is_err());
        }
    }
}
