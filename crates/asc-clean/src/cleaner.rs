//! Fixer and backup/restore support for the junk-file module.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Instant, SystemTime};

use asc_core::model::{FixAction, FixContext, FixResult, ModuleId, ProblemItem};
use asc_core::util::{hash_file, sanitize_file_name};
use asc_core::{AscError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::category::JunkCategory;
use crate::recycle;
use crate::rules::{self, JunkRule, JunkRuleKind};
use crate::scanner::{
    canonical_or_normalized, contains_excluded_entry, dir_size, modified_age, normalize,
    old_enough, ProtectedPaths,
};

/// One backed-up file or directory recorded in `manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupItem {
    /// `ProblemItem::id` the backup was created for.
    pub id: String,
    pub original_path: PathBuf,
    /// Path relative to `<backup>/<id>/mirror`.
    pub stored_path: Option<PathBuf>,
    pub kind: BackupKind,
    pub size: u64,
    pub sha256: Option<String>,
    pub category: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    File,
    Directory,
    RecycleBin,
}

/// `Backup\<timestamp-id>\manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub items: Vec<BackupItem>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub backup_id: String,
    pub restored: u64,
    pub failed: u64,
    pub bytes_restored: u64,
    pub errors: Vec<String>,
}

/// Deletes junk items, optionally mirroring them into a backup first.
pub struct Cleaner;

impl Cleaner {
    /// Apply `items` using the usual `FixContext` flags.
    ///
    /// - `dry_run` reports what would be removed without touching the disk.
    /// - `backup` copies files/directories below
    ///   `<backup_dir>/<timestamp-id>/mirror` and writes `manifest.json`.
    /// - paths outside the configured junk roots, inside the installation
    ///   directory or inside `reference/` are refused.
    pub fn clean(items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let started = Instant::now();
        let mut result = FixResult::new(ModuleId::JunkFilesClean);
        let mut session: Option<BackupSession> = None;
        let mut emptied_all = false;
        let guard = DeleteGuard::new(ctx);

        for item in items {
            if !ctx.is_selected(item) || ctx.config.is_ignored(&item.id) {
                continue;
            }
            // A category-level Ignore.ini entry suppresses every item even if
            // the caller hands the cleaner a stale scan result.
            let ignored_category = item_category(item)
                .map(|category| ctx.config.is_ignored(&category.ignore_id()))
                .unwrap_or(false);
            if ignored_category {
                continue;
            }
            match &item.action {
                FixAction::DeleteFile | FixAction::DeleteDirectory => {
                    let recursive = matches!(item.action, FixAction::DeleteDirectory);
                    let Some(path) = item.path.as_deref() else {
                        fail(&mut result, item, "item has no path");
                        continue;
                    };
                    let explicitly_selected = ctx
                        .selected
                        .as_ref()
                        .is_some_and(|ids| ids.iter().any(|id| id == &item.id));
                    if let Err(err) = guard.validate(path, recursive, explicitly_selected) {
                        fail(&mut result, item, &err.to_string());
                        continue;
                    }
                    let size = if recursive {
                        dir_size(path, 200_000)
                    } else {
                        fs::symlink_metadata(path)
                            .map(|meta| meta.len())
                            .unwrap_or(item.size)
                    };

                    if ctx.dry_run {
                        succeeded(&mut result, item, size);
                        continue;
                    }

                    if ctx.backup {
                        let target = if recursive {
                            BackupKind::Directory
                        } else {
                            BackupKind::File
                        };
                        if session.is_none() {
                            session = Some(BackupSession::new(&ctx.backup_dir));
                        }
                        let current = session.as_mut().expect("backup session");
                        if let Err(err) = current.backup_path(item, path, target) {
                            fail(&mut result, item, &format!("backup failed: {err}"));
                            continue;
                        }
                    }

                    match remove_path(path, recursive) {
                        Ok(freed) => succeeded(&mut result, item, freed),
                        Err(err) => fail(
                            &mut result,
                            item,
                            &format!("delete {} failed: {err}", path.display()),
                        ),
                    }
                }
                FixAction::EmptyRecycleBin => {
                    if ctx.dry_run {
                        succeeded(&mut result, item, item.size);
                        continue;
                    }
                    let outcome = if emptied_all {
                        Ok(0)
                    } else if let Some(root) = item.path.as_deref() {
                        recycle::empty_root_for(&ctx.paths, root)
                    } else {
                        emptied_all = true;
                        recycle::empty(&ctx.paths)
                    };
                    match outcome {
                        Ok(freed) => succeeded(&mut result, item, freed),
                        Err(err) => fail(
                            &mut result,
                            item,
                            &format!("empty recycle bin failed: {err}"),
                        ),
                    }
                }
                FixAction::Noop => {}
                other => fail(
                    &mut result,
                    item,
                    &format!("unsupported junk action {other:?}"),
                ),
            }
        }

        if let Some(session) = session {
            match session.finish() {
                Ok(id) => result.backup_id = Some(id),
                Err(err) => result
                    .errors
                    .push(format!("failed to finalize backup manifest: {err}")),
            }
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }

    /// Restore one backup created by [`Cleaner::clean`].
    pub fn restore(backup_dir: &Path, backup_id: &str) -> Result<RestoreReport> {
        let manifest = Self::manifest(backup_dir, backup_id)?;
        validate_backup_id(&manifest.id)?;
        let backup_root = backup_dir.join(&manifest.id).join("mirror");
        let protected = ProtectedPaths::restore(backup_dir);
        let mut report = RestoreReport {
            backup_id: manifest.id.clone(),
            restored: 0,
            failed: 0,
            bytes_restored: 0,
            errors: Vec::new(),
        };

        for item in &manifest.items {
            let Some(stored_path) = item.stored_path.as_deref() else {
                if item.kind == BackupKind::RecycleBin {
                    continue;
                }
                report.failed += 1;
                report.errors.push(format!(
                    "{}: manifest has no stored path",
                    item.original_path.display()
                ));
                continue;
            };
            if !is_safe_relative(stored_path) {
                report.failed += 1;
                report.errors.push(format!(
                    "{}: refusing unsafe stored path {}",
                    item.original_path.display(),
                    stored_path.display()
                ));
                continue;
            }
            let source = backup_root.join(stored_path);
            let target = match validate_restore_target(&item.original_path, &protected) {
                Ok(target) => target,
                Err(err) => {
                    report.failed += 1;
                    report
                        .errors
                        .push(format!("{}: {err}", item.original_path.display()));
                    continue;
                }
            };

            let restored = match item.kind {
                BackupKind::File => restore_file(&source, &target, item.sha256.as_deref()),
                BackupKind::Directory => restore_tree(&source, &target),
                BackupKind::RecycleBin => continue,
            };
            match restored {
                Ok(bytes) => {
                    report.restored += 1;
                    report.bytes_restored = report.bytes_restored.saturating_add(bytes);
                }
                Err(err) => {
                    report.failed += 1;
                    report
                        .errors
                        .push(format!("{}: {err}", item.original_path.display()));
                }
            }
        }
        Ok(report)
    }

    /// Read every valid `manifest.json` below `backup_dir`, newest first.
    pub fn list_backups(backup_dir: &Path) -> Result<Vec<BackupManifest>> {
        if !backup_dir.exists() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(backup_dir).map_err(|e| AscError::io(backup_dir, e))?;
        let mut backups = Vec::new();
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            let manifest_path = entry.path().join("manifest.json");
            let Ok(raw) = fs::read(&manifest_path) else {
                continue;
            };
            if let Ok(manifest) = serde_json::from_slice::<BackupManifest>(&raw) {
                backups.push(manifest);
            }
        }
        backups.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(backups)
    }

    /// Load one manifest, rejecting ids that could escape `backup_dir`.
    pub fn manifest(backup_dir: &Path, backup_id: &str) -> Result<BackupManifest> {
        validate_backup_id(backup_id)?;
        let path = backup_dir.join(backup_id).join("manifest.json");
        let raw = fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AscError::NotFound(path.display().to_string())
            } else {
                AscError::io(&path, e)
            }
        })?;
        serde_json::from_slice(&raw)
            .map_err(|e| AscError::InvalidData(format!("{}: {e}", path.display())))
    }
}

fn succeeded(result: &mut FixResult, item: &ProblemItem, freed: u64) {
    result.fixed += 1;
    result.bytes_freed = result.bytes_freed.saturating_add(freed);
    result.fixed_items.push(item.id.clone());
}

fn fail(result: &mut FixResult, item: &ProblemItem, message: &str) {
    result.failed += 1;
    result.errors.push(format!("{}: {message}", item.id));
}

pub(crate) struct BackupSession {
    id: String,
    dir: PathBuf,
    mirror: PathBuf,
    manifest: BackupManifest,
    backed: HashSet<PathBuf>,
}

impl BackupSession {
    pub(crate) fn new(backup_dir: &Path) -> Self {
        // `clean` validates that this is only called for real items. A failure
        // to create the directory is recorded on the first `backup_path` call.
        let now = Utc::now();
        let base = format!(
            "{}-{:03}",
            now.format("%Y%m%d-%H%M%S"),
            now.timestamp_subsec_millis()
        );
        let mut id = base.clone();
        let mut dir = backup_dir.join(&id);
        let mut attempt = 0u32;
        while dir.exists() && attempt < 100 {
            attempt += 1;
            id = format!("{base}-{attempt}");
            dir = backup_dir.join(&id);
        }
        let mirror = dir.join("mirror");
        let _ = fs::create_dir_all(&mirror);
        let manifest = BackupManifest {
            id: id.clone(),
            created_at: now,
            items: Vec::new(),
            total_bytes: 0,
        };
        let session = Self {
            id,
            dir,
            mirror,
            manifest,
            backed: HashSet::new(),
        };
        let _ = session.persist();
        session
    }

    fn backup_path(&mut self, item: &ProblemItem, path: &Path, kind: BackupKind) -> Result<()> {
        self.backup_entry(
            &item.id,
            path,
            kind,
            item.size,
            item.metadata.get("category").map(String::as_str),
        )
    }

    /// Back up one file for a caller outside the junk scanner (Custom Clean).
    /// Reuses the same mirror layout and `manifest.json`, so [`Cleaner::restore`]
    /// can put the file back.
    pub(crate) fn backup_file(
        &mut self,
        id: &str,
        path: &Path,
        category: Option<&str>,
    ) -> Result<()> {
        self.backup_entry(id, path, BackupKind::File, 0, category)
    }

    fn backup_entry(
        &mut self,
        id: &str,
        path: &Path,
        kind: BackupKind,
        recorded_size: u64,
        category: Option<&str>,
    ) -> Result<()> {
        let key = canonical_or_normalized(path);
        if self.backed.contains(&key) {
            return Ok(());
        }
        fs::create_dir_all(&self.mirror).map_err(|e| AscError::io(&self.mirror, e))?;
        let stored = mirror_relative(path);
        let destination = self.mirror.join(&stored);
        if destination.starts_with(path) || path.starts_with(&destination) {
            return Err(AscError::Permission(format!(
                "backup directory overlaps the item being backed up: {}",
                path.display()
            )));
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
        }

        let (size, sha256) = match kind {
            BackupKind::File => {
                fs::copy(path, &destination).map_err(|e| AscError::io(path, e))?;
                let size = fs::metadata(&destination)
                    .map(|meta| meta.len())
                    .map_err(|e| AscError::io(&destination, e))?;
                let hash = hash_file(&destination).map_err(|e| AscError::io(&destination, e))?;
                (size, Some(hash))
            }
            BackupKind::Directory => {
                let size = copy_tree(path, &destination)?;
                (size, None)
            }
            BackupKind::RecycleBin => (recorded_size, None),
        };

        self.manifest.items.push(BackupItem {
            id: id.to_string(),
            original_path: path.to_path_buf(),
            stored_path: Some(stored),
            kind,
            size,
            sha256,
            category: category.map(str::to_owned),
        });
        self.manifest.total_bytes = self.manifest.total_bytes.saturating_add(size);
        match self.persist() {
            Ok(()) => {
                // Only remember the path once its manifest entry is durable,
                // so a failed backup is retried and never silently deleted.
                self.backed.insert(key);
                Ok(())
            }
            Err(err) => {
                self.manifest.items.pop();
                self.manifest.total_bytes = self.manifest.total_bytes.saturating_sub(size);
                Err(err)
            }
        }
    }

    fn persist(&self) -> Result<()> {
        fs::create_dir_all(&self.dir).map_err(|e| AscError::io(&self.dir, e))?;
        let json = serde_json::to_vec_pretty(&self.manifest)
            .map_err(|e| AscError::InvalidData(format!("manifest serialization: {e}")))?;
        let target = self.dir.join("manifest.json");
        let temporary = self.dir.join("manifest.json.tmp");
        fs::write(&temporary, json).map_err(|e| AscError::io(&temporary, e))?;
        fs::rename(&temporary, &target).map_err(|e| AscError::io(&target, e))
    }

    pub(crate) fn finish(self) -> Result<String> {
        self.persist()?;
        Ok(self.id)
    }
}

/// Pre-computed safety checks shared by every item in one `clean` run.
struct GuardRule {
    canonical_root: PathBuf,
    rule: JunkRule,
}

impl GuardRule {
    fn from_rule(mut rule: JunkRule) -> Self {
        let canonical_root = canonical_or_normalized(&rule.root);
        rule.root = canonical_root.clone();
        Self {
            canonical_root,
            rule,
        }
    }

    fn allows(
        &self,
        canonical: &Path,
        recursive: bool,
        age: Option<std::time::Duration>,
        explicitly_selected: bool,
    ) -> bool {
        if self.rule.opt_in && !explicitly_selected {
            return false;
        }
        if !old_enough(age, self.rule.min_age) {
            return false;
        }
        match self.rule.kind {
            JunkRuleKind::SingleFile => {
                !recursive && *canonical == self.canonical_root && !self.rule.is_excluded(canonical)
            }
            JunkRuleKind::WholeRoot => {
                recursive
                    && *canonical == self.canonical_root
                    && !self.rule.is_excluded(canonical)
                    && (self.rule.exclude.is_empty()
                        || !contains_excluded_entry(&self.rule, canonical, 20_000))
            }
            JunkRuleKind::Files => {
                !recursive
                    && *canonical != self.canonical_root
                    && canonical.starts_with(&self.canonical_root)
                    && self.rule.matches_file(canonical)
            }
            JunkRuleKind::Directories => {
                recursive
                    && *canonical != self.canonical_root
                    && canonical.starts_with(&self.canonical_root)
                    && self.rule.matches_directory(canonical)
                    && !self.rule.is_excluded(canonical)
            }
            JunkRuleKind::RecycleBin => false,
        }
    }
}

struct DeleteGuard {
    protected: ProtectedPaths,
    rules: Vec<GuardRule>,
    critical: Vec<PathBuf>,
}

impl DeleteGuard {
    fn new(ctx: &FixContext) -> Self {
        let rules = rules::resolved_junk_rules(&ctx.paths)
            .into_iter()
            .filter(|rule| rule.kind != JunkRuleKind::RecycleBin)
            .map(GuardRule::from_rule)
            .collect();
        let critical = critical_roots(&ctx.paths)
            .into_iter()
            .map(|root| canonical_or_normalized(&root))
            .collect();
        Self {
            protected: ProtectedPaths::fix(&ctx.paths, &ctx.backup_dir),
            rules,
            critical,
        }
    }

    fn validate(&self, path: &Path, recursive: bool, explicitly_selected: bool) -> Result<()> {
        if !path.is_absolute() {
            return Err(AscError::InvalidData(format!(
                "refusing relative junk path {}",
                path.display()
            )));
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(AscError::InvalidData(format!(
                "refusing path containing '..': {}",
                path.display()
            )));
        }
        let normalized = normalize(path);
        if normalized.parent().is_none() {
            return Err(AscError::InvalidData(format!(
                "refusing to delete filesystem root {}",
                normalized.display()
            )));
        }
        let metadata = fs::symlink_metadata(&normalized).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AscError::NotFound(normalized.display().to_string())
            } else {
                AscError::io(&normalized, e)
            }
        })?;
        if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
            return Err(AscError::InvalidData(format!(
                "refusing to delete symlink/reparse point {}",
                normalized.display()
            )));
        }
        if recursive && !metadata.is_dir() {
            return Err(AscError::InvalidData(format!(
                "expected a directory at {}",
                normalized.display()
            )));
        }
        if !recursive && !metadata.is_file() {
            return Err(AscError::InvalidData(format!(
                "expected a file at {}",
                normalized.display()
            )));
        }

        let canonical = canonical_or_normalized(&normalized);
        if self.protected.is_protected_resolved(&normalized) {
            return Err(AscError::Permission(format!(
                "refusing to delete protected path {}",
                normalized.display()
            )));
        }
        if self.protected.is_critical(&normalized) || self.protected.is_critical(&canonical) {
            return Err(AscError::Permission(format!(
                "refusing to delete ancestor of protected data: {}",
                normalized.display()
            )));
        }

        let age = modified_age(&metadata, SystemTime::now());
        // Only delete when at least one active rule permits the path under its
        // kind, patterns, exclusions, minimum age, and opt-in policy.
        let allowed = self
            .rules
            .iter()
            .any(|entry| entry.allows(&canonical, recursive, age, explicitly_selected));
        if !allowed {
            return Err(AscError::Permission(format!(
                "refusing to delete path outside junk roots/policy: {}",
                normalized.display()
            )));
        }

        for critical in &self.critical {
            if canonical == *critical || critical.starts_with(&canonical) {
                return Err(AscError::Permission(format!(
                    "refusing to delete system location {}",
                    normalized.display()
                )));
            }
        }
        Ok(())
    }
}

fn critical_roots(paths: &asc_core::AppPaths) -> Vec<PathBuf> {
    let mut roots = vec![
        paths.install_dir.clone(),
        paths.data_dir.clone(),
        paths.local_low_dir.clone(),
        paths.windows_dir.clone(),
        paths.temp_dir.clone(),
        paths.user_profile.clone(),
        paths.common_app_data.clone(),
        paths.program_files.clone(),
        paths.program_files_x86.clone(),
    ];
    if let Some(parent) = paths.windows_dir.parent() {
        roots.push(parent.to_path_buf());
    }
    roots
}

pub(crate) fn remove_path(path: &Path, recursive: bool) -> std::io::Result<u64> {
    let size = if recursive {
        dir_size(path, 200_000)
    } else {
        fs::symlink_metadata(path)?.len()
    };
    clear_readonly(path, recursive);
    if recursive {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(size)
}

#[cfg(windows)]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly(path: &Path, recursive: bool) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.permissions().readonly() {
        let mut permissions = metadata.permissions();
        permissions.set_readonly(false);
        let _ = fs::set_permissions(path, permissions);
    }
    if recursive && metadata.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                clear_readonly(&entry.path(), true);
            }
        }
    }
}

#[cfg(not(windows))]
fn clear_readonly(_path: &Path, _recursive: bool) {
    // Unix deletion is governed by the parent directory; chmod'ing junk files
    // here would only make them world-writable.
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_metadata: &fs::Metadata) -> bool {
    false
}

fn copy_tree(source: &Path, destination: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(source).map_err(|e| AscError::io(source, e))?;
    if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
        return Err(AscError::InvalidData(format!(
            "refusing to back up symlink/reparse point {}",
            source.display()
        )));
    }
    if !metadata.is_dir() {
        fs::copy(source, destination).map_err(|e| AscError::io(source, e))?;
        return Ok(metadata.len());
    }

    fs::create_dir_all(destination).map_err(|e| AscError::io(destination, e))?;
    let mut total = 0u64;
    let mut stack = vec![(source.to_path_buf(), destination.to_path_buf())];
    while let Some((src_dir, dst_dir)) = stack.pop() {
        let entries = fs::read_dir(&src_dir).map_err(|e| AscError::io(&src_dir, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| AscError::io(&src_dir, e))?;
            let src = entry.path();
            let dst = dst_dir.join(entry.file_name());
            let file_type = entry.file_type().map_err(|e| AscError::io(&src, e))?;
            if file_type.is_symlink() {
                return Err(AscError::InvalidData(format!(
                    "refusing to back up directory containing symlink {}",
                    src.display()
                )));
            }
            let meta = fs::symlink_metadata(&src).map_err(|e| AscError::io(&src, e))?;
            if is_reparse_point(&meta) {
                return Err(AscError::InvalidData(format!(
                    "refusing to back up directory containing reparse point {}",
                    src.display()
                )));
            }
            if file_type.is_dir() {
                fs::create_dir_all(&dst).map_err(|e| AscError::io(&dst, e))?;
                stack.push((src, dst));
            } else if file_type.is_file() {
                fs::copy(&src, &dst).map_err(|e| AscError::io(&src, e))?;
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

fn restore_file(source: &Path, target: &Path, expected_hash: Option<&str>) -> Result<u64> {
    let metadata = fs::symlink_metadata(source).map_err(|e| AscError::io(source, e))?;
    if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
        return Err(AscError::InvalidData(format!(
            "refusing to restore symlink/reparse point {}",
            source.display()
        )));
    }
    if !metadata.is_file() {
        return Err(AscError::InvalidData(format!(
            "backup file missing: {}",
            source.display()
        )));
    }
    if let Some(expected) = expected_hash {
        let actual = hash_file(source).map_err(|e| AscError::io(source, e))?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(AscError::InvalidData(format!(
                "backup hash mismatch for {}",
                source.display()
            )));
        }
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
    }
    fs::copy(source, target).map_err(|e| AscError::io(target, e))?;
    Ok(metadata.len())
}

fn restore_tree(source: &Path, target: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(source).map_err(|e| AscError::io(source, e))?;
    if !metadata.is_dir() {
        return Err(AscError::InvalidData(format!(
            "backup directory missing: {}",
            source.display()
        )));
    }
    fs::create_dir_all(target).map_err(|e| AscError::io(target, e))?;
    let mut total = 0u64;
    let mut stack = vec![(source.to_path_buf(), target.to_path_buf())];
    while let Some((src_dir, dst_dir)) = stack.pop() {
        let entries = fs::read_dir(&src_dir).map_err(|e| AscError::io(&src_dir, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| AscError::io(&src_dir, e))?;
            let src = entry.path();
            let dst = dst_dir.join(entry.file_name());
            let file_type = entry.file_type().map_err(|e| AscError::io(&src, e))?;
            if file_type.is_dir() {
                fs::create_dir_all(&dst).map_err(|e| AscError::io(&dst, e))?;
                stack.push((src, dst));
            } else if file_type.is_file() {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
                }
                fs::copy(&src, &dst).map_err(|e| AscError::io(&dst, e))?;
                total = total.saturating_add(fs::metadata(&dst).map(|m| m.len()).unwrap_or(0));
            }
        }
    }
    Ok(total)
}

fn validate_restore_target(path: &Path, protected: &ProtectedPaths) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(AscError::InvalidData(format!(
            "refusing relative restore target {}",
            path.display()
        )));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AscError::InvalidData(format!(
            "refusing restore target containing '..': {}",
            path.display()
        )));
    }
    let normalized = normalize(path);
    if normalized.parent().is_none() {
        return Err(AscError::InvalidData(format!(
            "refusing to restore over filesystem root {}",
            normalized.display()
        )));
    }
    let canonical = canonical_or_normalized(&normalized);
    if protected.is_protected(&normalized) || protected.is_protected(&canonical) {
        return Err(AscError::Permission(format!(
            "refusing to restore into protected path {}",
            normalized.display()
        )));
    }
    Ok(normalized)
}

fn validate_backup_id(backup_id: &str) -> Result<()> {
    let valid = !backup_id.is_empty()
        && backup_id != "."
        && backup_id != ".."
        && backup_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if valid {
        Ok(())
    } else {
        Err(AscError::InvalidData(format!(
            "invalid backup id {backup_id:?}"
        )))
    }
}

fn is_safe_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn mirror_relative(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                out.push(sanitize_file_name(&prefix.as_os_str().to_string_lossy()));
            }
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => out.push("__parent__"),
            Component::Normal(part) => {
                out.push(sanitize_file_name(&part.to_string_lossy()));
            }
        }
    }
    if out.as_os_str().is_empty() {
        out.push("root");
    }
    out
}

/// Category of a junk item, if it was produced by this crate.
pub fn item_category(item: &ProblemItem) -> Option<JunkCategory> {
    item.metadata
        .get("category")
        .and_then(|key| JunkCategory::from_key(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_ids_reject_traversal() {
        assert!(validate_backup_id("20260101-120000-123").is_ok());
        assert!(validate_backup_id("../escape").is_err());
        assert!(validate_backup_id("a/b").is_err());
        assert!(validate_backup_id("").is_err());
    }

    #[test]
    fn stored_paths_must_be_relative_and_plain() {
        assert!(is_safe_relative(Path::new("tmp/foo.txt")));
        assert!(!is_safe_relative(Path::new("../foo.txt")));
        assert!(!is_safe_relative(Path::new("/tmp/foo.txt")));
    }

    #[test]
    fn mirror_paths_hide_absolute_roots() {
        let relative = mirror_relative(Path::new("/tmp/cache/file.tmp"));
        assert_eq!(relative, PathBuf::from("tmp/cache/file.tmp"));
        assert!(!relative.is_absolute());
    }

    #[test]
    fn delete_guard_enforces_patterns_exclusions_age_and_opt_in() {
        use asc_core::AppPaths;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let paths = AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata"),
            local_low_dir: root.join("locallow"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("user"),
        };
        let downloads = paths.user_profile.join("Downloads");
        let cache = paths.temp_dir.clone();
        fs::create_dir_all(&downloads).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let installer = downloads.join("setup.exe");
        let document = downloads.join("important.pdf");
        let excluded_iso = downloads.join("linux.iso");
        let fresh_tmp = cache.join("fresh.tmp");
        let locked_tmp = cache.join("active.lock");
        for file in [
            &installer,
            &document,
            &excluded_iso,
            &fresh_tmp,
            &locked_tmp,
        ] {
            fs::write(file, b"payload").unwrap();
        }

        let rules = vec![
            JunkRule::new("temp.test", JunkCategory::Temp, &cache, JunkRuleKind::Files)
                .with_patterns(["*.tmp"])
                .with_exclude(["*.lock"])
                .with_min_age(Some(Duration::from_secs(3600))),
            JunkRule::new(
                "installers.downloads",
                JunkCategory::Installers,
                &downloads,
                JunkRuleKind::Files,
            )
            .with_patterns(["*.exe"])
            .with_exclude(["*.iso"])
            .with_opt_in(true),
        ];

        let guard = DeleteGuard {
            protected: ProtectedPaths::fix(&paths, &paths.backup_dir()),
            rules: rules.into_iter().map(GuardRule::from_rule).collect(),
            critical: critical_roots(&paths)
                .into_iter()
                .map(|r| canonical_or_normalized(&r))
                .collect(),
        };

        // Pattern/exclusion/age checks are enforced at delete time.
        assert!(guard.validate(&document, false, true).is_err());
        assert!(guard.validate(&excluded_iso, false, true).is_err());
        assert!(guard.validate(&fresh_tmp, false, true).is_err());
        assert!(guard.validate(&locked_tmp, false, true).is_err());

        // Opt-in rule requires explicit selection.
        assert!(guard.validate(&installer, false, false).is_err());
        assert!(guard.validate(&installer, false, true).is_ok());
    }
}
