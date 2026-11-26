//! Apply support for the v20 Custom Clean result sets.
//!
//! The scanner in [`crate::custom`] only reads. This module performs the
//! destructive half with the same guard rails as [`crate::Cleaner`]:
//! dry-run reports without touching disk, backup mirrors every removed file
//! into the shared `Backup/<timestamp>/mirror` layout (so
//! [`crate::Cleaner::restore`] works unchanged), symlinks/reparse points are
//! refused, protected locations are refused, and a hard-linked inode is never
//! deleted through two different paths.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use asc_core::model::{FixContext, FixResult, ModuleId};
use asc_core::util::stable_id;
use asc_core::{AscError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cleaner::{remove_path, BackupSession};
use crate::custom::{
    canonical_or_normalized, has_protected_component, inode_key, is_reparse_or_symlink, link_count,
    CustomCleanPlan, DuplicateFile, DuplicateGroup, LargeFile,
};
use crate::scanner::{normalize, ProtectedPaths};

/// Which copy of a duplicate group to keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DuplicatePolicy {
    /// Keep the lexicographically first path (the scanner's deterministic order).
    KeepFirst,
    /// Keep the copy with the earliest modification time.
    KeepOldest,
    /// Keep the copy with the latest modification time.
    KeepNewest,
    /// Keep this exact path when it belongs to the group; otherwise fall back
    /// to [`DuplicatePolicy::KeepFirst`].
    KeepPath(PathBuf),
}

/// Delete every non-kept copy in `plan.duplicates`.
///
/// - Honours `ctx.dry_run` and `ctx.backup` exactly like [`crate::Cleaner`].
/// - Deletes at most one directory entry per hard-linked inode.
/// - Skips a copy whose inode is also the kept file (deleting that name would
///   reclaim no bytes and could surprise the user).
/// - Reports reclaimed bytes; a deleted hard link whose inode still has other
///   links reports zero bytes because the data is still allocated.
pub fn apply_duplicate_plan(
    plan: &CustomCleanPlan,
    policy: DuplicatePolicy,
    ctx: &FixContext,
) -> FixResult {
    let started = Instant::now();
    let mut result = FixResult::new(ModuleId::JunkFilesClean);
    let guard = CustomDeleteGuard::new(ctx);
    let mut session: Option<BackupSession> = None;

    // Resolve every kept path first so a file kept in one group can never be
    // selected as a duplicate in another (hand-built or merged plans).
    let mut kept_paths: HashSet<PathBuf> = HashSet::new();
    let mut kept_inodes: HashSet<String> = HashSet::new();
    let mut choices: Vec<(&DuplicateGroup, PathBuf)> = Vec::new();
    for group in &plan.duplicates {
        if group.files.is_empty() {
            continue;
        }
        let mut kept = choose_kept(group, &policy);
        // A hand-built plan must not "keep" a symlink and then delete the real
        // file it points at. Fall back to a regular file, or skip the group.
        if !is_regular_file(&kept.path) {
            match group.files.iter().find(|file| is_regular_file(&file.path)) {
                Some(file) => kept = file,
                None => continue,
            }
        }
        let kept_path = normalize(&kept.path);
        kept_paths.insert(kept_path.clone());
        // Prefer the live inode so a hand-built plan with missing hardlink_id
        // still never unlinks two names of the kept inode.
        if let Ok(metadata) = fs::symlink_metadata(&kept.path) {
            if let Some(inode) = inode_key(&kept.path, &metadata) {
                kept_inodes.insert(inode);
            }
        }
        if let Some(id) = &kept.hardlink_id {
            kept_inodes.insert(id.clone());
        }
        choices.push((group, kept_path));
    }

    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut seen_inodes: HashSet<String> = HashSet::new();

    for (group, kept_path) in choices {
        for file in &group.files {
            let key = normalize(&file.path);
            if key == kept_path || kept_paths.contains(&key) {
                continue;
            }
            if !seen_paths.insert(key) {
                continue;
            }

            let id = action_id("duplicate", &file.path);
            let metadata = match guard.validate(&file.path) {
                Ok(metadata) => metadata,
                Err(err) => {
                    record(&mut result, &id, Err(err));
                    continue;
                }
            };
            if let Some(inode) = inode_key(&file.path, &metadata) {
                // Never unlink another name of the kept inode, and never
                // unlink the same inode through two paths.
                if kept_inodes.contains(&inode) || !seen_inodes.insert(inode) {
                    continue;
                }
            }
            let outcome = perform_delete(
                ctx,
                &mut session,
                &id,
                &file.path,
                &metadata,
                "custom_clean",
            );
            record(&mut result, &id, outcome);
        }
    }

    finish_session(&mut result, session);
    result.duration_ms = started.elapsed().as_millis() as u64;
    result
}

/// Delete the files selected from [`crate::custom::LargeFileScanner`].
///
/// The same dry-run/backup/protected-path rules as [`apply_duplicate_plan`]
/// apply. Hard links are removed at most once per inode.
pub fn delete_large(files: &[LargeFile], ctx: &FixContext) -> FixResult {
    let started = Instant::now();
    let mut result = FixResult::new(ModuleId::JunkFilesClean);
    let guard = CustomDeleteGuard::new(ctx);
    let mut session: Option<BackupSession> = None;
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut seen_inodes: HashSet<String> = HashSet::new();

    for file in files {
        let key = normalize(&file.path);
        if !seen_paths.insert(key) {
            continue;
        }
        let metadata = match guard.validate(&file.path) {
            Ok(metadata) => metadata,
            Err(err) => {
                let id = action_id("large", &file.path);
                record(&mut result, &id, Err(err));
                continue;
            }
        };
        if let Some(inode) = inode_key(&file.path, &metadata) {
            if !seen_inodes.insert(inode) {
                continue;
            }
        }

        let id = action_id("large", &file.path);
        let outcome = perform_delete(
            ctx,
            &mut session,
            &id,
            &file.path,
            &metadata,
            "custom_large",
        );
        record(&mut result, &id, outcome);
    }

    finish_session(&mut result, session);
    result.duration_ms = started.elapsed().as_millis() as u64;
    result
}

/// Compare a group path with the requested keep path. Canonical resolution is
/// used only for regular, non-symlink files, so a symlink that points at the
/// wanted path is never mistaken for the wanted file itself.
fn path_matches(path: &Path, wanted_normalized: &Path, wanted_resolved: &Path) -> bool {
    if normalize(path) == wanted_normalized {
        return true;
    }
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    metadata.is_file()
        && !is_reparse_or_symlink(&metadata)
        && canonical_or_normalized(path) == wanted_resolved
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.is_file() && !is_reparse_or_symlink(&metadata))
        .unwrap_or(false)
}

/// Pick the file to keep. The scanner sorts group paths ascending, but a
/// hand-built plan may not, so sort locally for deterministic policies.
fn choose_kept<'a>(group: &'a DuplicateGroup, policy: &DuplicatePolicy) -> &'a DuplicateFile {
    let mut files: Vec<&DuplicateFile> = group.files.iter().collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));

    if let DuplicatePolicy::KeepPath(wanted) = policy {
        let wanted_normalized = normalize(wanted);
        let wanted_resolved = canonical_or_normalized(wanted);
        if let Some(found) = files
            .iter()
            .copied()
            .find(|file| path_matches(&file.path, &wanted_normalized, &wanted_resolved))
        {
            return found;
        }
        // Fall through to KeepFirst when the requested path is not in this
        // group; deleting the whole group would be the worse failure mode.
    }

    match policy {
        DuplicatePolicy::KeepOldest => files.sort_by(|a, b| {
            oldest_rank(a)
                .cmp(&oldest_rank(b))
                .then_with(|| a.path.cmp(&b.path))
        }),
        DuplicatePolicy::KeepNewest => files.sort_by(|a, b| {
            newest_rank(b)
                .cmp(&newest_rank(a))
                .then_with(|| a.path.cmp(&b.path))
        }),
        _ => {}
    }
    files[0]
}

fn oldest_rank(file: &DuplicateFile) -> DateTime<Utc> {
    file.modified.unwrap_or(DateTime::<Utc>::MAX_UTC)
}

fn newest_rank(file: &DuplicateFile) -> DateTime<Utc> {
    file.modified.unwrap_or(DateTime::<Utc>::MIN_UTC)
}

fn perform_delete(
    ctx: &FixContext,
    session: &mut Option<BackupSession>,
    id: &str,
    path: &Path,
    metadata: &fs::Metadata,
    category: &str,
) -> Result<u64> {
    let bytes_reclaimed = if link_count(path, metadata) > 1 {
        0
    } else {
        metadata.len()
    };
    if ctx.dry_run {
        return Ok(bytes_reclaimed);
    }

    if ctx.backup {
        if session.is_none() {
            *session = Some(BackupSession::new(&ctx.backup_dir));
        }
        if let Some(session) = session.as_mut() {
            session.backup_file(id, path, Some(category))?;
        }
    }

    remove_path(path, false).map_err(|err| AscError::io(path, err))?;
    Ok(bytes_reclaimed)
}

fn finish_session(result: &mut FixResult, session: Option<BackupSession>) {
    if let Some(session) = session {
        match session.finish() {
            Ok(id) => result.backup_id = Some(id),
            Err(err) => result
                .errors
                .push(format!("failed to finalize backup manifest: {err}")),
        }
    }
}

fn record(result: &mut FixResult, id: &str, outcome: Result<u64>) {
    match outcome {
        Ok(bytes) => {
            result.fixed += 1;
            result.bytes_freed = result.bytes_freed.saturating_add(bytes);
            result.fixed_items.push(id.to_string());
        }
        Err(err) => {
            result.failed += 1;
            result.errors.push(format!("{id}: {err}"));
        }
    }
}

fn action_id(kind: &str, path: &Path) -> String {
    format!("custom:{kind}:{}", stable_id(&path.to_string_lossy()))
}

/// Pre-computed refusal checks for a Custom Clean deletion run.
struct CustomDeleteGuard {
    protected: ProtectedPaths,
    system_roots: Vec<PathBuf>,
}

impl CustomDeleteGuard {
    fn new(ctx: &FixContext) -> Self {
        let protected = ProtectedPaths::fix(&ctx.paths, &ctx.backup_dir);
        let mut system_roots = Vec::new();
        for root in [
            &ctx.paths.windows_dir,
            &ctx.paths.program_files,
            &ctx.paths.program_files_x86,
            &ctx.paths.common_app_data,
        ] {
            let lexical = normalize(root);
            let resolved = canonical_or_normalized(root);
            if !system_roots.contains(&lexical) {
                system_roots.push(lexical);
            }
            if !system_roots.contains(&resolved) {
                system_roots.push(resolved);
            }
        }
        Self {
            protected,
            system_roots,
        }
    }

    fn validate(&self, path: &Path) -> Result<fs::Metadata> {
        if !path.is_absolute() {
            return Err(AscError::InvalidData(format!(
                "refusing relative custom-clean path {}",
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
        if has_protected_component(&normalized) {
            return Err(AscError::Permission(format!(
                "refusing to delete inside a protected system/backup/reference directory: {}",
                normalized.display()
            )));
        }

        let metadata = fs::symlink_metadata(&normalized).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                AscError::NotFound(normalized.display().to_string())
            } else {
                AscError::io(&normalized, err)
            }
        })?;
        if is_reparse_or_symlink(&metadata) {
            return Err(AscError::InvalidData(format!(
                "refusing to delete symlink/reparse point {}",
                normalized.display()
            )));
        }
        if !metadata.is_file() {
            return Err(AscError::InvalidData(format!(
                "expected a regular file at {}",
                normalized.display()
            )));
        }

        if self.protected.is_protected_resolved(&normalized) {
            return Err(AscError::Permission(format!(
                "refusing to delete protected path {}",
                normalized.display()
            )));
        }
        if self.protected.is_critical(&normalized) {
            return Err(AscError::Permission(format!(
                "refusing to delete ancestor of protected data: {}",
                normalized.display()
            )));
        }

        let canonical = canonical_or_normalized(&normalized);
        for root in &self.system_roots {
            if normalized == *root
                || normalized.starts_with(root)
                || canonical == *root
                || canonical.starts_with(root)
            {
                return Err(AscError::Permission(format!(
                    "refusing to delete system location {}",
                    normalized.display()
                )));
            }
        }
        Ok(metadata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_oldest_uses_modification_time() {
        let files = vec![
            DuplicateFile {
                path: PathBuf::from("/b"),
                modified: Some(DateTime::<Utc>::MIN_UTC),
                hardlink_id: None,
            },
            DuplicateFile {
                path: PathBuf::from("/a"),
                modified: Some(Utc::now()),
                hardlink_id: None,
            },
        ];
        let group = DuplicateGroup {
            size: 1,
            hash: "x".into(),
            files,
        };
        assert_eq!(
            choose_kept(&group, &DuplicatePolicy::KeepOldest).path,
            PathBuf::from("/b")
        );
        assert_eq!(
            choose_kept(&group, &DuplicatePolicy::KeepNewest).path,
            PathBuf::from("/a")
        );
    }
}
