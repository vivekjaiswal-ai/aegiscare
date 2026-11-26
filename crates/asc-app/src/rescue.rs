//! Unified Rescue Center manager discovering and restoring every backup artifact
//! created across `asc-clean`, `asc-scan`, `asc-registry`, `asc-startup`, and
//! `asc-optimize`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use asc_core::util::hash_file;
use asc_core::{AppConfig, AppPaths, AscError, Edition, FixContext, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Category of backup artifact managed by [`RescueManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    FileBundle,
    Quarantine,
    RegistryReg,
    StartupJson,
    HostsBackup,
    SysctlBackup,
}

impl BackupKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::FileBundle => "Clean backup",
            Self::Quarantine => "Malware quarantine",
            Self::RegistryReg => "Registry backup",
            Self::StartupJson => "Startup backup",
            Self::HostsBackup => "Hosts file backup",
            Self::SysctlBackup => "Sysctl backup",
        }
    }
}

/// Uniform metadata describing one discoverable backup artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedBackupEntry {
    pub id: String,
    pub kind: BackupKind,
    pub label: String,
    pub created_at: Option<DateTime<Utc>>,
    pub items: u64,
    pub bytes: u64,
    pub path: PathBuf,
    pub restorable: bool,
}

/// Result of restoring one backup artifact via [`RescueManager::restore_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RescueRestoreReport {
    pub id: String,
    pub kind: BackupKind,
    pub restored: u64,
    pub failed: u64,
    pub bytes_restored: u64,
    pub message: String,
    pub errors: Vec<String>,
}

/// Quarantine manifest schema written by `asc-scan`'s malware quarantine.
/// Supports both a single-entry manifest and a multi-item manifest.
#[derive(Debug, Clone, Deserialize)]
struct QuarantineManifest {
    #[serde(default)]
    id: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    original_path: Option<PathBuf>,
    #[serde(default)]
    quarantined_name: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    items: Vec<QuarantineManifestItem>,
}

#[derive(Debug, Clone, Deserialize)]
struct QuarantineManifestItem {
    original_path: PathBuf,
    quarantined_name: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: u64,
}

impl QuarantineManifest {
    fn entries(&self) -> Vec<QuarantineManifestItem> {
        if !self.items.is_empty() {
            return self.items.clone();
        }
        if let (Some(original_path), Some(quarantined_name)) =
            (self.original_path.clone(), self.quarantined_name.clone())
        {
            return vec![QuarantineManifestItem {
                original_path,
                quarantined_name,
                sha256: self.sha256.clone(),
                size: self.size.unwrap_or(0),
            }];
        }
        Vec::new()
    }
}

/// Discovers, restores, and deletes all AegisCare backup artifacts under `backup_dir`.
#[derive(Debug, Clone)]
pub struct RescueManager {
    paths: AppPaths,
    backup_dir: PathBuf,
}

impl RescueManager {
    pub fn new(paths: AppPaths) -> Self {
        let backup_dir = paths.backup_dir();
        Self { paths, backup_dir }
    }

    pub fn with_backup_dir(mut self, backup_dir: impl Into<PathBuf>) -> Self {
        self.backup_dir = backup_dir.into();
        self
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// Discover every recognized backup artifact in `backup_dir`, newest first.
    pub fn list_backups(&self) -> Vec<UnifiedBackupEntry> {
        let mut entries = Vec::new();
        let mut seen_ids = BTreeSet::new();

        // 1. Directory manifests from asc-clean (`<backup_dir>/<id>/manifest.json`).
        if let Ok(manifests) = asc_clean::Cleaner::list_backups(&self.backup_dir) {
            for manifest in manifests {
                let path = self.backup_dir.join(&manifest.id);
                if seen_ids.insert(manifest.id.clone()) {
                    entries.push(UnifiedBackupEntry {
                        id: manifest.id.clone(),
                        kind: BackupKind::FileBundle,
                        label: format!("Clean backup · {} item(s)", manifest.items.len()),
                        created_at: Some(manifest.created_at),
                        items: manifest.items.len() as u64,
                        bytes: manifest.total_bytes,
                        path,
                        restorable: true,
                    });
                }
            }
        }

        // 2. Malware quarantine bundles (`<backup_dir>/quarantine/<id>/manifest.json`).
        let quarantine_root = self.backup_dir.join("quarantine");
        if let Ok(read_dir) = fs::read_dir(&quarantine_root) {
            for dir_entry in read_dir.flatten() {
                let path = dir_entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.is_dir() || meta.file_type().is_symlink() {
                    continue;
                }
                let manifest_path = path.join("manifest.json");
                let Ok(raw) = fs::read_to_string(&manifest_path) else {
                    continue;
                };
                let Ok(manifest) = serde_json::from_str::<QuarantineManifest>(&raw) else {
                    continue;
                };
                let folder_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if folder_name.is_empty() {
                    continue;
                }
                let mut id = if !manifest.id.is_empty() && is_safe_single_segment(&manifest.id) {
                    manifest.id.clone()
                } else {
                    folder_name.clone()
                };
                if seen_ids.contains(&id) {
                    id = format!("quarantine/{folder_name}");
                }
                let items = manifest.entries();
                let item_count = items.len() as u64;
                let total_bytes = if items.is_empty() {
                    dir_size(&path, 0)
                } else {
                    items
                        .iter()
                        .map(|item| {
                            if item.size > 0 {
                                item.size
                            } else {
                                fs::metadata(path.join(&item.quarantined_name))
                                    .map(|m| m.len())
                                    .unwrap_or(0)
                            }
                        })
                        .sum()
                };
                let created_at = manifest
                    .created_at
                    .or_else(|| modified_time(&manifest_path));
                let label = if item_count == 1 {
                    let target_name = items[0]
                        .original_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| items[0].quarantined_name.clone());
                    format!("Quarantine · {target_name}")
                } else {
                    format!("Quarantine · {item_count} item(s)")
                };
                seen_ids.insert(id.clone());
                entries.push(UnifiedBackupEntry {
                    id,
                    kind: BackupKind::Quarantine,
                    label,
                    created_at,
                    items: item_count,
                    bytes: total_bytes,
                    path,
                    restorable: item_count > 0,
                });
            }
        }

        // 2b. Encrypted QuarantineVault records (`<backup_dir>/quarantine_vault/records/<id>.json`).
        let qv = asc_vault::QuarantineVault::new(self.backup_dir.join("quarantine_vault"));
        if let Ok(vault_entries) = qv.list_entries() {
            for item in vault_entries {
                let id = format!("quarantine_vault/{}", item.id);
                if seen_ids.insert(id.clone()) {
                    let file_name = item
                        .original_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| item.id.clone());
                    let record_path = qv.root().join("records").join(format!("{}.json", item.id));
                    entries.push(UnifiedBackupEntry {
                        id,
                        kind: BackupKind::Quarantine,
                        label: format!(
                            "Encrypted quarantine · {} ({})",
                            file_name, item.threat_name
                        ),
                        created_at: Some(item.created_at),
                        items: 1,
                        bytes: item.size,
                        path: record_path,
                        restorable: true,
                    });
                }
            }
        }

        // 3. Flat backup files in `backup_dir`: `.reg`, startup `.json`, `hosts.bak`, sysctl backups.
        if let Ok(read_dir) = fs::read_dir(&self.backup_dir) {
            for dir_entry in read_dir.flatten() {
                let path = dir_entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.is_file() || meta.file_type().is_symlink() {
                    continue;
                }
                let Some(file_name) = path.file_name().map(|n| n.to_string_lossy().into_owned())
                else {
                    continue;
                };
                let lower = file_name.to_ascii_lowercase();
                let modified = meta.modified().ok().map(DateTime::<Utc>::from);
                let bytes = meta.len();

                if lower == "hosts.bak" || (lower.starts_with("hosts") && lower.ends_with(".bak")) {
                    if seen_ids.insert(file_name.clone()) {
                        entries.push(UnifiedBackupEntry {
                            id: file_name,
                            kind: BackupKind::HostsBackup,
                            label: "Hosts file backup".into(),
                            created_at: modified,
                            items: 1,
                            bytes,
                            path,
                            restorable: true,
                        });
                    }
                } else if lower.ends_with(".reg") {
                    if seen_ids.insert(file_name.clone()) {
                        let key_count = asc_registry::parse_reg_file(&path)
                            .map(|reg| reg.entries.len() as u64)
                            .unwrap_or(1)
                            .max(1);
                        entries.push(UnifiedBackupEntry {
                            id: file_name,
                            kind: BackupKind::RegistryReg,
                            label: format!("Registry backup · {key_count} key(s)"),
                            created_at: modified,
                            items: key_count,
                            bytes,
                            path,
                            restorable: true,
                        });
                    }
                } else if lower.ends_with(".json") {
                    if let Ok(raw) = fs::read_to_string(&path) {
                        if let Ok(backup) = serde_json::from_str::<asc_startup::StartupBackup>(&raw)
                        {
                            if seen_ids.insert(file_name.clone()) {
                                entries.push(UnifiedBackupEntry {
                                    id: file_name,
                                    kind: BackupKind::StartupJson,
                                    label: format!("Startup backup · {}", backup.item.name),
                                    created_at: Some(backup.created_at),
                                    items: 1,
                                    bytes,
                                    path,
                                    restorable: true,
                                });
                            }
                            continue;
                        }
                    }
                    if lower.starts_with("sysctl") && seen_ids.insert(file_name.clone()) {
                        entries.push(UnifiedBackupEntry {
                            id: file_name,
                            kind: BackupKind::SysctlBackup,
                            label: "Sysctl configuration backup".into(),
                            created_at: modified,
                            items: 1,
                            bytes,
                            path,
                            restorable: false,
                        });
                    }
                } else if lower.starts_with("sysctl")
                    && (lower.ends_with(".conf") || lower.ends_with(".bak"))
                    && seen_ids.insert(file_name.clone())
                {
                    entries.push(UnifiedBackupEntry {
                        id: file_name,
                        kind: BackupKind::SysctlBackup,
                        label: "Sysctl configuration backup".into(),
                        created_at: modified,
                        items: 1,
                        bytes,
                        path,
                        restorable: false,
                    });
                }
            }
        }

        // 4. Optional `backup_dir/sysctl/` folder for future sysctl snapshots.
        let sysctl_dir = self.backup_dir.join("sysctl");
        if let Ok(read_dir) = fs::read_dir(&sysctl_dir) {
            for dir_entry in read_dir.flatten() {
                let path = dir_entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.is_file() || meta.file_type().is_symlink() {
                    continue;
                }
                let Some(file_name) = path.file_name().map(|n| n.to_string_lossy().into_owned())
                else {
                    continue;
                };
                let id = format!("sysctl/{file_name}");
                if seen_ids.insert(id.clone()) {
                    entries.push(UnifiedBackupEntry {
                        id,
                        kind: BackupKind::SysctlBackup,
                        label: format!("Sysctl backup · {file_name}"),
                        created_at: meta.modified().ok().map(DateTime::<Utc>::from),
                        items: 1,
                        bytes: meta.len(),
                        path,
                        restorable: false,
                    });
                }
            }
        }

        entries.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        entries
    }

    /// Resolve a backup entry by its unified id, raw stem, or `quarantine/<id>`.
    pub fn find_backup(&self, id: &str) -> Result<UnifiedBackupEntry> {
        validate_backup_lookup_id(id)?;
        let entries = self.list_backups();

        // Exact match first.
        if let Some(entry) = entries.iter().find(|entry| entry.id == id) {
            return Ok(entry.clone());
        }

        // Accept `quarantine/<id>`, `quarantine_vault/<id>`, or plain `<id>`.
        let stripped_quarantine = id
            .strip_prefix("quarantine_vault/")
            .or_else(|| id.strip_prefix("quarantine/"))
            .unwrap_or(id);
        if let Some(entry) = entries.iter().find(|entry| {
            entry.kind == BackupKind::Quarantine
                && (entry.id == stripped_quarantine
                    || entry
                        .id
                        .strip_prefix("quarantine_vault/")
                        .is_some_and(|raw| raw == stripped_quarantine)
                    || entry
                        .path
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy() == stripped_quarantine))
        }) {
            return Ok(entry.clone());
        }

        // Accept bare file stems for `.reg` and startup `.json` (matching `FixResult::backup_id`).
        if let Some(entry) = entries.iter().find(|entry| {
            matches!(
                entry.kind,
                BackupKind::RegistryReg | BackupKind::StartupJson | BackupKind::SysctlBackup
            ) && entry
                .path
                .file_stem()
                .is_some_and(|stem| stem.to_string_lossy() == id)
        }) {
            return Ok(entry.clone());
        }

        Err(AscError::NotFound(format!("backup {id} was not found")))
    }

    /// Restore a backup artifact identified by `id`.
    pub fn restore_backup(&self, id: &str) -> Result<RescueRestoreReport> {
        let entry = self.find_backup(id)?;
        match entry.kind {
            BackupKind::FileBundle => self.restore_file_bundle(&entry),
            BackupKind::Quarantine => self.restore_quarantine(&entry),
            BackupKind::RegistryReg => self.restore_registry(&entry),
            BackupKind::StartupJson => self.restore_startup(&entry),
            BackupKind::HostsBackup => self.restore_hosts(&entry),
            BackupKind::SysctlBackup => Err(AscError::Unsupported(format!(
                "automatic sysctl restore requires elevated privileges; apply {} manually with `sudo sysctl -p {}`",
                entry.id,
                entry.path.display()
            ))),
        }
    }

    /// Permanently delete a backup artifact identified by `id`.
    pub fn delete_backup(&self, id: &str) -> Result<()> {
        let entry = self.find_backup(id)?;
        if let Some(vault_id) = entry.id.strip_prefix("quarantine_vault/") {
            let qv = asc_vault::QuarantineVault::new(self.backup_dir.join("quarantine_vault"));
            return qv.delete_entry(vault_id);
        }
        let meta = fs::symlink_metadata(&entry.path).map_err(|e| AscError::io(&entry.path, e))?;
        if meta.file_type().is_symlink() {
            return Err(AscError::Permission(format!(
                "refusing to delete symlink backup {}",
                entry.path.display()
            )));
        }
        // Confirm target stays strictly below `backup_dir`.
        let canonical_root = self
            .backup_dir
            .canonicalize()
            .unwrap_or_else(|_| self.backup_dir.clone());
        let canonical_target = entry
            .path
            .canonicalize()
            .unwrap_or_else(|_| entry.path.clone());
        if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root {
            return Err(AscError::Permission(format!(
                "refusing to delete backup outside {}: {}",
                self.backup_dir.display(),
                entry.path.display()
            )));
        }

        if meta.is_dir() {
            fs::remove_dir_all(&entry.path).map_err(|e| AscError::io(&entry.path, e))
        } else {
            fs::remove_file(&entry.path).map_err(|e| AscError::io(&entry.path, e))
        }
    }

    fn restore_file_bundle(&self, entry: &UnifiedBackupEntry) -> Result<RescueRestoreReport> {
        let report = asc_clean::Cleaner::restore(&self.backup_dir, &entry.id)?;
        let message = if report.failed == 0 {
            format!(
                "Restored {} file(s) ({} bytes) from backup {}.",
                report.restored, report.bytes_restored, report.backup_id
            )
        } else {
            format!(
                "Restored {} file(s), {} failed: {}",
                report.restored,
                report.failed,
                report.errors.join("; ")
            )
        };
        Ok(RescueRestoreReport {
            id: entry.id.clone(),
            kind: BackupKind::FileBundle,
            restored: report.restored,
            failed: report.failed,
            bytes_restored: report.bytes_restored,
            message,
            errors: report.errors,
        })
    }

    fn restore_quarantine(&self, entry: &UnifiedBackupEntry) -> Result<RescueRestoreReport> {
        if let Some(vault_id) = entry.id.strip_prefix("quarantine_vault/") {
            let qv = asc_vault::QuarantineVault::new(self.backup_dir.join("quarantine_vault"));
            return match qv.restore_file(vault_id) {
                Ok(dest) => Ok(RescueRestoreReport {
                    id: entry.id.clone(),
                    kind: BackupKind::Quarantine,
                    restored: 1,
                    failed: 0,
                    bytes_restored: entry.bytes,
                    message: format!(
                        "Decrypted and restored quarantined file to {}.",
                        dest.display()
                    ),
                    errors: Vec::new(),
                }),
                Err(err) => Ok(RescueRestoreReport {
                    id: entry.id.clone(),
                    kind: BackupKind::Quarantine,
                    restored: 0,
                    failed: 1,
                    bytes_restored: 0,
                    message: format!("Restored 0, failed 1: {err}"),
                    errors: vec![err.to_string()],
                }),
            };
        }
        let manifest_path = entry.path.join("manifest.json");
        let raw =
            fs::read_to_string(&manifest_path).map_err(|e| AscError::io(&manifest_path, e))?;
        let manifest: QuarantineManifest = serde_json::from_str(&raw).map_err(|e| {
            AscError::InvalidData(format!("invalid quarantine manifest {}: {e}", entry.id))
        })?;
        let items = manifest.entries();
        if items.is_empty() {
            return Err(AscError::InvalidData(format!(
                "quarantine manifest {} has no restorable items",
                entry.id
            )));
        }

        let mut restored = 0u64;
        let mut failed = 0u64;
        let mut bytes_restored = 0u64;
        let mut errors = Vec::new();

        for item in items {
            if !is_safe_single_segment(&item.quarantined_name) {
                failed += 1;
                errors.push(format!(
                    "refusing unsafe quarantined file name {:?}",
                    item.quarantined_name
                ));
                continue;
            }
            if let Err(err) = validate_restore_destination(&item.original_path) {
                failed += 1;
                errors.push(format!("{}: {err}", item.original_path.display()));
                continue;
            }

            let source = entry.path.join(&item.quarantined_name);
            let src_meta = match fs::symlink_metadata(&source) {
                Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => meta,
                Ok(_) => {
                    failed += 1;
                    errors.push(format!(
                        "quarantined payload is not a regular file: {}",
                        source.display()
                    ));
                    continue;
                }
                Err(err) => {
                    failed += 1;
                    errors.push(format!(
                        "missing quarantined payload {}: {err}",
                        source.display()
                    ));
                    continue;
                }
            };

            if let Some(expected_hash) = item.sha256.as_deref().filter(|s| !s.is_empty()) {
                match hash_file(&source) {
                    Ok(actual) if actual.eq_ignore_ascii_case(expected_hash) => {}
                    Ok(actual) => {
                        failed += 1;
                        errors.push(format!(
                            "SHA-256 mismatch for {} (expected {}, got {})",
                            item.original_path.display(),
                            expected_hash,
                            actual
                        ));
                        continue;
                    }
                    Err(err) => {
                        failed += 1;
                        errors.push(format!(
                            "could not hash quarantined file {}: {err}",
                            source.display()
                        ));
                        continue;
                    }
                }
            }

            if let Some(parent) = item.original_path.parent() {
                if let Err(err) = fs::create_dir_all(parent) {
                    failed += 1;
                    errors.push(format!(
                        "could not create parent {}: {err}",
                        parent.display()
                    ));
                    continue;
                }
            }

            match fs::copy(&source, &item.original_path) {
                Ok(copied) => {
                    restored += 1;
                    bytes_restored = bytes_restored.saturating_add(copied.max(src_meta.len()));
                }
                Err(err) => {
                    failed += 1;
                    errors.push(format!(
                        "failed to restore {}: {err}",
                        item.original_path.display()
                    ));
                }
            }
        }

        let message = if failed == 0 {
            format!("Restored {restored} quarantined file(s).")
        } else {
            format!(
                "Restored {restored}, failed {failed}: {}",
                errors.join("; ")
            )
        };
        Ok(RescueRestoreReport {
            id: entry.id.clone(),
            kind: BackupKind::Quarantine,
            restored,
            failed,
            bytes_restored,
            message,
            errors,
        })
    }

    fn restore_registry(&self, entry: &UnifiedBackupEntry) -> Result<RescueRestoreReport> {
        let backup = asc_registry::RegistryBackup::from_paths(&self.paths).map_err(|err| {
            AscError::Other(format!(
                "registry backend unavailable ({err}); import {} manually via regedit.exe",
                entry.path.display()
            ))
        })?;
        match backup.restore(&entry.path, false) {
            Ok(report) => Ok(RescueRestoreReport {
                id: entry.id.clone(),
                kind: BackupKind::RegistryReg,
                restored: (report.keys_created + report.values_written) as u64,
                failed: 0,
                bytes_restored: entry.bytes,
                message: format!(
                    "Restored {} registry key(s) and {} value(s) from {}.",
                    report.keys_created, report.values_written, entry.id
                ),
                errors: Vec::new(),
            }),
            Err(err) => Err(AscError::Other(format!(
                "failed to restore {} ({err}); you can import the .reg file manually via `reg import \"{}\"`",
                entry.id,
                entry.path.display()
            ))),
        }
    }

    fn restore_startup(&self, entry: &UnifiedBackupEntry) -> Result<RescueRestoreReport> {
        let config = AppConfig::load(&self.paths);
        let mut ctx = FixContext::new(self.paths.clone(), config, Edition::detect(&self.paths));
        ctx.dry_run = false;
        ctx.backup = false;
        ctx.backup_dir = self.backup_dir.clone();

        let change = asc_startup::restore_from_backup(&entry.path, &ctx)?;
        Ok(RescueRestoreReport {
            id: entry.id.clone(),
            kind: BackupKind::StartupJson,
            restored: u64::from(change.changed),
            failed: 0,
            bytes_restored: entry.bytes,
            message: change.message,
            errors: Vec::new(),
        })
    }

    fn restore_hosts(&self, entry: &UnifiedBackupEntry) -> Result<RescueRestoreReport> {
        let target = if !self.paths.is_native() {
            self.paths.windows_dir.join("System32/drivers/etc/hosts")
        } else {
            asc_scan::hosts::hosts_path(&self.paths)
        };

        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(AscError::Permission(format!(
                    "refusing to overwrite symlink hosts file {}",
                    target.display()
                )));
            }
        }
        if contains_reference_component(&target) {
            return Err(AscError::Permission(format!(
                "refusing to restore into read-only reference path {}",
                target.display()
            )));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
        }
        let copied = fs::copy(&entry.path, &target).map_err(|e| AscError::io(&target, e))?;
        Ok(RescueRestoreReport {
            id: entry.id.clone(),
            kind: BackupKind::HostsBackup,
            restored: 1,
            failed: 0,
            bytes_restored: copied,
            message: format!("Restored hosts file to {}.", target.display()),
            errors: Vec::new(),
        })
    }
}

fn validate_backup_lookup_id(id: &str) -> Result<()> {
    if id.is_empty() || id.contains('\\') || Path::new(id).is_absolute() {
        return Err(AscError::InvalidData(format!("invalid backup id: {id:?}")));
    }
    if let Some(rest) = id
        .strip_prefix("quarantine_vault/")
        .or_else(|| id.strip_prefix("quarantine/"))
        .or_else(|| id.strip_prefix("sysctl/"))
    {
        if !is_safe_single_segment(rest) {
            return Err(AscError::InvalidData(format!("invalid backup id: {id:?}")));
        }
        return Ok(());
    }
    if !is_safe_single_segment(id) {
        return Err(AscError::InvalidData(format!("invalid backup id: {id:?}")));
    }
    Ok(())
}

fn is_safe_single_segment(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn validate_restore_destination(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(AscError::Permission(
            "restore target must be an absolute path".into(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AscError::Permission(
            "restore target contains parent-dir traversal".into(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AscError::Permission(format!(
                "refusing to overwrite symlink {}",
                path.display()
            )));
        }
    }
    let resolved = canonicalize_with_tail(path);
    for candidate in [path, resolved.as_path()] {
        if contains_reference_component(candidate) {
            return Err(AscError::Permission(
                "refusing to restore into read-only reference/ tree".into(),
            ));
        }
        if is_protected_root(candidate) {
            return Err(AscError::Permission(format!(
                "refusing to restore into protected system root {}",
                candidate.display()
            )));
        }
    }
    Ok(())
}

/// Canonicalize the deepest existing ancestor of `path` and re-append any
/// non-existent tail segments so symlinked parents are validated against their
/// real destination (e.g. rejecting a symlink into `/etc` or `reference/` while
/// allowing legitimate OS/fixture directory symlinks like macOS `/var`).
fn canonicalize_with_tail(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut current = path;
    loop {
        if let Ok(canonical) = fs::canonicalize(current) {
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

fn is_protected_root(path: &Path) -> bool {
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if normalized.is_empty() || normalized == "/" {
        return true;
    }
    // Windows drive root (e.g. `c:` or `c:/`).
    let bytes = normalized.as_bytes();
    if normalized.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    // Critical Windows subtrees on any drive letter (outside `Windows/Temp/`).
    if normalized.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &normalized[2..];
        if rest == "/windows"
            || (rest.starts_with("/windows/") && !rest.starts_with("/windows/temp/"))
            || rest == "/program files"
            || rest.starts_with("/program files/")
            || rest == "/program files (x86)"
            || rest.starts_with("/program files (x86)/")
            || rest == "/programdata"
            || rest == "/users"
        {
            return true;
        }
    }
    // Critical Unix/macOS system subtrees (never restore inside them).
    const PROTECTED_SUBTREES: &[&str] = &[
        "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys",
        "/system",
    ];
    if PROTECTED_SUBTREES
        .iter()
        .any(|root| normalized == *root || normalized.starts_with(&format!("{root}/")))
    {
        return true;
    }
    // Exact top-level directories that must never be overwritten themselves.
    const PROTECTED_EXACT: &[&str] = &[
        "/var",
        "/home",
        "/root",
        "/tmp",
        "/library",
        "/applications",
    ];
    PROTECTED_EXACT.contains(&normalized.as_str())
}

fn modified_time(path: &Path) -> Option<DateTime<Utc>> {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .map(DateTime::<Utc>::from)
}

fn dir_size(path: &Path, depth: usize) -> u64 {
    if depth > 12 {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let Ok(read_dir) = fs::read_dir(path) else {
        return 0;
    };
    read_dir
        .flatten()
        .map(|entry| dir_size(&entry.path(), depth + 1))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::model::{FixAction, ModuleId, ProblemItem};
    use asc_core::util::sha256_hex;

    fn sim_paths(root: &Path) -> AppPaths {
        let paths = AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata").join("AegisCare"),
            local_low_dir: root.join("locallow").join("AegisCare"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("user"),
        };
        paths.ensure_dirs().unwrap();
        fs::create_dir_all(&paths.temp_dir).unwrap();
        fs::create_dir_all(&paths.windows_dir).unwrap();
        paths
    }

    #[test]
    fn discovers_and_restores_all_backup_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let paths = sim_paths(dir.path());
        let backup_dir = paths.backup_dir();
        let rescue = RescueManager::new(paths.clone());

        // 1. Clean file bundle via Cleaner::clean.
        let junk = paths.temp_dir.join("bundle-restore.tmp");
        fs::write(&junk, b"junk-payload-123").unwrap();
        let mut item = ProblemItem::new(ModuleId::JunkFilesClean, "bundle-restore.tmp")
            .with_path(&junk)
            .with_size(16)
            .with_action(FixAction::DeleteFile);
        item.ensure_id();
        let mut fix_ctx = FixContext::new(paths.clone(), AppConfig::default(), Edition::Pro);
        fix_ctx.backup = true;
        fix_ctx.backup_dir = backup_dir.clone();
        let clean_res = asc_clean::Cleaner::clean(&[item], &fix_ctx).unwrap();
        let bundle_id = clean_res.backup_id.expect("file bundle id");
        assert!(!junk.exists());

        // 2. Quarantine bundle.
        let quarantined_orig = paths.temp_dir.join("evil-dropper.exe");
        let q_bytes = b"quarantined-binary-payload";
        let q_dir = backup_dir.join("quarantine").join("q-20261126-001");
        fs::create_dir_all(&q_dir).unwrap();
        fs::write(q_dir.join("evil-dropper.exe.quar"), q_bytes).unwrap();
        let q_manifest = serde_json::json!({
            "id": "q-20261126-001",
            "created_at": Utc::now().to_rfc3339(),
            "original_path": quarantined_orig,
            "quarantined_name": "evil-dropper.exe.quar",
            "sha256": sha256_hex(q_bytes),
            "size": q_bytes.len(),
        });
        fs::write(
            q_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&q_manifest).unwrap(),
        )
        .unwrap();

        // 3. Hosts backup.
        let hosts_target = paths.windows_dir.join("System32/drivers/etc/hosts");
        fs::create_dir_all(hosts_target.parent().unwrap()).unwrap();
        fs::write(&hosts_target, b"127.0.0.1 localhost\n").unwrap();
        fs::write(
            backup_dir.join("hosts.bak"),
            b"127.0.0.1 localhost\n203.0.113.55 update.microsoft.com\n",
        )
        .unwrap();

        // 4. Flat .reg backup (backed by SimRegistry on non-Windows).
        let reg_backup_file = backup_dir.join("RegistryFix_20261126_120000.reg");
        fs::write(
            &reg_backup_file,
            "Windows Registry Editor Version 5.00\r\n\r\n\
             [HKEY_CURRENT_USER\\Software\\AegisTest]\r\n\
             \"Greeting\"=\"Hello\"\r\n",
        )
        .unwrap();

        // 5. Startup JSON backup.
        let sim_startup_path = dir.path().join("startup.json");
        fs::write(
            &sim_startup_path,
            serde_json::json!({
                "items": [{
                    "id": "st-1",
                    "name": "DemoApp",
                    "command": "C:\\Demo\\demo.exe",
                    "location": "hkcu_run",
                    "enabled": false
                }]
            })
            .to_string(),
        )
        .unwrap();
        let startup_backup_file = backup_dir.join("startup-20261126-demo.json");
        let startup_backup = asc_startup::StartupBackup {
            version: 1,
            created_at: Utc::now(),
            action: asc_startup::StartupAction::Disable,
            item: asc_startup::StartupItem {
                id: "st-1".into(),
                name: "DemoApp".into(),
                command: r"C:\Demo\demo.exe".into(),
                args: Vec::new(),
                location: asc_startup::StartupLocation::HkcuRun,
                enabled: true,
                publisher: "Demo".into(),
                signed: false,
                file_exists: false,
                impact: asc_startup::StartupImpact::Low,
                source: asc_startup::StartupSource::Registry,
                native_path: None,
                native_kind: None,
            },
            previous_enabled: true,
            simulation_file: Some(sim_startup_path.clone()),
        };
        fs::write(
            &startup_backup_file,
            serde_json::to_vec_pretty(&startup_backup).unwrap(),
        )
        .unwrap();

        // 6. Sysctl backup.
        fs::write(
            backup_dir.join("sysctl-20261126.conf"),
            b"net.ipv4.tcp_congestion_control=cubic\n",
        )
        .unwrap();

        let listed = rescue.list_backups();
        let kinds: BTreeSet<BackupKind> = listed.iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&BackupKind::FileBundle));
        assert!(kinds.contains(&BackupKind::Quarantine));
        assert!(kinds.contains(&BackupKind::HostsBackup));
        assert!(kinds.contains(&BackupKind::RegistryReg));
        assert!(kinds.contains(&BackupKind::StartupJson));
        assert!(kinds.contains(&BackupKind::SysctlBackup));

        // Restore FileBundle.
        let r1 = rescue.restore_backup(&bundle_id).unwrap();
        assert_eq!(r1.kind, BackupKind::FileBundle);
        assert_eq!(r1.restored, 1);
        assert_eq!(fs::read(&junk).unwrap(), b"junk-payload-123");

        // Restore Quarantine.
        let r2 = rescue.restore_backup("q-20261126-001").unwrap();
        assert_eq!(r2.kind, BackupKind::Quarantine);
        assert_eq!(r2.restored, 1);
        assert_eq!(fs::read(&quarantined_orig).unwrap(), q_bytes);

        // Restore HostsBackup.
        let r3 = rescue.restore_backup("hosts.bak").unwrap();
        assert_eq!(r3.kind, BackupKind::HostsBackup);
        assert_eq!(r3.restored, 1);
        assert!(fs::read_to_string(&hosts_target)
            .unwrap()
            .contains("update.microsoft.com"));

        // Restore StartupJson.
        let r4 = rescue.restore_backup("startup-20261126-demo.json").unwrap();
        assert_eq!(r4.kind, BackupKind::StartupJson);
        assert_eq!(r4.restored, 1);
        assert!(fs::read_to_string(&sim_startup_path)
            .unwrap()
            .contains("\"enabled\": true"));

        // Restore RegistryReg (non-Windows uses SimRegistry at paths).
        #[cfg(not(windows))]
        {
            let r5 = rescue
                .restore_backup("RegistryFix_20261126_120000")
                .unwrap();
            assert_eq!(r5.kind, BackupKind::RegistryReg);
            assert!(r5.restored >= 1);
        }

        // Delete backups safely.
        rescue.delete_backup(&bundle_id).unwrap();
        rescue.delete_backup("q-20261126-001").unwrap();
        rescue.delete_backup("hosts.bak").unwrap();
        rescue.delete_backup("sysctl-20261126.conf").unwrap();
        assert!(rescue.find_backup(&bundle_id).is_err());
        assert!(rescue.find_backup("q-20261126-001").is_err());
        assert!(rescue.find_backup("hosts.bak").is_err());
    }

    #[test]
    fn rejects_traversal_and_protected_quarantine_targets() {
        let dir = tempfile::tempdir().unwrap();
        let paths = sim_paths(dir.path());
        let rescue = RescueManager::new(paths.clone());

        assert!(rescue.delete_backup("../outside").is_err());
        assert!(rescue.restore_backup("../../etc/passwd").is_err());

        let q_dir = paths.backup_dir().join("quarantine").join("q-bad");
        fs::create_dir_all(&q_dir).unwrap();
        fs::write(q_dir.join("payload.bin"), b"bad").unwrap();
        let manifest = serde_json::json!({
            "id": "q-bad",
            "original_path": "/bin/sh",
            "quarantined_name": "payload.bin",
            "size": 3,
        });
        fs::write(
            q_dir.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let report = rescue.restore_backup("q-bad").unwrap();
        assert_eq!(report.restored, 0);
        assert_eq!(report.failed, 1);

        // Protected subtrees must be rejected across Unix, macOS, and Windows paths.
        for blocked in [
            "/etc/passwd",
            "/usr/local/bin/dropper",
            "/lib/systemd/evil.so",
            "/lib64/evil.so",
            "/System/Library/evil.dylib",
            r"C:\Windows\System32\evil.dll",
            r"D:\Windows\evil.exe",
            r"C:\Program Files\App\evil.dll",
            r"C:\Program Files (x86)\App\evil.dll",
        ] {
            assert!(
                is_protected_root(Path::new(blocked)),
                "expected protected subtree rejection for {blocked}"
            );
        }
        assert!(
            !is_protected_root(Path::new(r"C:\Windows\Temp\safe.tmp")),
            "Windows Temp files should remain restorable"
        );

        let q_etc = paths.backup_dir().join("quarantine").join("q-etc");
        fs::create_dir_all(&q_etc).unwrap();
        fs::write(q_etc.join("passwd.quar"), b"bad").unwrap();
        fs::write(
            q_etc.join("manifest.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "id": "q-etc",
                "original_path": "/etc/passwd",
                "quarantined_name": "passwd.quar",
                "size": 3,
            }))
            .unwrap(),
        )
        .unwrap();
        let etc_report = rescue.restore_backup("q-etc").unwrap();
        assert_eq!(etc_report.restored, 0);
        assert_eq!(etc_report.failed, 1);
    }
}
