use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::hash::sha256_file;
use crate::util::is_safe_relative;

pub const MANIFEST_SCHEMA: u32 = 1;
pub const MANIFEST_NAME: &str = "manifest.json";

/// One staged resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    /// Path relative to the resource root, always using `/`.
    pub path: String,
    /// Path of the original file, relative to the repository when possible.
    pub source: String,
    pub bytes: u64,
    pub sha256: String,
    /// `language`, `toolbox-language`, `config`, `update`, `skin`,
    /// `adblock-db`, `adblock-js`, `native-messaging` or `database`.
    pub kind: String,
    /// True for the bundled database seed files, which runtime code must treat
    /// as read-only input.
    pub read_only: bool,
}

/// `resources/manifest.json` written by `xtask stage-resources`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceManifest {
    pub schema: u32,
    pub generator: String,
    pub generated_at: String,
    /// Descriptive product version this resource set targets, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    /// Source root, relative to the repository when possible.
    pub source_root: String,
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestIssue {
    pub path: String,
    pub problem: String,
}

impl ResourceManifest {
    pub fn new(source_root: impl Into<String>, product_version: Option<String>) -> Self {
        Self {
            schema: MANIFEST_SCHEMA,
            generator: format!("xtask {}", crate::XTASK_VERSION),
            generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            product_version,
            source_root: source_root.into(),
            files: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path).with_context(|| format!("reading manifest {}", path.display()))?;
        let manifest: ResourceManifest = serde_json::from_slice(&raw)
            .with_context(|| format!("parsing manifest {}", path.display()))?;
        if manifest.schema != MANIFEST_SCHEMA {
            bail!(
                "unsupported manifest schema {} in {} (expected {})",
                manifest.schema,
                path.display(),
                MANIFEST_SCHEMA
            );
        }
        Ok(manifest)
    }

    pub fn load_optional(path: &Path) -> Result<Option<Self>> {
        if !path.is_file() {
            return Ok(None);
        }
        Self::load(path).map(Some)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let mut json = serde_json::to_string_pretty(self).context("serialising manifest")?;
        json.push('\n');
        fs::write(path, json).with_context(|| format!("writing manifest {}", path.display()))
    }

    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|file| file.bytes).sum()
    }

    pub fn paths(&self) -> BTreeSet<&str> {
        self.files.iter().map(|file| file.path.as_str()).collect()
    }

    /// Check every manifest entry against the files actually on disk.
    pub fn verify(&self, resources_root: &Path) -> Result<Vec<ManifestIssue>> {
        let mut issues = Vec::new();
        for entry in &self.files {
            let relative = Path::new(&entry.path);
            if !is_safe_relative(relative) {
                issues.push(ManifestIssue {
                    path: entry.path.clone(),
                    problem: "unsafe path in manifest".to_string(),
                });
                continue;
            }
            let absolute = resources_root.join(relative);
            if !absolute.is_file() {
                issues.push(ManifestIssue {
                    path: entry.path.clone(),
                    problem: "missing file".to_string(),
                });
                continue;
            }
            let metadata = fs::metadata(&absolute)
                .with_context(|| format!("reading metadata for {}", absolute.display()))?;
            if metadata.len() != entry.bytes {
                issues.push(ManifestIssue {
                    path: entry.path.clone(),
                    problem: format!(
                        "size mismatch: manifest {}, disk {}",
                        entry.bytes,
                        metadata.len()
                    ),
                });
                continue;
            }
            let digest = sha256_file(&absolute)?;
            if digest != entry.sha256 {
                issues.push(ManifestIssue {
                    path: entry.path.clone(),
                    problem: "sha256 mismatch".to_string(),
                });
            }
        }
        Ok(issues)
    }

    pub fn sorted_files(&self) -> Vec<&ManifestFile> {
        let mut files: Vec<_> = self.files.iter().collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        files
    }

    pub fn by_kind(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for file in &self.files {
            *counts.entry(file.kind.as_str()).or_insert(0) += 1;
        }
        counts
    }
}

/// Build one manifest entry from a file that already exists under
/// `resources_root`.
pub fn build_entry(
    resources_root: &Path,
    relative: &Path,
    source: impl Into<String>,
    kind: &str,
    read_only: bool,
) -> Result<ManifestFile> {
    let staged = resources_root.join(relative);
    let metadata = fs::metadata(&staged)
        .with_context(|| format!("reading staged file {}", staged.display()))?;
    Ok(ManifestFile {
        path: relative.to_string_lossy().replace('\\', "/"),
        source: source.into(),
        bytes: metadata.len(),
        sha256: sha256_file(&staged)?,
        kind: kind.to_string(),
        read_only,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256_bytes;

    fn manifest_for(root: &Path, path: &str, bytes: u64) -> ResourceManifest {
        let mut manifest = ResourceManifest::new("reference/asc", Some("20.0.1.256".into()));
        manifest.files.push(ManifestFile {
            path: path.to_string(),
            source: format!("reference/asc/{path}"),
            bytes,
            sha256: sha256_file(&root.join(path)).expect("hash"),
            kind: "config".into(),
            read_only: false,
        });
        manifest
    }

    #[test]
    fn manifest_round_trips_and_hashes() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("Common.ini"), b"[Main]\r\nA=1\r\n").expect("write");
        let manifest = manifest_for(dir.path(), "Common.ini", 13);
        assert_eq!(manifest.files[0].sha256, sha256_bytes(b"[Main]\r\nA=1\r\n"));

        let path = dir.path().join(MANIFEST_NAME);
        manifest.save(&path).expect("save");
        let loaded = ResourceManifest::load(&path).expect("load");
        assert_eq!(loaded, manifest);
        assert!(loaded.verify(dir.path()).expect("verify").is_empty());
    }

    #[test]
    fn verify_detects_tampering_and_missing_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("a.ini"), b"abc").expect("write");
        let mut manifest = manifest_for(dir.path(), "a.ini", 3);
        manifest.files.push(ManifestFile {
            path: "missing.ini".into(),
            source: "reference/asc/missing.ini".into(),
            bytes: 1,
            sha256: sha256_bytes(b"x"),
            kind: "config".into(),
            read_only: false,
        });

        assert_eq!(manifest.verify(dir.path()).expect("verify").len(), 1);
        manifest.files.pop();
        fs::write(dir.path().join("a.ini"), b"changed").expect("write");
        let issues = manifest.verify(dir.path()).expect("verify");
        assert_eq!(issues.len(), 1);
        assert!(issues[0].problem.contains("size mismatch"));

        fs::write(dir.path().join("a.ini"), b"abd").expect("write");
        let issues = manifest.verify(dir.path()).expect("verify");
        assert_eq!(issues.len(), 1);
        assert!(issues[0].problem.contains("sha256"));
    }

    #[test]
    fn manifest_rejects_unsafe_paths() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut manifest = ResourceManifest::new("reference/asc", None);
        manifest.files.push(ManifestFile {
            path: "../escape.ini".into(),
            source: "reference/asc/escape.ini".into(),
            bytes: 0,
            sha256: sha256_bytes(b""),
            kind: "config".into(),
            read_only: false,
        });
        let issues = manifest.verify(dir.path()).expect("verify");
        assert_eq!(issues.len(), 1);
        assert!(issues[0].problem.contains("unsafe"));
    }
}
