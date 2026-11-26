//! Encrypted, non-executable malware Quarantine Vault stored below
//! `paths.backup_dir().join("quarantine_vault")`.

use std::fs;
use std::path::{Path, PathBuf};

use asc_core::util::sha256_hex;
use asc_core::{AppPaths, AscError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    aead_open, aead_seal, hex_decode, hex_encode, random_bytes, zeroize, KEY_LEN, NONCE_LEN,
};
use crate::safety::{
    atomic_write_private, set_private_dir_permissions, validate_id, validate_restore_target,
    validate_source_file,
};

const KEY_FILE: &str = "vault.key";
const BLOBS_DIR: &str = "blobs";
const RECORDS_DIR: &str = "records";

/// Metadata record for one quarantined file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub original_path: PathBuf,
    pub threat_name: String,
    pub sha256: String,
    pub size: u64,
    pub vault_file: String,
    pub restored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuarantineBlobEnvelope {
    version: u32,
    nonce_hex: String,
    sealed_hex: String,
}

/// Encrypted quarantine container preventing quarantined payloads from executing
/// or triggering host AV false positives.
#[derive(Debug, Clone)]
pub struct QuarantineVault {
    root: PathBuf,
}

impl QuarantineVault {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Standard quarantine vault location under `paths.backup_dir().join("quarantine_vault")`.
    pub fn for_paths(paths: &AppPaths) -> Self {
        Self::new(paths.backup_dir().join("quarantine_vault"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Encrypt and quarantine `src`, writing a non-executable encrypted blob and
    /// metadata record before removing the original file.
    pub fn quarantine_file(
        &self,
        src: impl AsRef<Path>,
        threat_name: impl Into<String>,
    ) -> Result<QuarantineEntry> {
        let src = src.as_ref();
        validate_source_file(src)?;
        self.ensure_layout()?;

        let mut key = self.load_or_create_key()?;
        let plaintext = fs::read(src).map_err(|e| AscError::io(src, e))?;
        let digest = sha256_hex(&plaintext);
        let size = plaintext.len() as u64;
        let original_path = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());

        let rand_id = random_bytes::<10>()?;
        let id = format!(
            "q-{}-{}",
            Utc::now().format("%Y%m%d%H%M%S"),
            hex_encode(&rand_id)
        );
        let nonce = random_bytes::<NONCE_LEN>()?;
        let aad = format!("aegis-quarantine-vault:{id}");
        let sealed = aead_seal(&key, &nonce, aad.as_bytes(), &plaintext);
        zeroize(&mut key);

        let vault_file = format!("{id}.qenc");
        let blob_path = self.root.join(BLOBS_DIR).join(&vault_file);
        let env = QuarantineBlobEnvelope {
            version: 1,
            nonce_hex: hex_encode(&nonce),
            sealed_hex: hex_encode(&sealed),
        };
        let encoded = serde_json::to_vec(&env)
            .map_err(|e| AscError::InvalidData(format!("serialize quarantine blob: {e}")))?;
        atomic_write_private(&blob_path, &encoded)?;

        let entry = QuarantineEntry {
            id: id.clone(),
            created_at: Utc::now(),
            original_path,
            threat_name: threat_name.into(),
            sha256: digest,
            size,
            vault_file,
            restored: false,
        };
        let record_path = self.record_path(&id);
        let record_json = serde_json::to_vec_pretty(&entry)
            .map_err(|e| AscError::InvalidData(format!("serialize quarantine record: {e}")))?;
        if let Err(err) = atomic_write_private(&record_path, &record_json) {
            let _ = fs::remove_file(&blob_path);
            return Err(err);
        }

        fs::remove_file(src).map_err(|e| AscError::io(src, e))?;
        Ok(entry)
    }

    /// Decrypt and restore quarantined item `id` back to its recorded `original_path`,
    /// rejecting symlinks, `..` traversal, `reference/`, and protected OS roots.
    pub fn restore_file(&self, id: &str) -> Result<PathBuf> {
        validate_id(id)?;
        let record_path = self.record_path(id);
        let raw = fs::read_to_string(&record_path).map_err(|e| AscError::io(&record_path, e))?;
        let mut entry: QuarantineEntry = serde_json::from_str(&raw)
            .map_err(|e| AscError::InvalidData(format!("invalid quarantine record {id}: {e}")))?;

        validate_restore_target(&entry.original_path)?;
        validate_id(&entry.vault_file)?;

        let blob_path = self.root.join(BLOBS_DIR).join(&entry.vault_file);
        let blob_raw = fs::read_to_string(&blob_path).map_err(|e| AscError::io(&blob_path, e))?;
        let env: QuarantineBlobEnvelope = serde_json::from_str(&blob_raw)
            .map_err(|e| AscError::InvalidData(format!("invalid quarantine blob {id}: {e}")))?;
        let nonce: [u8; NONCE_LEN] = hex_decode(&env.nonce_hex)?
            .try_into()
            .map_err(|_| AscError::InvalidData("invalid quarantine nonce length".into()))?;
        let sealed = hex_decode(&env.sealed_hex)?;

        let mut key = self.load_key()?;
        let aad = format!("aegis-quarantine-vault:{}", entry.id);
        let plain_res = aead_open(&key, &nonce, aad.as_bytes(), &sealed);
        zeroize(&mut key);
        let plain = plain_res?;

        let actual_sha = sha256_hex(&plain);
        if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
            return Err(AscError::InvalidData(format!(
                "SHA-256 mismatch restoring quarantine entry {id}"
            )));
        }

        if let Some(parent) = entry.original_path.parent() {
            fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
        }
        fs::write(&entry.original_path, &plain)
            .map_err(|e| AscError::io(&entry.original_path, e))?;

        entry.restored = true;
        let updated = serde_json::to_vec_pretty(&entry)
            .map_err(|e| AscError::InvalidData(format!("serialize quarantine record: {e}")))?;
        let _ = atomic_write_private(&record_path, &updated);

        Ok(entry.original_path)
    }

    /// List all quarantined entries, newest first.
    pub fn list_entries(&self) -> Result<Vec<QuarantineEntry>> {
        let dir = self.root.join(RECORDS_DIR);
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| AscError::io(&dir, e))? {
            let entry = entry.map_err(|e| AscError::io(&dir, e))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(record) = serde_json::from_str::<QuarantineEntry>(&raw) {
                    out.push(record);
                }
            }
        }
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Permanently delete both the encrypted blob and metadata record for `id`.
    pub fn delete_entry(&self, id: &str) -> Result<()> {
        validate_id(id)?;
        let record_path = self.record_path(id);
        let raw = fs::read_to_string(&record_path).map_err(|e| AscError::io(&record_path, e))?;
        let entry: QuarantineEntry = serde_json::from_str(&raw)
            .map_err(|e| AscError::InvalidData(format!("invalid quarantine record {id}: {e}")))?;
        validate_id(&entry.vault_file)?;
        let blob_path = self.root.join(BLOBS_DIR).join(&entry.vault_file);
        if blob_path.exists() {
            fs::remove_file(&blob_path).map_err(|e| AscError::io(&blob_path, e))?;
        }
        fs::remove_file(&record_path).map_err(|e| AscError::io(&record_path, e))?;
        Ok(())
    }

    fn record_path(&self, id: &str) -> PathBuf {
        self.root.join(RECORDS_DIR).join(format!("{id}.json"))
    }

    fn ensure_layout(&self) -> Result<()> {
        for dir in [
            self.root.clone(),
            self.root.join(BLOBS_DIR),
            self.root.join(RECORDS_DIR),
        ] {
            fs::create_dir_all(&dir).map_err(|e| AscError::io(&dir, e))?;
            set_private_dir_permissions(&dir);
        }
        Ok(())
    }

    fn load_or_create_key(&self) -> Result<[u8; KEY_LEN]> {
        let key_path = self.root.join(KEY_FILE);
        if key_path.is_file() {
            return self.load_key();
        }
        let key = random_bytes::<KEY_LEN>()?;
        atomic_write_private(&key_path, hex_encode(&key).as_bytes())?;
        Ok(key)
    }

    fn load_key(&self) -> Result<[u8; KEY_LEN]> {
        let key_path = self.root.join(KEY_FILE);
        let raw = fs::read_to_string(&key_path).map_err(|e| AscError::io(&key_path, e))?;
        let mut decoded = hex_decode(&raw)?;
        let key: [u8; KEY_LEN] = decoded
            .clone()
            .try_into()
            .map_err(|_| AscError::InvalidData("invalid quarantine vault key length".into()))?;
        zeroize(&mut decoded);
        Ok(key)
    }
}
