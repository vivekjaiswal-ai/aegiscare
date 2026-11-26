//! Passphrase-protected encrypted Safe Folder vault backed by ChaCha20-Poly1305
//! and PBKDF2-HMAC-SHA256.

use std::fs;
use std::path::{Path, PathBuf};

use asc_core::util::sha256_hex;
use asc_core::{AscError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    aead_open, aead_seal, format_recovery_key, hex_decode, hex_encode, pbkdf2_hmac_sha256,
    random_bytes, zeroize, KEY_LEN, NONCE_LEN, PBKDF2_ITERATIONS,
};
use crate::safety::{
    atomic_write_private, set_private_dir_permissions, validate_id, validate_restore_target,
    validate_source_file,
};

const HEADER_FILE: &str = "vault.header.json";
const INDEX_FILE: &str = "index.enc";
const BLOBS_DIR: &str = "blobs";

const AAD_HEADER_VERIFY: &[u8] = b"aegis-safe-folder-verify-v1";
const AAD_WRAP_PASSPHRASE: &[u8] = b"aegis-safe-folder-wrap-passphrase-v1";
const AAD_WRAP_RECOVERY: &[u8] = b"aegis-safe-folder-wrap-recovery-v1";
const AAD_INDEX: &[u8] = b"aegis-safe-folder-index-v1";
const VERIFY_PLAINTEXT: &[u8] = b"AEGIS-SAFE-FOLDER-V1-VERIFIED";

/// Public unencrypted vault header containing KDF parameters, verification tag,
/// and AEAD-wrapped master key copies.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultHeader {
    version: u32,
    kdf: String,
    iterations: u32,
    salt_hex: String,
    verify_nonce_hex: String,
    verify_sealed_hex: String,
    passphrase_wrap_nonce_hex: String,
    passphrase_wrapped_key_hex: String,
    recovery_wrap_nonce_hex: String,
    recovery_wrapped_key_hex: String,
    created_at: DateTime<Utc>,
}

/// Encrypted envelope stored on disk for `index.enc` and each blob `<id>.enc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedEnvelope {
    version: u32,
    nonce_hex: String,
    sealed_hex: String,
}

/// Metadata for one file stored inside [`SafeFolderVault`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    pub id: String,
    pub original_path: PathBuf,
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
    pub added_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VaultIndex {
    version: u32,
    items: Vec<VaultItem>,
}

/// Summary returned by [`SafeFolderVault::verify_integrity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultIntegrityReport {
    pub total_items: usize,
    pub verified_items: usize,
    pub corrupted_items: Vec<String>,
    pub healthy: bool,
}

/// Passphrase- and recovery-key-protected encrypted folder vault.
pub struct SafeFolderVault {
    root: PathBuf,
    master_key: Option<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for SafeFolderVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafeFolderVault")
            .field("root", &self.root)
            .field("unlocked", &self.master_key.is_some())
            .finish()
    }
}

impl Drop for SafeFolderVault {
    fn drop(&mut self) {
        self.lock();
    }
}

impl SafeFolderVault {
    /// Initialize a new encrypted vault at `root` protected by `passphrase`.
    ///
    /// Returns `(unlocked_vault, recovery_key)` where `recovery_key` is a
    /// dashed uppercase hex key capable of unlocking the vault if the
    /// passphrase is forgotten.
    pub fn init(root: impl Into<PathBuf>, passphrase: &str) -> Result<(Self, String)> {
        if passphrase.is_empty() {
            return Err(AscError::InvalidData(
                "vault passphrase must not be empty".into(),
            ));
        }
        let root = root.into();
        let header_path = root.join(HEADER_FILE);
        if header_path.exists() {
            return Err(AscError::InvalidData(format!(
                "vault already initialized at {}",
                root.display()
            )));
        }
        fs::create_dir_all(root.join(BLOBS_DIR)).map_err(|e| AscError::io(&root, e))?;
        set_private_dir_permissions(&root);
        set_private_dir_permissions(&root.join(BLOBS_DIR));

        let mut master_key = random_bytes::<KEY_LEN>()?;
        let mut recovery_key = random_bytes::<KEY_LEN>()?;
        let salt = random_bytes::<32>()?;
        let mut kek = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, PBKDF2_ITERATIONS);

        let verify_nonce = random_bytes::<NONCE_LEN>()?;
        let verify_sealed = aead_seal(&kek, &verify_nonce, AAD_HEADER_VERIFY, VERIFY_PLAINTEXT);

        let pass_wrap_nonce = random_bytes::<NONCE_LEN>()?;
        let pass_wrapped = aead_seal(&kek, &pass_wrap_nonce, AAD_WRAP_PASSPHRASE, &master_key);

        let rec_wrap_nonce = random_bytes::<NONCE_LEN>()?;
        let rec_wrapped = aead_seal(
            &recovery_key,
            &rec_wrap_nonce,
            AAD_WRAP_RECOVERY,
            &master_key,
        );

        let recovery_str = format_recovery_key(&recovery_key);
        zeroize(&mut kek);
        zeroize(&mut recovery_key);

        let header = VaultHeader {
            version: 1,
            kdf: "pbkdf2-hmac-sha256".into(),
            iterations: PBKDF2_ITERATIONS,
            salt_hex: hex_encode(&salt),
            verify_nonce_hex: hex_encode(&verify_nonce),
            verify_sealed_hex: hex_encode(&verify_sealed),
            passphrase_wrap_nonce_hex: hex_encode(&pass_wrap_nonce),
            passphrase_wrapped_key_hex: hex_encode(&pass_wrapped),
            recovery_wrap_nonce_hex: hex_encode(&rec_wrap_nonce),
            recovery_wrapped_key_hex: hex_encode(&rec_wrapped),
            created_at: Utc::now(),
        };
        let header_json = serde_json::to_vec_pretty(&header)
            .map_err(|e| AscError::InvalidData(format!("serialize vault header: {e}")))?;
        atomic_write_private(&header_path, &header_json)?;

        let vault = Self {
            root,
            master_key: Some(master_key),
        };
        zeroize(&mut master_key);

        vault.save_index(&VaultIndex {
            version: 1,
            items: Vec::new(),
        })?;

        Ok((vault, recovery_str))
    }

    /// Open an existing vault in the locked state. Call [`SafeFolderVault::unlock`]
    /// before reading or mutating files.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let header_path = root.join(HEADER_FILE);
        if !header_path.is_file() {
            return Err(AscError::NotFound(format!(
                "vault header not found at {}",
                header_path.display()
            )));
        }
        Ok(Self {
            root,
            master_key: None,
        })
    }

    /// True when `root` already contains an initialized Safe Folder header.
    pub fn is_initialized(root: impl AsRef<Path>) -> bool {
        root.as_ref().join(HEADER_FILE).is_file()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    /// Unlock the vault using its passphrase, verifying the header AEAD tag.
    pub fn unlock(&mut self, passphrase: &str) -> Result<()> {
        let header = self.read_header()?;
        let salt = hex_decode(&header.salt_hex)?;
        let verify_nonce: [u8; NONCE_LEN] = hex_decode(&header.verify_nonce_hex)?
            .try_into()
            .map_err(|_| AscError::InvalidData("invalid header verify nonce length".into()))?;
        let verify_sealed = hex_decode(&header.verify_sealed_hex)?;
        let wrap_nonce: [u8; NONCE_LEN] = hex_decode(&header.passphrase_wrap_nonce_hex)?
            .try_into()
            .map_err(|_| AscError::InvalidData("invalid header wrap nonce length".into()))?;
        let wrapped = hex_decode(&header.passphrase_wrapped_key_hex)?;

        let mut kek = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, header.iterations);
        let verified = aead_open(&kek, &verify_nonce, AAD_HEADER_VERIFY, &verify_sealed);
        let unwrap_res = match verified {
            Ok(plain) if plain.as_slice() == VERIFY_PLAINTEXT => {
                aead_open(&kek, &wrap_nonce, AAD_WRAP_PASSPHRASE, &wrapped)
            }
            Ok(_) => Err(AscError::Permission("invalid vault passphrase".into())),
            Err(_) => Err(AscError::Permission("invalid vault passphrase".into())),
        };
        zeroize(&mut kek);

        let mut key_vec = unwrap_res?;
        let master: [u8; KEY_LEN] = key_vec
            .clone()
            .try_into()
            .map_err(|_| AscError::InvalidData("invalid unwrapped master key length".into()))?;
        zeroize(&mut key_vec);

        self.lock();
        self.master_key = Some(master);
        Ok(())
    }

    /// Unlock the vault using the dashed hex recovery key returned by [`SafeFolderVault::init`].
    pub fn unlock_with_recovery_key(&mut self, recovery_key: &str) -> Result<()> {
        let header = self.read_header()?;
        let mut rec_vec = hex_decode(recovery_key)?;
        let mut rec_key: [u8; KEY_LEN] = rec_vec
            .clone()
            .try_into()
            .map_err(|_| AscError::Permission("invalid recovery key length".into()))?;
        zeroize(&mut rec_vec);

        let wrap_nonce: [u8; NONCE_LEN] =
            hex_decode(&header.recovery_wrap_nonce_hex)?
                .try_into()
                .map_err(|_| AscError::InvalidData("invalid recovery wrap nonce length".into()))?;
        let wrapped = hex_decode(&header.recovery_wrapped_key_hex)?;

        let unwrap_res = aead_open(&rec_key, &wrap_nonce, AAD_WRAP_RECOVERY, &wrapped)
            .map_err(|_| AscError::Permission("invalid vault recovery key".into()));
        zeroize(&mut rec_key);

        let mut key_vec = unwrap_res?;
        let master: [u8; KEY_LEN] = key_vec
            .clone()
            .try_into()
            .map_err(|_| AscError::InvalidData("invalid unwrapped master key length".into()))?;
        zeroize(&mut key_vec);

        self.lock();
        self.master_key = Some(master);
        Ok(())
    }

    /// Lock the vault and zeroize the in-memory master key.
    pub fn lock(&mut self) {
        if let Some(mut key) = self.master_key.take() {
            zeroize(&mut key);
        }
    }

    /// Encrypt `src` into the vault with a fresh random 96-bit nonce, update the
    /// encrypted index, and remove the plaintext source file safely.
    pub fn add_file(&mut self, src: impl AsRef<Path>) -> Result<VaultItem> {
        let key = self.require_key()?;
        let src = src.as_ref();
        validate_source_file(src)?;

        let plaintext = fs::read(src).map_err(|e| AscError::io(src, e))?;
        let digest = sha256_hex(&plaintext);
        let size = plaintext.len() as u64;
        let file_name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unnamed".into());
        let original_path = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());

        let rand_id = random_bytes::<12>()?;
        let id = format!(
            "item-{}-{}",
            Utc::now().format("%Y%m%d%H%M%S"),
            hex_encode(&rand_id)
        );
        let nonce = random_bytes::<NONCE_LEN>()?;
        let aad = format!("aegis-safe-folder-blob:{id}");
        let sealed = aead_seal(&key, &nonce, aad.as_bytes(), &plaintext);

        let envelope = EncryptedEnvelope {
            version: 1,
            nonce_hex: hex_encode(&nonce),
            sealed_hex: hex_encode(&sealed),
        };
        let blob_path = self.blob_path(&id);
        let blob_json = serde_json::to_vec(&envelope)
            .map_err(|e| AscError::InvalidData(format!("serialize blob envelope: {e}")))?;
        atomic_write_private(&blob_path, &blob_json)?;

        let item = VaultItem {
            id: id.clone(),
            original_path,
            file_name,
            size,
            sha256: digest,
            added_at: Utc::now(),
        };

        let mut index = self.load_index()?;
        index.items.push(item.clone());
        if let Err(err) = self.save_index(&index) {
            let _ = fs::remove_file(&blob_path);
            return Err(err);
        }

        // Plaintext removal happens strictly AFTER both encrypted blob and
        // encrypted index are persisted cleanly on disk.
        fs::remove_file(src).map_err(|e| AscError::io(src, e))?;

        Ok(item)
    }

    /// Decrypt vault item `id` and write it to `dest`, verifying AEAD tag and SHA-256.
    pub fn extract_file(&self, id: &str, dest: impl AsRef<Path>) -> Result<PathBuf> {
        validate_id(id)?;
        let key = self.require_key()?;
        let dest = dest.as_ref();
        validate_restore_target(dest)?;

        let index = self.load_index()?;
        let item = index
            .items
            .iter()
            .find(|entry| entry.id == id)
            .ok_or_else(|| AscError::NotFound(format!("vault item {id} was not found")))?;

        let plaintext = self.decrypt_blob(&key, item)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
        }
        fs::write(dest, &plaintext).map_err(|e| AscError::io(dest, e))?;
        Ok(dest.to_path_buf())
    }

    /// Permanently delete vault item `id` from both the encrypted index and blob store.
    pub fn remove_item(&mut self, id: &str) -> Result<VaultItem> {
        validate_id(id)?;
        let _ = self.require_key()?;
        let mut index = self.load_index()?;
        let pos = index
            .items
            .iter()
            .position(|entry| entry.id == id)
            .ok_or_else(|| AscError::NotFound(format!("vault item {id} was not found")))?;
        let removed = index.items.remove(pos);
        self.save_index(&index)?;
        let blob_path = self.blob_path(id);
        if blob_path.exists() {
            fs::remove_file(&blob_path).map_err(|e| AscError::io(&blob_path, e))?;
        }
        Ok(removed)
    }

    /// List all items stored in the encrypted vault index.
    pub fn list_items(&self) -> Result<Vec<VaultItem>> {
        let _ = self.require_key()?;
        Ok(self.load_index()?.items)
    }

    /// Verify the AEAD authentication tag and SHA-256 hash of every vault item.
    pub fn verify_integrity(&self) -> Result<VaultIntegrityReport> {
        let key = self.require_key()?;
        let index = self.load_index()?;
        let mut verified = 0usize;
        let mut corrupted = Vec::new();

        for item in &index.items {
            match self.decrypt_blob(&key, item) {
                Ok(_) => verified += 1,
                Err(_) => corrupted.push(item.id.clone()),
            }
        }

        Ok(VaultIntegrityReport {
            total_items: index.items.len(),
            verified_items: verified,
            healthy: corrupted.is_empty(),
            corrupted_items: corrupted,
        })
    }

    fn require_key(&self) -> Result<[u8; KEY_LEN]> {
        self.master_key
            .ok_or_else(|| AscError::Permission("vault is locked; unlock before access".into()))
    }

    fn read_header(&self) -> Result<VaultHeader> {
        let path = self.root.join(HEADER_FILE);
        let raw = fs::read_to_string(&path).map_err(|e| AscError::io(&path, e))?;
        serde_json::from_str(&raw)
            .map_err(|e| AscError::InvalidData(format!("invalid vault header: {e}")))
    }

    fn blob_path(&self, id: &str) -> PathBuf {
        self.root.join(BLOBS_DIR).join(format!("{id}.enc"))
    }

    fn load_index(&self) -> Result<VaultIndex> {
        let key = self.require_key()?;
        let path = self.root.join(INDEX_FILE);
        let raw = fs::read_to_string(&path).map_err(|e| AscError::io(&path, e))?;
        let env: EncryptedEnvelope = serde_json::from_str(&raw)
            .map_err(|e| AscError::InvalidData(format!("invalid vault index envelope: {e}")))?;
        let nonce: [u8; NONCE_LEN] = hex_decode(&env.nonce_hex)?
            .try_into()
            .map_err(|_| AscError::InvalidData("invalid index nonce length".into()))?;
        let sealed = hex_decode(&env.sealed_hex)?;
        let plain = aead_open(&key, &nonce, AAD_INDEX, &sealed)?;
        serde_json::from_slice(&plain)
            .map_err(|e| AscError::InvalidData(format!("corrupt vault index JSON: {e}")))
    }

    fn save_index(&self, index: &VaultIndex) -> Result<()> {
        let key = self.require_key()?;
        let plain = serde_json::to_vec(index)
            .map_err(|e| AscError::InvalidData(format!("serialize vault index: {e}")))?;
        let nonce = random_bytes::<NONCE_LEN>()?;
        let sealed = aead_seal(&key, &nonce, AAD_INDEX, &plain);
        let env = EncryptedEnvelope {
            version: 1,
            nonce_hex: hex_encode(&nonce),
            sealed_hex: hex_encode(&sealed),
        };
        let encoded = serde_json::to_vec(&env)
            .map_err(|e| AscError::InvalidData(format!("serialize index envelope: {e}")))?;
        atomic_write_private(&self.root.join(INDEX_FILE), &encoded)
    }

    fn decrypt_blob(&self, key: &[u8; KEY_LEN], item: &VaultItem) -> Result<Vec<u8>> {
        let path = self.blob_path(&item.id);
        let raw = fs::read_to_string(&path).map_err(|e| AscError::io(&path, e))?;
        let env: EncryptedEnvelope = serde_json::from_str(&raw)
            .map_err(|e| AscError::InvalidData(format!("invalid blob envelope: {e}")))?;
        let nonce: [u8; NONCE_LEN] = hex_decode(&env.nonce_hex)?
            .try_into()
            .map_err(|_| AscError::InvalidData("invalid blob nonce length".into()))?;
        let sealed = hex_decode(&env.sealed_hex)?;
        let aad = format!("aegis-safe-folder-blob:{}", item.id);
        let plain = aead_open(key, &nonce, aad.as_bytes(), &sealed)?;
        let actual_sha = sha256_hex(&plain);
        if !actual_sha.eq_ignore_ascii_case(&item.sha256) {
            return Err(AscError::InvalidData(format!(
                "SHA-256 mismatch for vault item {}",
                item.id
            )));
        }
        Ok(plain)
    }
}
