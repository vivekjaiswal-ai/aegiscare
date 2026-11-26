//! `asc-vault` — Encrypted Safe Folder Vault and non-executable Quarantine
//! Vault powered by pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD and
//! PBKDF2-HMAC-SHA256 (100,000 iterations).

pub mod crypto;
pub mod quarantine;
pub mod safe_folder;
mod safety;

pub use crypto::{
    aead_decrypt_detached, aead_encrypt_detached, aead_open, aead_seal, chacha20_block,
    chacha20_xor, hmac_sha256, pbkdf2_hmac_sha256, poly1305_mac, random_bytes, KEY_LEN, NONCE_LEN,
    PBKDF2_ITERATIONS, TAG_LEN,
};
pub use quarantine::{QuarantineEntry, QuarantineVault};
pub use safe_folder::{SafeFolderVault, VaultIntegrityReport, VaultItem};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn safe_folder_vault_round_trip_recovery_tamper_and_wrong_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let vault_root = dir.path().join("safe-vault");
        let secret_src = dir.path().join("tax-return.txt");
        let payload = b"confidential-tax-data-2026-aegiscare";
        fs::write(&secret_src, payload).unwrap();

        // Init vault & add file.
        let (mut vault, recovery_key) =
            SafeFolderVault::init(&vault_root, "correct-horse-battery-staple").unwrap();
        assert!(vault.is_unlocked());
        assert!(recovery_key.contains('-'));

        let item = vault.add_file(&secret_src).unwrap();
        assert!(!secret_src.exists(), "plaintext source must be removed");
        assert_eq!(item.file_name, "tax-return.txt");
        assert_eq!(item.size, payload.len() as u64);

        // Verify integrity and list items.
        let listed = vault.list_items().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, item.id);
        let integrity = vault.verify_integrity().unwrap();
        assert!(integrity.healthy);
        assert_eq!(integrity.verified_items, 1);

        // Lock vault -> operations must fail while locked.
        vault.lock();
        assert!(!vault.is_unlocked());
        assert!(vault.list_items().is_err());

        // Re-open locked -> wrong passphrase must be rejected.
        let mut reopened = SafeFolderVault::open(&vault_root).unwrap();
        assert!(reopened.unlock("wrong-passphrase").is_err());
        assert!(!reopened.is_unlocked());

        // Unlock with correct passphrase and extract.
        reopened.unlock("correct-horse-battery-staple").unwrap();
        let extracted = dir.path().join("restored-tax.txt");
        reopened.extract_file(&item.id, &extracted).unwrap();
        assert_eq!(fs::read(&extracted).unwrap(), payload);

        // Unlock with recovery key works too.
        reopened.lock();
        reopened.unlock_with_recovery_key(&recovery_key).unwrap();
        assert!(reopened.is_unlocked());

        // Tamper ciphertext on disk -> AEAD tag verification must reject it!
        let blob_path = vault_root.join("blobs").join(format!("{}.enc", item.id));
        let mut env: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&blob_path).unwrap()).unwrap();
        let orig_hex = env["sealed_hex"].as_str().unwrap().to_string();
        let mut tampered_hex = orig_hex.clone();
        let replacement = if tampered_hex.starts_with('0') {
            'f'
        } else {
            '0'
        };
        tampered_hex.replace_range(0..1, &replacement.to_string());
        env["sealed_hex"] = serde_json::Value::String(tampered_hex);
        fs::write(&blob_path, serde_json::to_vec(&env).unwrap()).unwrap();

        let tampered_out = dir.path().join("should-not-write.txt");
        assert!(reopened.extract_file(&item.id, &tampered_out).is_err());
        assert!(!tampered_out.exists());

        let report = reopened.verify_integrity().unwrap();
        assert!(!report.healthy);
        assert_eq!(report.corrupted_items, vec![item.id]);
    }

    #[test]
    fn quarantine_vault_encrypts_restores_and_blocks_protected_roots() {
        let dir = tempfile::tempdir().unwrap();
        let qv = QuarantineVault::new(dir.path().join("quarantine_vault"));
        let threat_file = dir.path().join("dropper.exe");
        let threat_bytes = b"MZ-simulated-threat-payload-1234";
        fs::write(&threat_file, threat_bytes).unwrap();

        let entry = qv
            .quarantine_file(&threat_file, "Trojan.Generic.Test")
            .unwrap();
        assert!(!threat_file.exists(), "threat file must be removed");
        assert_eq!(entry.threat_name, "Trojan.Generic.Test");
        assert_eq!(qv.list_entries().unwrap().len(), 1);

        // Stored blob must NOT contain plaintext payload.
        let raw_blob = fs::read(qv.root().join("blobs").join(&entry.vault_file)).unwrap();
        assert!(
            !raw_blob
                .windows(threat_bytes.len())
                .any(|w| w == threat_bytes),
            "quarantined blob must be encrypted"
        );

        // Restore brings original bytes back.
        let restored_path = qv.restore_file(&entry.id).unwrap();
        assert_eq!(restored_path, entry.original_path);
        assert_eq!(fs::read(&threat_file).unwrap(), threat_bytes);

        // Tampering record original_path to a protected OS root must be blocked!
        let record_path = qv.root().join("records").join(format!("{}.json", entry.id));
        let mut rec: QuarantineEntry =
            serde_json::from_str(&fs::read_to_string(&record_path).unwrap()).unwrap();
        rec.original_path = std::path::PathBuf::from("/etc/passwd");
        fs::write(&record_path, serde_json::to_vec_pretty(&rec).unwrap()).unwrap();
        assert!(qv.restore_file(&entry.id).is_err());

        // Symlink source must be refused.
        #[cfg(unix)]
        {
            let link = dir.path().join("link.exe");
            std::os::unix::fs::symlink(&threat_file, &link).unwrap();
            assert!(qv.quarantine_file(&link, "SymlinkThreat").is_err());
        }

        qv.delete_entry(&entry.id).unwrap();
        assert!(qv.list_entries().unwrap().is_empty());
    }
}
