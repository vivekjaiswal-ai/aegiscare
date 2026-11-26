use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use asc_core::ini::Ini;
use asc_core::AppPaths;
use serde::{Deserialize, Serialize};

use crate::error::{Result, UpdaterError};
use crate::ini_util::{first_server_value, get_any, parse_u64, read_ini};

/// Update information read from `Update/Update.ini`.
///
/// The reference file exposes the free patch in `[FreeUpdate]`, its download
/// URL in `[FreeServer]` and the setup switches in `[FreeUpdatePmt]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub display_name: String,
    pub app_name: String,
    pub url: String,
    pub md5: String,
    pub size: u64,
    pub info: String,
    pub pmt: String,
    pub pmt2: String,
}

impl UpdateManifest {
    /// True when `self.version` is newer than `current`.
    pub fn is_newer_than(&self, current: &str) -> bool {
        compare_versions(&self.version, current) == Ordering::Greater
    }

    /// Whether the manifest carries a usable MD5 digest.
    pub fn has_md5(&self) -> bool {
        !self.md5.trim().is_empty()
    }

    /// Case-insensitive MD5 comparison.
    pub fn md5_matches(&self, actual: &str) -> bool {
        !self.md5.trim().is_empty() && self.md5.trim().eq_ignore_ascii_case(actual.trim())
    }

    /// Last path segment of the download URL, useful as a staging file name.
    pub fn url_file_name(&self) -> Option<String> {
        let without_query = self.url.split(['?', '#']).next().unwrap_or("");
        let name = without_query.rsplit('/').next()?.trim();
        if name.is_empty() {
            None
        } else {
            Some(name.to_string())
        }
    }
}

/// Detached cryptographic signature envelope accompanying an update manifest
/// or payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEnvelope {
    /// Signature algorithm identifier, e.g. `"hmac-sha256"`.
    pub algorithm: String,
    /// Key identifier for key rotation.
    pub key_id: String,
    /// Lower-case hex SHA-256 of the signed payload.
    pub payload_sha256: String,
    /// Lower-case hex HMAC-SHA256 / signature value.
    pub signature_hex: String,
}

impl SignatureEnvelope {
    /// Sign `payload` bytes with HMAC-SHA256 over `"<key_id>:<payload_sha256>"`.
    pub fn sign_hmac_sha256(key_id: impl Into<String>, key: &[u8], payload: &[u8]) -> Self {
        let key_id = key_id.into();
        let payload_sha256 = asc_core::util::sha256_hex(payload);
        let signing_input = format!("{key_id}:{payload_sha256}");
        let signature_hex = hmac_sha256_hex(key, signing_input.as_bytes());
        Self {
            algorithm: "hmac-sha256".to_string(),
            key_id,
            payload_sha256,
            signature_hex,
        }
    }

    /// Verify both the payload SHA-256 digest and the detached HMAC-SHA256
    /// signature in constant time.
    pub fn verify_hmac_sha256(&self, key: &[u8], payload: &[u8]) -> Result<()> {
        if !self.algorithm.eq_ignore_ascii_case("hmac-sha256") {
            return Err(UpdaterError::SignatureInvalid(format!(
                "unsupported signature algorithm {:?}",
                self.algorithm
            )));
        }
        let actual_sha256 = asc_core::util::sha256_hex(payload);
        if !constant_time_eq_hex(&actual_sha256, &self.payload_sha256) {
            return Err(UpdaterError::Sha256Mismatch {
                expected: self.payload_sha256.clone(),
                actual: actual_sha256,
            });
        }
        let signing_input = format!("{}:{}", self.key_id, actual_sha256);
        if !verify_hmac_sha256(key, signing_input.as_bytes(), &self.signature_hex) {
            return Err(UpdaterError::SignatureInvalid(format!(
                "HMAC-SHA256 verification failed for key {:?}",
                self.key_id
            )));
        }
        Ok(())
    }
}

/// Update manifest extended with optional SHA-256 digest and detached
/// signature envelope (keeping [`UpdateManifest`] wire- and struct-compatible).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedManifest {
    pub manifest: UpdateManifest,
    pub sha256: Option<String>,
    pub signature: Option<SignatureEnvelope>,
}

impl VerifiedManifest {
    pub fn has_sha256(&self) -> bool {
        self.sha256
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    }

    pub fn sha256_matches(&self, actual: &str) -> bool {
        self.sha256
            .as_deref()
            .map(|expected| constant_time_eq_hex(expected, actual))
            .unwrap_or(false)
    }
}

/// Read `Update/Update.ini` including optional SHA-256 and `[Signature]` fields.
pub fn read_verified_manifest(paths: &AppPaths) -> Result<VerifiedManifest> {
    read_verified_manifest_from(update_manifest_path(paths))
}

/// Read an extended manifest with optional SHA-256 and `[Signature]` section.
pub fn read_verified_manifest_from(path: impl AsRef<Path>) -> Result<VerifiedManifest> {
    let path = path.as_ref();
    if !path.exists() {
        return Err(UpdaterError::ManifestNotFound(path.display().to_string()));
    }
    let ini = read_ini(path)?;
    let manifest = manifest_from_ini(&ini).map_err(|e| match e {
        UpdaterError::InvalidManifest(message) => {
            UpdaterError::InvalidManifest(format!("{} ({})", message, path.display()))
        }
        other => other,
    })?;
    let sha256 = get_any(&ini, &["FreeUpdate", "ProUpdate"], "SHA256")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let sig_hex = get_any(&ini, &["Signature"], "Signature")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let signature = sig_hex.map(|signature_hex| SignatureEnvelope {
        algorithm: get_any(&ini, &["Signature"], "Algorithm")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("hmac-sha256")
            .to_string(),
        key_id: get_any(&ini, &["Signature"], "KeyId")
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        payload_sha256: get_any(&ini, &["Signature"], "PayloadSHA256")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .or_else(|| sha256.clone())
            .unwrap_or_default(),
        signature_hex: signature_hex.to_ascii_lowercase(),
    });
    Ok(VerifiedManifest {
        manifest,
        sha256,
        signature,
    })
}

/// RFC 2104 HMAC-SHA256 returning lower-case hex.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = decode_hex_32(&asc_core::util::sha256_hex(key));
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_SIZE + message.len());
    for byte in k_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = decode_hex_32(&asc_core::util::sha256_hex(&inner));

    let mut outer = Vec::with_capacity(BLOCK_SIZE + 32);
    for byte in k_block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    asc_core::util::sha256_hex(&outer)
}

/// Constant-time HMAC-SHA256 verification against a hex digest.
pub fn verify_hmac_sha256(key: &[u8], message: &[u8], expected_hex: &str) -> bool {
    let computed = hmac_sha256_hex(key, message);
    constant_time_eq_hex(&computed, expected_hex)
}

pub(crate) fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    let left = a.trim().to_ascii_lowercase();
    let right = b.trim().to_ascii_lowercase();
    if left.is_empty() || left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in left.bytes().zip(right.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_hex_32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes.get(i * 2).copied().unwrap_or(b'0'));
        let lo = hex_nibble(bytes.get(i * 2 + 1).copied().unwrap_or(b'0'));
        *slot = (hi << 4) | lo;
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Location of the primary update metadata file.
pub fn update_manifest_path(paths: &AppPaths) -> PathBuf {
    paths.update_dir().join("Update.ini")
}

/// Read `Update/Update.ini` for the installation described by `paths`.
pub fn read_update_manifest(paths: &AppPaths) -> Result<UpdateManifest> {
    read_update_manifest_from(update_manifest_path(paths))
}

/// Read an update manifest from an explicit file (used by tests and by the
/// updater when a freshly downloaded `Update.ini.tmp` is promoted).
pub fn read_update_manifest_from(path: impl AsRef<Path>) -> Result<UpdateManifest> {
    let path = path.as_ref();
    if !path.exists() {
        return Err(UpdaterError::ManifestNotFound(path.display().to_string()));
    }
    let ini = read_ini(path)?;
    manifest_from_ini(&ini).map_err(|e| match e {
        UpdaterError::InvalidManifest(message) => {
            UpdaterError::InvalidManifest(format!("{} ({})", message, path.display()))
        }
        other => other,
    })
}

fn manifest_from_ini(ini: &Ini) -> Result<UpdateManifest> {
    let version = get_any(ini, &["Version"], "Main")
        .or_else(|| get_any(ini, &["Version"], "Version"))
        .unwrap_or("")
        .trim()
        .to_string();
    if version.is_empty() {
        return Err(UpdaterError::InvalidManifest(
            "[Version] Main is missing or empty".into(),
        ));
    }

    let display_name = get_any(ini, &["FreeUpdate", "ProUpdate"], "DisplayName")
        .unwrap_or("")
        .trim()
        .to_string();
    let app_name = get_any(ini, &["FreeUpdate", "ProUpdate"], "AppName")
        .unwrap_or("")
        .trim()
        .to_string();
    let md5 = get_any(ini, &["FreeUpdate", "ProUpdate"], "MD5")
        .unwrap_or("")
        .trim()
        .to_string();
    let size = parse_u64(get_any(ini, &["FreeUpdate", "ProUpdate"], "Size")).unwrap_or(0);
    let info = get_any(ini, &["FreeUpdate", "ProUpdate"], "Info")
        .unwrap_or("")
        .trim()
        .to_string();
    let explicit_url = get_any(ini, &["FreeUpdate", "ProUpdate"], "URL")
        .unwrap_or("")
        .trim()
        .to_string();
    let url = if explicit_url.is_empty() {
        first_server_value(ini, "FreeServer")
            .or_else(|| first_server_value(ini, "ProServer"))
            .unwrap_or_default()
    } else {
        explicit_url
    };
    let pmt = get_any(ini, &["FreeUpdatePmt", "ProUpdatePmt"], "Pmt")
        .unwrap_or("")
        .trim()
        .to_string();
    let pmt2 = get_any(ini, &["FreeUpdatePmt", "ProUpdatePmt"], "Pmt2")
        .unwrap_or("")
        .trim()
        .to_string();

    Ok(UpdateManifest {
        version,
        display_name,
        app_name,
        url,
        md5,
        size,
        info,
        pmt,
        pmt2,
    })
}

/// Result of comparing the installed version with the published manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheck {
    pub available: bool,
    pub manifest: UpdateManifest,
    pub reason: String,
}

/// Check `Update/Update.ini` against `current`. This is intentionally
/// offline: refreshing `Update.ini` is the caller's responsibility.
pub fn check_for_update(paths: &AppPaths, current: &str) -> Result<UpdateCheck> {
    let manifest = read_update_manifest(paths)?;
    let ordering = compare_versions(&manifest.version, current);
    let available = ordering == Ordering::Greater;
    let reason = if available {
        format!(
            "update {} is available (current {})",
            manifest.version, current
        )
    } else if ordering == Ordering::Equal {
        format!("already up to date ({})", current)
    } else {
        format!(
            "installed version {} is newer than the published {}",
            current, manifest.version
        )
    };
    Ok(UpdateCheck {
        available,
        manifest,
        reason,
    })
}

/// Compare dotted numeric versions such as `20.0.1.256`.
///
/// Each component is compared numerically, missing components count as zero,
/// and a non-numeric suffix (`-beta`, ` beta 3`, `rc1`) is ignored. A leading
/// `v` and surrounding whitespace are also tolerated.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let left = version_components(a);
    let right = version_components(b);
    let len = left.len().max(right.len());
    for index in 0..len {
        let l = left.get(index).copied().unwrap_or(0);
        let r = right.get(index).copied().unwrap_or(0);
        match l.cmp(&r) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

fn version_components(raw: &str) -> Vec<u128> {
    let Some(start) = raw.find(|c: char| c.is_ascii_digit()) else {
        return Vec::new();
    };
    let rest = &raw[start..];
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(rest.len());
    rest[..end]
        .split('.')
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u128>().unwrap_or(0))
        .collect()
}

/// Path of the component version list (`Update/appver-ac.ini`).
pub fn app_versions_path(paths: &AppPaths) -> PathBuf {
    paths.update_dir().join("appver-ac.ini")
}

/// Read `[appversion]` from `Update/appver-ac.ini`.
///
/// A missing file yields an empty map so callers can treat component versions
/// as optional metadata.
pub fn read_app_versions(paths: &AppPaths) -> Result<BTreeMap<String, String>> {
    read_app_versions_from(app_versions_path(paths))
}

pub fn read_app_versions_from(path: impl AsRef<Path>) -> Result<BTreeMap<String, String>> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let ini = read_ini(path)?;
    let mut versions = BTreeMap::new();
    if let Some((_, section)) = ini
        .sections()
        .find(|(name, _)| name.eq_ignore_ascii_case("appversion"))
    {
        for (name, value) in section {
            let value = value.trim();
            if !value.is_empty() {
                versions.insert(name.clone(), value.to_string());
            }
        }
    }
    Ok(versions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::reference_paths;

    fn requires_reference() -> bool {
        if crate::test_support::reference_available() {
            true
        } else {
            eprintln!("skipping: external reference corpus is not available");
            false
        }
    }

    #[test]
    fn compares_dotted_numeric_versions() {
        assert_eq!(
            compare_versions("20.0.1.256", "20.0.1.255"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("20.0.1.255", "20.0.1.256"), Ordering::Less);
        assert_eq!(compare_versions("20.0.2", "20.0.1.999"), Ordering::Greater);
        assert_eq!(compare_versions("20.10", "20.9"), Ordering::Greater);
        assert_eq!(
            compare_versions("20.0.1.256", "20.0.1.256"),
            Ordering::Equal
        );
    }

    #[test]
    fn compares_versions_tolerating_suffixes_and_padding() {
        assert_eq!(
            compare_versions("v20.0.1.256", "20.0.1.256"),
            Ordering::Equal
        );
        assert_eq!(
            compare_versions("20.0.1.256-beta3", "20.0.1.256"),
            Ordering::Equal
        );
        assert_eq!(
            compare_versions("20.0.1.256 beta 3", "20.0.1.256"),
            Ordering::Equal
        );
        assert_eq!(compare_versions("20.0.1", "20.0.1.0"), Ordering::Equal);
        assert_eq!(compare_versions("20.1", "20.0.9"), Ordering::Greater);
        assert_eq!(compare_versions("0.0.0", ""), Ordering::Equal);
    }

    #[test]
    fn reads_the_real_update_manifest() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let manifest = read_update_manifest(&paths).expect("Update.ini parses");
        assert_eq!(manifest.version, "20.0.1.256");
        assert_eq!(manifest.display_name, "Advanced SystemCare 20.0.1 Free");
        assert_eq!(manifest.app_name, "PatchSetup_A20");
        assert_eq!(manifest.md5, "2C81489187733EF0BCCDF0E0FA6A87DF");
        assert_eq!(manifest.size, 61_146_528);
        assert_eq!(manifest.pmt, "/skip_wlc /NoRestart");
        assert_eq!(manifest.pmt2, "/sp- /verysilent /Patch /NoRestart");
        assert_eq!(
            manifest.url,
            "https://update.iobit.com/dl/asc20/patch/asc20011029_patch.exe"
        );
        assert_eq!(
            manifest.url_file_name().as_deref(),
            Some("asc20011029_patch.exe")
        );
    }

    #[test]
    fn checks_for_an_available_update_offline() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let older = check_for_update(&paths, "20.0.1.255").expect("check");
        assert!(older.available);
        assert!(older.reason.contains("20.0.1.256"));

        let current = check_for_update(&paths, "20.0.1.256").expect("check");
        assert!(!current.available);

        let future = check_for_update(&paths, "20.0.2.0").expect("check");
        assert!(!future.available);
    }

    #[test]
    fn reads_component_versions() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let versions = read_app_versions(&paths).expect("appver-ac.ini parses");
        assert_eq!(versions.get("asc").map(String::as_str), Some("20.0.1.256"));
        assert_eq!(versions.get("db").map(String::as_str), Some("14.0.1.462"));
        assert!(versions.len() > 10);
    }

    #[test]
    fn missing_manifest_is_an_error_but_missing_versions_are_empty() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();

        assert!(matches!(
            read_update_manifest(&paths),
            Err(UpdaterError::ManifestNotFound(_))
        ));
        assert!(read_app_versions(&paths)
            .expect("empty versions")
            .is_empty());
    }

    #[test]
    fn malformed_manifest_is_rejected_without_panicking() {
        let temp = tempfile::tempdir().expect("tempdir");
        let update_dir = temp.path().join("Update");
        std::fs::create_dir_all(&update_dir).expect("mkdir");
        std::fs::write(
            update_dir.join("Update.ini"),
            b"\xff\xfe\x00\x00this is not an ini\r\n[FreeUpdate\r\nSize=abc\r\n",
        )
        .expect("write");

        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();
        match read_update_manifest(&paths) {
            Err(UpdaterError::InvalidManifest(message)) => {
                assert!(message.contains("Version"));
            }
            other => panic!("expected invalid manifest, got {other:?}"),
        }
    }

    #[test]
    fn parses_a_synthetic_manifest_with_direct_url() {
        let ini = Ini::parse_str(
            "[Version]\nMain=1.2.3.4\n[FreeUpdate]\nDisplayName=Demo\nAppName=DemoSetup\n\
             MD5=ABCDEF\nSize=1234\nInfo=hello\nURL=https://example.invalid/demo.exe\n\
             [FreeUpdatePmt]\nPmt=/S\nPmt2=/S /Patch\n",
        );
        let manifest = manifest_from_ini(&ini).expect("parse");
        assert_eq!(manifest.version, "1.2.3.4");
        assert_eq!(manifest.url, "https://example.invalid/demo.exe");
        assert_eq!(manifest.size, 1234);
        assert!(manifest.has_md5());
        assert!(manifest.md5_matches("abcdef"));
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vectors() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 1: Key = 20 bytes of 0x0b, Data = "Hi There"
        assert_eq!(
            hmac_sha256_hex(&[0x0b; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert!(verify_hmac_sha256(
            b"Jefe",
            b"what do ya want for nothing?",
            "5BDCC146BF60754E6A042426089575C75A003F089D2739839DEC58B964EC3843"
        ));
        assert!(!verify_hmac_sha256(
            b"Jefe",
            b"tampered",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        ));
    }

    #[test]
    fn signature_envelope_signs_and_detects_tampering() {
        let key = b"aegis-release-signing-key";
        let payload = b"verified-release-binary-contents";
        let env = SignatureEnvelope::sign_hmac_sha256("rel-2026", key, payload);
        env.verify_hmac_sha256(key, payload)
            .expect("valid signature");

        assert!(matches!(
            env.verify_hmac_sha256(key, b"corrupted"),
            Err(UpdaterError::Sha256Mismatch { .. })
        ));
        assert!(matches!(
            env.verify_hmac_sha256(b"wrong-key", payload),
            Err(UpdaterError::SignatureInvalid(_))
        ));
    }

    #[test]
    fn reads_verified_manifest_with_sha256_and_signature() {
        let temp = tempfile::tempdir().expect("tempdir");
        let update_dir = temp.path().join("Update");
        std::fs::create_dir_all(&update_dir).expect("mkdir");
        let payload = b"installer-payload";
        let env = SignatureEnvelope::sign_hmac_sha256("k1", b"secret", payload);
        std::fs::write(
            update_dir.join("Update.ini"),
            format!(
                "[Version]\nMain=2.0.0\n[FreeUpdate]\nDisplayName=Aegis\nSHA256={}\nSize={}\nURL=https://example.invalid/aegis.bin\n[Signature]\nAlgorithm={}\nKeyId={}\nSignature={}\n",
                env.payload_sha256,
                payload.len(),
                env.algorithm,
                env.key_id,
                env.signature_hex
            ),
        )
        .expect("write");

        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();
        let verified = read_verified_manifest(&paths).expect("verified manifest");
        assert!(verified.has_sha256());
        assert!(verified.sha256_matches(&env.payload_sha256));
        verified
            .signature
            .as_ref()
            .expect("signature")
            .verify_hmac_sha256(b"secret", payload)
            .expect("verify");
    }
}
