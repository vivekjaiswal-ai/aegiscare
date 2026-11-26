//! Small registry abstraction shared by the optimization modules.
//!
//! The real Windows implementation talks to `HKLM`/`HKCU` through the
//! `windows` crate. Tests and non-Windows builds use [`InMemoryStore`], which
//! keeps the exact same value model so recommendation and apply logic can be
//! exercised without touching a real registry.
//!
//! Every apply path also writes a `.reg` backup before changing a value. The
//! backup format is the one `regedit.exe` imports (`Windows Registry Editor
//! Version 5.00`), grouped by key and using `-` for values that did not exist
//! before the fix.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use asc_core::{AscError, Result};

/// Registry hive used by the settings touched by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RegistryHive {
    Hklm,
    Hkcu,
}

impl RegistryHive {
    /// Short name used in `.reg` files.
    pub fn reg_name(self) -> &'static str {
        match self {
            Self::Hklm => "HKEY_LOCAL_MACHINE",
            Self::Hkcu => "HKEY_CURRENT_USER",
        }
    }

    /// Short name used in logs and metadata.
    pub fn short(self) -> &'static str {
        match self {
            Self::Hklm => "HKLM",
            Self::Hkcu => "HKCU",
        }
    }
}

/// Registry value types used by the optimizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettingKind {
    Dword,
    String,
    ExpandString,
    MultiString,
    /// Unknown/unsupported registry type, preserved as a number.
    Other(u32),
}

impl SettingKind {
    pub fn reg_name(self) -> &'static str {
        match self {
            Self::Dword => "REG_DWORD",
            Self::String => "REG_SZ",
            Self::ExpandString => "REG_EXPAND_SZ",
            Self::MultiString => "REG_MULTI_SZ",
            Self::Other(_) => "REG_BINARY",
        }
    }
}

/// A registry value with enough type information to restore it from `.reg`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingValue {
    pub kind: SettingKind,
    /// `3` for a DWORD, the text for strings, `\0`-separated items for a
    /// multi-string. Unknown types keep a hex string.
    pub data: String,
}

impl SettingValue {
    pub fn dword(value: u32) -> Self {
        Self {
            kind: SettingKind::Dword,
            data: value.to_string(),
        }
    }

    pub fn string(value: impl Into<String>) -> Self {
        Self {
            kind: SettingKind::String,
            data: value.into(),
        }
    }

    pub fn expand_string(value: impl Into<String>) -> Self {
        Self {
            kind: SettingKind::ExpandString,
            data: value.into(),
        }
    }

    pub fn multi_string(items: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            kind: SettingKind::MultiString,
            data: items
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>()
                .join("\0"),
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        let trimmed = self.data.trim();
        let parsed = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .or_else(|| trimmed.parse::<u32>().ok());
        parsed
    }

    pub fn as_str(&self) -> &str {
        &self.data
    }

    pub fn display(&self) -> String {
        match &self.kind {
            SettingKind::Dword | SettingKind::Other(_) => self.data.clone(),
            SettingKind::String | SettingKind::ExpandString => format!("\"{}\"", self.data),
            SettingKind::MultiString => format!("\"{}\"", self.data.replace('\0', ";")),
        }
    }

    /// Normalized form used for comparisons. `Normal` and `normal` are the
    /// same autotuning level, and `003` and `3` are the same DWORD.
    pub fn normalized(&self) -> String {
        match self.kind {
            SettingKind::Dword => self
                .as_u32()
                .map(|v| v.to_string())
                .unwrap_or_else(|| self.data.trim().to_string()),
            SettingKind::String | SettingKind::ExpandString => {
                self.data.trim().to_ascii_lowercase()
            }
            SettingKind::MultiString | SettingKind::Other(_) => self.data.clone(),
        }
    }
}

/// Fully qualified registry value name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SettingKey {
    pub hive: RegistryHive,
    /// Key path without the hive prefix, e.g.
    /// `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`.
    pub path: String,
    pub name: String,
}

impl SettingKey {
    pub fn new(hive: RegistryHive, path: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            hive,
            path: path.into().trim_matches('\\').to_string(),
            name: name.into(),
        }
    }

    /// `HKLM\SYSTEM\...\Tcp1323Opts`
    pub fn display(&self) -> String {
        format!(r"{}\{}\{}", self.hive.short(), self.path, self.name)
    }

    /// `HKEY_LOCAL_MACHINE\SYSTEM\...` (used by `.reg` sections).
    pub fn key_path(&self) -> String {
        format!(r"{}\{}", self.hive.reg_name(), self.path)
    }

    /// Stable identity used for `ProblemItem::id`.
    pub fn id(&self) -> String {
        format!(
            "{}\\{}\\{}",
            self.hive.short(),
            self.path.to_ascii_lowercase(),
            self.name.to_ascii_lowercase()
        )
    }
}

/// Read/write interface shared by the Windows registry and the simulation.
///
/// The interface is deliberately small: the optimizer only needs to inspect
/// values, set values and (when restoring) delete values it created.
pub trait SettingsStore: Send + Sync {
    fn read(&self, key: &SettingKey) -> Result<Option<SettingValue>>;
    /// Writes `value` and returns the previous value, if any.
    fn write(&self, key: &SettingKey, value: &SettingValue) -> Result<Option<SettingValue>>;
    /// Deletes a value and returns the previous value, if any.
    fn delete(&self, key: &SettingKey) -> Result<Option<SettingValue>>;
}

/// Thread-safe in-memory implementation used by tests and non-Windows builds.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    values: RwLock<BTreeMap<SettingKey, SettingValue>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: impl IntoIterator<Item = (SettingKey, SettingValue)>) -> Self {
        let store = Self::new();
        {
            let mut values = store.values.write().expect("in-memory settings lock");
            for (key, value) in entries {
                values.insert(key, value);
            }
        }
        store
    }

    pub fn seed(&self, key: SettingKey, value: SettingValue) {
        self.values
            .write()
            .expect("in-memory settings lock")
            .insert(key, value);
    }

    pub fn get(&self, key: &SettingKey) -> Option<SettingValue> {
        self.values
            .read()
            .expect("in-memory settings lock")
            .get(key)
            .cloned()
    }

    pub fn snapshot(&self) -> BTreeMap<SettingKey, SettingValue> {
        self.values.read().expect("in-memory settings lock").clone()
    }
}

impl SettingsStore for InMemoryStore {
    fn read(&self, key: &SettingKey) -> Result<Option<SettingValue>> {
        Ok(self.get(key))
    }

    fn write(&self, key: &SettingKey, value: &SettingValue) -> Result<Option<SettingValue>> {
        let mut values = self
            .values
            .write()
            .map_err(|_| AscError::Other("in-memory settings lock poisoned".into()))?;
        Ok(values.insert(key.clone(), value.clone()))
    }

    fn delete(&self, key: &SettingKey) -> Result<Option<SettingValue>> {
        let mut values = self
            .values
            .write()
            .map_err(|_| AscError::Other("in-memory settings lock poisoned".into()))?;
        Ok(values.remove(key))
    }
}

/// One old value captured before an apply, used to write the `.reg` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupEntry {
    pub key: SettingKey,
    pub old: Option<SettingValue>,
}

impl BackupEntry {
    pub fn new(key: SettingKey, old: Option<SettingValue>) -> Self {
        Self { key, old }
    }
}

/// Create the platform-appropriate store.
///
/// On Windows the real registry is used and `simulated` is ignored. On other
/// platforms the supplied entries seed an in-memory store so scans and apply
/// paths have Windows-like defaults to exercise.
pub fn platform_store(seed: &[(SettingKey, SettingValue)]) -> std::sync::Arc<dyn SettingsStore> {
    #[cfg(windows)]
    {
        let _ = seed;
        std::sync::Arc::new(WindowsRegistryStore)
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(InMemoryStore::from_entries(seed.iter().cloned()))
    }
}

/// Write a `regedit.exe`-compatible backup.
///
/// Entries are grouped by key. A value that did not exist before the change is
/// written as `"name"=-`, which makes importing the backup delete it again.
pub fn write_reg_backup(path: &Path, entries: &[BackupEntry]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
    }

    let mut grouped: BTreeMap<String, Vec<&BackupEntry>> = BTreeMap::new();
    for entry in entries {
        grouped.entry(entry.key.key_path()).or_default().push(entry);
    }

    let mut out = String::new();
    out.push_str("Windows Registry Editor Version 5.00\r\n\r\n");
    for (key_path, group) in grouped {
        out.push_str(&format!("[{key_path}]\r\n"));
        for entry in group {
            match &entry.old {
                Some(value) => out.push_str(&format!(
                    "\"{}\"={}\r\n",
                    escape_reg_name(&entry.key.name),
                    format_reg_value(value)
                )),
                None => out.push_str(&format!("\"{}\"=-\r\n", escape_reg_name(&entry.key.name))),
            }
        }
        out.push_str("\r\n");
    }

    std::fs::write(path, out).map_err(|e| AscError::io(path, e))?;
    Ok(())
}

/// Build the file path used for a module backup.
pub fn backup_path(dir: &Path, prefix: &str, extension: &str) -> PathBuf {
    let stamp = chrono::Utc::now().timestamp_millis();
    dir.join(format!("{prefix}-{stamp}.{extension}"))
}

fn escape_reg_name(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn escape_reg_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn format_reg_value(value: &SettingValue) -> String {
    match value.kind {
        SettingKind::Dword => {
            let number = value.as_u32().unwrap_or(0);
            format!("dword:{number:08x}")
        }
        SettingKind::String => format!("\"{}\"", escape_reg_string(&value.data)),
        SettingKind::ExpandString => format!("hex(2):{}", utf16_hex(&format!("{}\0", value.data))),
        SettingKind::MultiString => {
            let mut data = String::new();
            for item in value.data.split('\0') {
                data.push_str(item);
                data.push('\0');
            }
            data.push('\0');
            format!("hex(7):{}", utf16_hex(&data))
        }
        SettingKind::Other(_) => {
            let bytes: Vec<String> = value
                .data
                .split_whitespace()
                .filter_map(|b| u8::from_str_radix(b, 16).ok())
                .map(|b| format!("{b:02x}"))
                .collect();
            format!("hex:{}", bytes.join(","))
        }
    }
}

fn utf16_hex(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(",")
}

// ---------------------------------------------------------------------------
// Windows registry backend
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRegistryStore;

#[cfg(windows)]
impl SettingsStore for WindowsRegistryStore {
    fn read(&self, key: &SettingKey) -> Result<Option<SettingValue>> {
        win_reg::read(key)
    }

    fn write(&self, key: &SettingKey, value: &SettingValue) -> Result<Option<SettingValue>> {
        let old = win_reg::read(key)?;
        win_reg::write(key, value)?;
        Ok(old)
    }

    fn delete(&self, key: &SettingKey) -> Result<Option<SettingValue>> {
        let old = win_reg::read(key)?;
        win_reg::delete(key)?;
        Ok(old)
    }
}

#[cfg(windows)]
mod win_reg {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
        KEY_SET_VALUE, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn hive_handle(hive: RegistryHive) -> HKEY {
        match hive {
            RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
            RegistryHive::Hkcu => HKEY_CURRENT_USER,
        }
    }

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn status_error(status: WIN32_ERROR, context: &str) -> AscError {
        AscError::Other(format!(
            "{context}: {}",
            std::io::Error::from_raw_os_error(status.0 as i32)
        ))
    }

    fn open(
        key: &SettingKey,
        access: windows::Win32::System::Registry::REG_SAM_FLAGS,
    ) -> Result<Key> {
        let subkey = wide(&key.path);
        let mut handle = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                hive_handle(key.hive),
                PCWSTR(subkey.as_ptr()),
                0,
                access,
                &mut handle,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Err(AscError::NotFound(key.key_path()));
        }
        if status.0 != 0 {
            return Err(status_error(status, "RegOpenKeyExW"));
        }
        Ok(Key(handle))
    }

    fn decode_utf16(bytes: &[u8]) -> String {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string()
    }

    pub fn read(key: &SettingKey) -> Result<Option<SettingValue>> {
        let handle = match open(key, KEY_QUERY_VALUE) {
            Ok(h) => h,
            Err(AscError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let name = wide(&key.name);
        let mut kind = REG_VALUE_TYPE::default();
        let mut len = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                handle.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut len),
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status.0 != 0 {
            return Err(status_error(status, "RegQueryValueExW(size)"));
        }

        let mut bytes = vec![0u8; len as usize];
        let status = unsafe {
            RegQueryValueExW(
                handle.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                Some(bytes.as_mut_ptr()),
                Some(&mut len),
            )
        };
        if status.0 != 0 {
            return Err(status_error(status, "RegQueryValueExW(data)"));
        }
        bytes.truncate(len as usize);

        let value = if kind == REG_DWORD {
            let raw = bytes
                .get(..4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .unwrap_or(0);
            SettingValue::dword(raw)
        } else if kind == REG_SZ {
            SettingValue::string(decode_utf16(&bytes))
        } else if kind == REG_EXPAND_SZ {
            SettingValue::expand_string(decode_utf16(&bytes))
        } else if kind == REG_MULTI_SZ {
            let text = decode_utf16(&bytes);
            SettingValue::multi_string(text.split('\0').filter(|s| !s.is_empty()))
        } else {
            SettingValue {
                kind: SettingKind::Other(kind.0),
                data: bytes
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            }
        };
        Ok(Some(value))
    }

    pub fn write(key: &SettingKey, value: &SettingValue) -> Result<()> {
        let subkey = wide(&key.path);
        let mut handle = HKEY::default();
        let status = unsafe {
            RegCreateKeyExW(
                hive_handle(key.hive),
                PCWSTR(subkey.as_ptr()),
                0,
                PCWSTR(std::ptr::null()),
                Default::default(),
                KEY_WRITE,
                None,
                &mut handle,
                None,
            )
        };
        if status.0 != 0 {
            return Err(status_error(status, "RegCreateKeyExW"));
        }
        let key_handle = Key(handle);

        let (reg_type, bytes) = match value.kind {
            SettingKind::Dword => {
                let raw = value.as_u32().unwrap_or(0).to_le_bytes().to_vec();
                (REG_DWORD, raw)
            }
            SettingKind::String => (
                REG_SZ,
                value
                    .data
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<u8>>(),
            ),
            SettingKind::ExpandString => (
                REG_EXPAND_SZ,
                value
                    .data
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<u8>>(),
            ),
            SettingKind::MultiString => {
                let mut bytes = Vec::new();
                for item in value.data.split('\0') {
                    for unit in item.encode_utf16().chain(std::iter::once(0)) {
                        bytes.extend_from_slice(&unit.to_le_bytes());
                    }
                }
                bytes.extend_from_slice(&0u16.to_le_bytes());
                (REG_MULTI_SZ, bytes)
            }
            SettingKind::Other(kind) => {
                let bytes = value
                    .data
                    .split_whitespace()
                    .filter_map(|b| u8::from_str_radix(b, 16).ok())
                    .collect::<Vec<u8>>();
                (REG_VALUE_TYPE(kind), bytes)
            }
        };

        let name = wide(&key.name);
        let status = unsafe {
            RegSetValueExW(
                key_handle.0,
                PCWSTR(name.as_ptr()),
                0,
                reg_type,
                Some(&bytes),
            )
        };
        if status.0 != 0 {
            return Err(status_error(status, "RegSetValueExW"));
        }
        Ok(())
    }

    pub fn delete(key: &SettingKey) -> Result<()> {
        let handle = match open(key, KEY_SET_VALUE) {
            Ok(h) => h,
            Err(AscError::NotFound(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        let name = wide(&key.name);
        let status = unsafe { RegDeleteValueW(handle.0, PCWSTR(name.as_ptr())) };
        if status == ERROR_FILE_NOT_FOUND || status.0 == 0 {
            Ok(())
        } else {
            Err(status_error(status, "RegDeleteValueW"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> SettingKey {
        SettingKey::new(
            RegistryHive::Hklm,
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
            name,
        )
    }

    #[test]
    fn values_normalize_for_comparison() {
        assert_eq!(SettingValue::dword(3).normalized(), "3");
        assert_eq!(SettingValue::string("Normal").normalized(), "normal");
        assert_eq!(SettingValue::multi_string(["a", "b"]).as_str(), "a\0b");
    }

    #[test]
    fn memory_store_returns_old_values() {
        let store = InMemoryStore::new();
        let k = key("Tcp1323Opts");
        assert_eq!(store.read(&k).unwrap(), None);
        let old = store.write(&k, &SettingValue::dword(1)).unwrap();
        assert_eq!(old, None);
        let old = store.write(&k, &SettingValue::dword(3)).unwrap();
        assert_eq!(old, Some(SettingValue::dword(1)));
        assert_eq!(store.read(&k).unwrap(), Some(SettingValue::dword(3)));
    }

    #[test]
    fn reg_backup_has_importable_sections_and_deletion_marker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("backup.reg");
        let entries = vec![
            BackupEntry::new(key("Tcp1323Opts"), Some(SettingValue::dword(1))),
            BackupEntry::new(key("MaxUserPort"), None),
            BackupEntry::new(
                SettingKey::new(
                    RegistryHive::Hkcu,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize",
                    "StartupDelayInMSec",
                ),
                Some(SettingValue::dword(400)),
            ),
        ];
        write_reg_backup(&path, &entries).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("Windows Registry Editor Version 5.00\r\n"));
        assert!(text
            .contains(r"[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters]"));
        assert!(text.contains(r#""Tcp1323Opts"=dword:00000001"#));
        assert!(text.contains(r#""MaxUserPort"=-"#));
        assert!(text.contains(
            r"[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize]"
        ));
        assert!(text.contains(r#""StartupDelayInMSec"=dword:00000190"#));
    }
}
