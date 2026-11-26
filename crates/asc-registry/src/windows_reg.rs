//! Real Win32 registry access (`advapi32.dll`) for Windows builds.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW,
    RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CLASSES_ROOT,
    HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ALL_ACCESS,
    KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE, REG_BINARY, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_NONE, REG_OPTION_NON_VOLATILE, REG_QWORD, REG_SAM_FLAGS, REG_SZ,
    REG_VALUE_TYPE,
};

use asc_core::{AscError, Result};

use crate::backend::RegistryBackend;
use crate::key::{RegistryHive, RegistryKey, RegistryValue, RegistryView};

/// Win32-backed registry with an optional default redirection view.
#[derive(Debug, Clone)]
pub struct WindowsRegistry {
    view: RegistryView,
}

impl Default for WindowsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsRegistry {
    pub fn new() -> Self {
        Self {
            view: RegistryView::Default,
        }
    }

    /// Use a specific `WOW64` view when a key does not carry an explicit one.
    pub fn with_view(view: RegistryView) -> Self {
        Self { view }
    }

    pub fn view(&self) -> RegistryView {
        self.view
    }

    fn effective_view(&self, key: &RegistryKey) -> RegistryView {
        if key.view == RegistryView::Default {
            self.view
        } else {
            key.view
        }
    }

    fn open_handle(&self, key: &RegistryKey, access: REG_SAM_FLAGS) -> Result<KeyHandle> {
        let subkey = to_wide(&key.path);
        let mut handle = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                hive_handle(key.hive),
                PCWSTR(subkey.as_ptr()),
                0,
                access | view_flags(self.effective_view(key)),
                &mut handle,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(map_error("RegOpenKeyExW", key, status));
        }
        Ok(KeyHandle(handle))
    }

    fn create_handle(&self, key: &RegistryKey, access: REG_SAM_FLAGS) -> Result<KeyHandle> {
        if key.path.is_empty() {
            return self.open_handle(key, access);
        }
        let subkey = to_wide(&key.path);
        let mut handle = HKEY::default();
        let status = unsafe {
            RegCreateKeyExW(
                hive_handle(key.hive),
                PCWSTR(subkey.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                access | view_flags(self.effective_view(key)),
                None,
                &mut handle,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(map_error("RegCreateKeyExW", key, status));
        }
        Ok(KeyHandle(handle))
    }
}

struct KeyHandle(HKEY);

impl Drop for KeyHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

impl RegistryBackend for WindowsRegistry {
    fn name(&self) -> &'static str {
        "windows"
    }

    fn open_key(&self, key: &RegistryKey) -> Result<()> {
        self.open_handle(key, KEY_READ).map(|_| ())
    }

    fn create_key(&self, key: &RegistryKey) -> Result<()> {
        self.create_handle(key, KEY_WRITE).map(|_| ())
    }

    fn enum_keys(&self, key: &RegistryKey) -> Result<Vec<String>> {
        let handle = self.open_handle(key, KEY_READ)?;
        let mut names = Vec::new();
        let mut index = 0u32;
        loop {
            let mut buffer = vec![0u16; 1024];
            let mut length = buffer.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(
                    handle.0,
                    index,
                    PWSTR(buffer.as_mut_ptr()),
                    &mut length,
                    None,
                    PWSTR::null(),
                    None,
                    None,
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                return Err(map_error("RegEnumKeyExW", key, status));
            }
            names.push(String::from_utf16_lossy(&buffer[..length as usize]));
            index += 1;
        }
        Ok(names)
    }

    fn enum_values(&self, key: &RegistryKey) -> Result<Vec<String>> {
        let handle = self.open_handle(key, KEY_READ)?;
        let mut names = Vec::new();
        let mut index = 0u32;
        loop {
            let mut buffer = vec![0u16; 16384];
            let mut length = buffer.len() as u32;
            let status = unsafe {
                RegEnumValueW(
                    handle.0,
                    index,
                    PWSTR(buffer.as_mut_ptr()),
                    &mut length,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                return Err(map_error("RegEnumValueW", key, status));
            }
            names.push(String::from_utf16_lossy(&buffer[..length as usize]));
            index += 1;
        }
        Ok(names)
    }

    fn read_value(&self, key: &RegistryKey, name: &str) -> Result<Option<RegistryValue>> {
        let handle = match self.open_handle(key, KEY_READ) {
            Ok(handle) => handle,
            Err(AscError::NotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        let value_name = to_wide(name);
        let mut value_type = REG_VALUE_TYPE(0);
        let mut size = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                handle.0,
                PCWSTR(value_name.as_ptr()),
                None,
                Some(&mut value_type),
                None,
                Some(&mut size),
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(map_error("RegQueryValueExW", key, status));
        }
        loop {
            let mut data = vec![0u8; size as usize];
            let mut read = size;
            let data_ptr = if data.is_empty() {
                None
            } else {
                Some(data.as_mut_ptr())
            };
            let status = unsafe {
                RegQueryValueExW(
                    handle.0,
                    PCWSTR(value_name.as_ptr()),
                    None,
                    Some(&mut value_type),
                    data_ptr,
                    Some(&mut read),
                )
            };
            if status == ERROR_MORE_DATA {
                size = read.max(size.saturating_mul(2)).max(1);
                continue;
            }
            if status != ERROR_SUCCESS {
                return Err(map_error("RegQueryValueExW", key, status));
            }
            data.truncate(read as usize);
            return Ok(Some(decode_value(value_type, &data)));
        }
    }

    fn write_value(&self, key: &RegistryKey, name: &str, value: &RegistryValue) -> Result<()> {
        let handle = self.create_handle(key, KEY_WRITE)?;
        let value_name = to_wide(name);
        let (value_type, bytes) = encode_value(value);
        let status = unsafe {
            RegSetValueExW(
                handle.0,
                PCWSTR(value_name.as_ptr()),
                0,
                value_type,
                Some(bytes.as_slice()),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(map_error("RegSetValueExW", key, status));
        }
        Ok(())
    }

    fn delete_value(&self, key: &RegistryKey, name: &str) -> Result<()> {
        let handle = self.open_handle(key, KEY_ALL_ACCESS)?;
        let value_name = to_wide(name);
        let status = unsafe { RegDeleteValueW(handle.0, PCWSTR(value_name.as_ptr())) };
        if status == ERROR_FILE_NOT_FOUND {
            return Err(AscError::NotFound(format!(
                "registry value not found: {}\\{}",
                key.full_path(),
                crate::key::display_value_name(name)
            )));
        }
        if status != ERROR_SUCCESS {
            return Err(map_error("RegDeleteValueW", key, status));
        }
        Ok(())
    }

    fn delete_key(&self, key: &RegistryKey, recursive: bool) -> Result<()> {
        if key.path.is_empty() {
            return Err(AscError::Permission(
                "cannot delete a registry hive root".into(),
            ));
        }
        let parent = key
            .parent()
            .ok_or_else(|| AscError::Other("registry key has no parent".into()))?;
        let leaf = to_wide(key.name());
        let parent_handle = self.open_handle(&parent, KEY_ALL_ACCESS)?;
        let status = if recursive {
            unsafe { RegDeleteTreeW(parent_handle.0, PCWSTR(leaf.as_ptr())) }
        } else {
            let flags = view_flags(self.effective_view(key)).0;
            unsafe { RegDeleteKeyExW(parent_handle.0, PCWSTR(leaf.as_ptr()), flags, 0) }
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Err(AscError::NotFound(format!(
                "registry key not found: {}",
                key.full_path()
            )));
        }
        if status != ERROR_SUCCESS {
            return Err(map_error("delete registry key", key, status));
        }
        Ok(())
    }

    fn key_exists(&self, key: &RegistryKey) -> Result<bool> {
        match self.open_handle(key, KEY_READ) {
            Ok(_) => Ok(true),
            Err(AscError::NotFound(_)) => Ok(false),
            Err(err) => Err(err),
        }
    }
}

fn hive_handle(hive: RegistryHive) -> HKEY {
    match hive {
        RegistryHive::Hkcu => HKEY_CURRENT_USER,
        RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
        RegistryHive::Hkcr => HKEY_CLASSES_ROOT,
        RegistryHive::Hku => HKEY_USERS,
        RegistryHive::Hkcc => HKEY_CURRENT_CONFIG,
    }
}

fn view_flags(view: RegistryView) -> REG_SAM_FLAGS {
    match view {
        RegistryView::Default => REG_SAM_FLAGS(0),
        RegistryView::Bit32 => KEY_WOW64_32KEY,
        RegistryView::Bit64 => KEY_WOW64_64KEY,
    }
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn map_error(operation: &str, key: &RegistryKey, status: WIN32_ERROR) -> AscError {
    let message = format!(
        "{operation} failed for {} (Win32 error {})",
        key.full_path(),
        status.0
    );
    if status == ERROR_ACCESS_DENIED {
        AscError::Permission(message)
    } else if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
        AscError::NotFound(message)
    } else {
        AscError::Other(message)
    }
}

fn decode_value(value_type: REG_VALUE_TYPE, data: &[u8]) -> RegistryValue {
    if value_type == REG_SZ || value_type == REG_EXPAND_SZ {
        let text = decode_utf16(data);
        if value_type == REG_EXPAND_SZ {
            RegistryValue::ExpandString(text)
        } else {
            RegistryValue::String(text)
        }
    } else if value_type == REG_DWORD {
        let mut bytes = [0u8; 4];
        let n = data.len().min(4);
        bytes[..n].copy_from_slice(&data[..n]);
        RegistryValue::Dword(u32::from_le_bytes(bytes))
    } else if value_type == REG_QWORD {
        let mut bytes = [0u8; 8];
        let n = data.len().min(8);
        bytes[..n].copy_from_slice(&data[..n]);
        RegistryValue::Qword(u64::from_le_bytes(bytes))
    } else if value_type == REG_MULTI_SZ {
        RegistryValue::MultiString(decode_multi_string(data))
    } else if value_type == REG_NONE {
        if data.is_empty() {
            RegistryValue::None
        } else {
            RegistryValue::Binary(data.to_vec())
        }
    } else {
        RegistryValue::Binary(data.to_vec())
    }
}

fn decode_utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn decode_multi_string(data: &[u8]) -> Vec<String> {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut out = Vec::new();
    let mut start = 0usize;
    for (index, unit) in units.iter().enumerate() {
        if *unit == 0 {
            if index == start {
                break;
            }
            out.push(String::from_utf16_lossy(&units[start..index]));
            start = index + 1;
        }
    }
    out
}

fn encode_value(value: &RegistryValue) -> (REG_VALUE_TYPE, Vec<u8>) {
    match value {
        RegistryValue::String(text) => (REG_SZ, encode_utf16(text)),
        RegistryValue::ExpandString(text) => (REG_EXPAND_SZ, encode_utf16(text)),
        RegistryValue::Dword(number) => (REG_DWORD, number.to_le_bytes().to_vec()),
        RegistryValue::Qword(number) => (REG_QWORD, number.to_le_bytes().to_vec()),
        RegistryValue::Binary(bytes) => (REG_BINARY, bytes.clone()),
        RegistryValue::MultiString(values) => {
            let mut bytes = Vec::new();
            for value in values {
                bytes.extend(encode_utf16(value));
            }
            // The list itself is terminated by an extra NUL.
            bytes.extend_from_slice(&[0, 0]);
            (REG_MULTI_SZ, bytes)
        }
        RegistryValue::None => (REG_NONE, Vec::new()),
    }
}

fn encode_utf16(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() * 2 + 2);
    for unit in text.encode_utf16().chain(std::iter::once(0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}
