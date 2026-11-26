//! Registry keys, hives, views and value data.
//!
//! The types in this module are the platform-neutral vocabulary used by
//! [`crate::RegistryBackend`]. They deliberately mirror the Win32 registry
//! model: a key path starts at one of the predefined hives, a key has an
//! optional 32/64-bit view (the registry redirector's `WOW64` namespaces), and
//! every key has one unnamed *default* value plus any number of named values.
//!
//! [`RegistryKey`] accepts both the short hive aliases used by the original
//! product's configuration (`HKCU`, `HKLM`, `HKCR`, `HKU`) and the long Win32
//! names (`HKEY_CURRENT_USER`, ...).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use asc_core::{AscError, Result};

/// The name of the unnamed registry value.
///
/// The Win32 API addresses it with an empty string; `.reg` files use `@`.
/// Internally the empty string is used everywhere so a value name can be passed
/// to [`crate::RegistryBackend`] without a special case.
pub const DEFAULT_VALUE_NAME: &str = "";

/// Predefined registry hives supported by the abstraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RegistryHive {
    /// `HKEY_CURRENT_USER`
    Hkcu,
    /// `HKEY_LOCAL_MACHINE`
    Hklm,
    /// `HKEY_CLASSES_ROOT` (a merged view on Windows)
    Hkcr,
    /// `HKEY_USERS`
    Hku,
    /// `HKEY_CURRENT_CONFIG`
    Hkcc,
}

impl RegistryHive {
    /// Uppercase aliases for callers that mirror the Win32 short names.
    #[allow(non_upper_case_globals)]
    pub const HKCU: Self = Self::Hkcu;
    #[allow(non_upper_case_globals)]
    pub const HKLM: Self = Self::Hklm;
    #[allow(non_upper_case_globals)]
    pub const HKCR: Self = Self::Hkcr;
    #[allow(non_upper_case_globals)]
    pub const HKU: Self = Self::Hku;
    #[allow(non_upper_case_globals)]
    pub const HKCC: Self = Self::Hkcc;

    pub const ALL: [RegistryHive; 5] = [Self::Hkcu, Self::Hklm, Self::Hkcr, Self::Hku, Self::Hkcc];

    /// Short identifier (`HKCU`, `HKLM`, ...).
    pub fn key(self) -> &'static str {
        match self {
            Self::Hkcu => "HKCU",
            Self::Hklm => "HKLM",
            Self::Hkcr => "HKCR",
            Self::Hku => "HKU",
            Self::Hkcc => "HKCC",
        }
    }

    /// Long Win32 name (`HKEY_CURRENT_USER`, ...).
    pub fn full_name(self) -> &'static str {
        match self {
            Self::Hkcu => "HKEY_CURRENT_USER",
            Self::Hklm => "HKEY_LOCAL_MACHINE",
            Self::Hkcr => "HKEY_CLASSES_ROOT",
            Self::Hku => "HKEY_USERS",
            Self::Hkcc => "HKEY_CURRENT_CONFIG",
        }
    }

    pub fn parse(input: &str) -> Option<Self> {
        let upper = input.trim().to_ascii_uppercase();
        match upper.as_str() {
            "HKCU" | "HKEY_CURRENT_USER" => Some(Self::Hkcu),
            "HKLM" | "HKEY_LOCAL_MACHINE" => Some(Self::Hklm),
            "HKCR" | "HKEY_CLASSES_ROOT" => Some(Self::Hkcr),
            "HKU" | "HKEY_USERS" => Some(Self::Hku),
            "HKCC" | "HKEY_CURRENT_CONFIG" => Some(Self::Hkcc),
            _ => None,
        }
    }
}

impl fmt::Display for RegistryHive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.full_name())
    }
}

/// Registry redirection view.
///
/// [`RegistryView::Default`] is the view a process gets without a `WOW64`
/// flag. On a 64-bit Windows host that is normally the 64-bit view; the key is
/// still kept distinct from an explicit [`RegistryView::Bit64`] so callers can
/// be precise about what they asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RegistryView {
    #[serde(rename = "default")]
    Default,
    #[serde(rename = "32")]
    Bit32,
    #[serde(rename = "64")]
    Bit64,
}

impl RegistryView {
    pub const ALL: [RegistryView; 3] = [Self::Default, Self::Bit32, Self::Bit64];

    pub fn key(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Bit32 => "32",
            Self::Bit64 => "64",
        }
    }

    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "" | "default" | "native" | "platform" => Some(Self::Default),
            "32" | "x86" | "wow64" | "bit32" => Some(Self::Bit32),
            "64" | "x64" | "amd64" | "bit64" => Some(Self::Bit64),
            _ => None,
        }
    }
}

impl fmt::Display for RegistryView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key())
    }
}

impl FromStr for RegistryHive {
    type Err = AscError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| AscError::InvalidData(format!("unknown registry hive: {s}")))
    }
}

impl FromStr for RegistryView {
    type Err = AscError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| AscError::InvalidData(format!("unknown registry view: {s}")))
    }
}

/// A fully addressable registry key.
///
/// `path` is the subkey below the hive without a leading or trailing
/// backslash. The empty path addresses the hive root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegistryKey {
    pub hive: RegistryHive,
    pub path: String,
    pub view: RegistryView,
}

impl RegistryKey {
    pub fn new(hive: RegistryHive, path: impl AsRef<str>) -> Self {
        Self {
            hive,
            path: normalize_registry_path(path.as_ref()),
            view: RegistryView::Default,
        }
    }

    pub fn root(hive: RegistryHive) -> Self {
        Self::new(hive, "")
    }

    /// Parse `HKEY_LOCAL_MACHINE\SOFTWARE\Foo`, `HKLM\SOFTWARE\Foo` or a
    /// bracketed `.reg` key line (`[HKEY_LOCAL_MACHINE\SOFTWARE\Foo]`).
    ///
    /// The returned view is [`RegistryView::Default`]; callers that know the
    /// view should use [`RegistryKey::with_view`].
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let without_brackets = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        let without_brackets = without_brackets.trim_start_matches(['-', ' ']);
        if without_brackets.is_empty() {
            return Err(AscError::InvalidData("empty registry key".into()));
        }
        let normalized = without_brackets.replace('/', "\\");
        let mut parts = normalized.splitn(2, '\\');
        let hive_text = parts.next().unwrap_or_default();
        let hive = RegistryHive::parse(hive_text).ok_or_else(|| {
            AscError::InvalidData(format!("unknown registry hive in key: {input}"))
        })?;
        let path = parts.next().unwrap_or("");
        Ok(Self::new(hive, path))
    }

    pub fn with_view(mut self, view: RegistryView) -> Self {
        self.view = view;
        self
    }

    /// This key with one additional path segment.
    pub fn child(&self, name: &str) -> Self {
        let segment = name.trim_matches('\\');
        if segment.is_empty() {
            return self.clone();
        }
        let path = if self.path.is_empty() {
            segment.to_string()
        } else {
            format!("{}\\{}", self.path, segment)
        };
        Self {
            hive: self.hive,
            path,
            view: self.view,
        }
    }

    /// The parent key, or `None` for a hive root.
    pub fn parent(&self) -> Option<Self> {
        if self.path.is_empty() {
            return None;
        }
        let parent = match self.path.rfind('\\') {
            Some(idx) => &self.path[..idx],
            None => "",
        };
        Some(Self {
            hive: self.hive,
            path: parent.to_string(),
            view: self.view,
        })
    }

    /// Last path segment (empty for a hive root).
    pub fn name(&self) -> &str {
        self.path.rsplit('\\').next().unwrap_or("")
    }

    pub fn is_root(&self) -> bool {
        self.path.is_empty()
    }

    /// Path with the long hive name, e.g.
    /// `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows`.
    pub fn full_path(&self) -> String {
        if self.path.is_empty() {
            self.hive.full_name().to_string()
        } else {
            format!("{}\\{}", self.hive.full_name(), self.path)
        }
    }

    /// Path with the short hive name (`HKLM\SOFTWARE\...`).
    pub fn short_path(&self) -> String {
        if self.path.is_empty() {
            self.hive.key().to_string()
        } else {
            format!("{}\\{}", self.hive.key(), self.path)
        }
    }

    /// True when `self` is `other` or an ancestor of `other`.
    pub fn is_ancestor_or_self(&self, other: &RegistryKey) -> bool {
        if self.hive != other.hive || self.view != other.view {
            return false;
        }
        let base = self.path.to_ascii_lowercase();
        let candidate = other.path.to_ascii_lowercase();
        base.is_empty()
            || candidate == base
            || candidate
                .strip_prefix(&base)
                .map(|rest| rest.starts_with('\\'))
                .unwrap_or(false)
    }
}

impl fmt::Display for RegistryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full_path())
    }
}

impl FromStr for RegistryKey {
    type Err = AscError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Normalize a registry subkey path: forward slashes become backslashes,
/// duplicate and leading/trailing separators are removed.
pub fn normalize_registry_path(input: &str) -> String {
    input
        .replace('/', "\\")
        .split('\\')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join("\\")
}

/// User-facing representation of a value name (`@` for the default value).
pub fn display_value_name(name: &str) -> &str {
    if name.is_empty() {
        "@"
    } else {
        name
    }
}

/// Registry value data. This is a useful subset of the Win32 value types; all
/// observed product data fits in these variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum RegistryValue {
    /// `REG_SZ`
    String(String),
    /// `REG_EXPAND_SZ`
    ExpandString(String),
    /// `REG_DWORD`
    Dword(u32),
    /// `REG_QWORD`
    Qword(u64),
    /// `REG_BINARY`
    Binary(Vec<u8>),
    /// `REG_MULTI_SZ`
    MultiString(Vec<String>),
    /// `REG_NONE`
    None,
}

impl RegistryValue {
    pub fn as_string(&self) -> Option<&str> {
        match self {
            Self::String(s) | Self::ExpandString(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Dword(v) => Some(*v),
            _ => None,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Self::String(_) => "REG_SZ",
            Self::ExpandString(_) => "REG_EXPAND_SZ",
            Self::Dword(_) => "REG_DWORD",
            Self::Qword(_) => "REG_QWORD",
            Self::Binary(_) => "REG_BINARY",
            Self::MultiString(_) => "REG_MULTI_SZ",
            Self::None => "REG_NONE",
        }
    }

    /// Approximate number of bytes the value occupies in a hive. Used by the
    /// defrag estimator for the simulated backends.
    pub fn size_bytes(&self) -> u64 {
        match self {
            Self::String(s) | Self::ExpandString(s) => (s.encode_utf16().count() as u64 + 1) * 2,
            Self::Dword(_) => 4,
            Self::Qword(_) => 8,
            Self::Binary(bytes) => bytes.len() as u64,
            Self::MultiString(values) => {
                let units: usize = values.iter().map(|v| v.encode_utf16().count() + 1).sum();
                (units as u64 + 1) * 2
            }
            Self::None => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_short_and_long_names() {
        assert_eq!(
            RegistryKey::parse(r"HKCU\Software\Test").unwrap(),
            RegistryKey::new(RegistryHive::Hkcu, "Software\\Test")
        );
        assert_eq!(
            RegistryKey::parse(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft").unwrap(),
            RegistryKey::new(RegistryHive::Hklm, "SOFTWARE\\Microsoft")
        );
        assert_eq!(
            RegistryKey::parse(r"[HKEY_CLASSES_ROOT\.asc]").unwrap(),
            RegistryKey::new(RegistryHive::Hkcr, ".asc")
        );
    }

    #[test]
    fn parent_and_child_round_trip() {
        let key = RegistryKey::new(RegistryHive::Hklm, "SOFTWARE\\Test\\Child");
        assert_eq!(key.name(), "Child");
        assert_eq!(key.parent().unwrap().path, "SOFTWARE\\Test");
        assert_eq!(key.parent().unwrap().child("Child"), key);
        assert!(RegistryKey::root(RegistryHive::Hku).is_root());
    }
}
