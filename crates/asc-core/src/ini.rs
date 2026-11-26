use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{AscError, Result};

/// INI document compatible with the files shipped by Advanced SystemCare.
///
/// The original product writes UTF-16LE with a BOM for `Common.ini`,
/// `Language/*.lng` and `DetectionEx.ini`, and UTF-16LE or UTF-8 for update
/// metadata. This parser accepts UTF-16LE/BE (with BOM), UTF-8 (with or
/// without BOM) and plain ASCII, and writes UTF-16LE with BOM by default to
/// match the product's own files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ini {
    sections: BTreeMap<String, BTreeMap<String, String>>,
    /// Original section order, for round-tripping update files.
    order: Vec<String>,
}

impl Ini {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parse_bytes(raw: &[u8]) -> Self {
        let text = decode_text(raw);
        Self::parse_str(&text)
    }

    pub fn parse_str(text: &str) -> Self {
        let mut ini = Ini::new();
        let mut current = String::from("General");
        ini.ensure_section(&current);
        for line in text.lines() {
            let line = line.trim_matches('\u{feff}').trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                current = line[1..line.len() - 1].trim().to_string();
                ini.ensure_section(&current);
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                ini.set(&current, key.trim(), value.trim());
            }
        }
        ini
    }

    fn ensure_section(&mut self, section: &str) {
        if !self.sections.contains_key(section) {
            self.order.push(section.to_string());
            self.sections.insert(section.to_string(), BTreeMap::new());
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
        Ok(Self::parse_bytes(&raw))
    }

    /// Load, returning an empty document when the file does not exist.
    pub fn load_or_default(path: impl AsRef<Path>) -> Self {
        Self::load(path).unwrap_or_default()
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        self.save_with_encoding(path, true)
    }

    pub fn save_with_encoding(&self, path: impl AsRef<Path>, utf16: bool) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
        }
        let text = self.to_string();
        let bytes = if utf16 {
            encode_utf16le(&text)
        } else {
            let mut b = Vec::with_capacity(text.len() + 3);
            b.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            b.extend_from_slice(text.as_bytes());
            b
        };
        std::fs::write(path, bytes).map_err(|e| AscError::io(path, e))
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.sections.get(section)?.get(key).map(String::as_str)
    }

    pub fn get_or<'a>(&'a self, section: &str, key: &str, default: &'a str) -> &'a str {
        self.get(section, key).unwrap_or(default)
    }

    pub fn get_i64(&self, section: &str, key: &str) -> Option<i64> {
        self.get(section, key)?.trim().parse().ok()
    }

    pub fn get_u64(&self, section: &str, key: &str) -> Option<u64> {
        self.get(section, key)?.trim().parse().ok()
    }

    pub fn get_bool(&self, section: &str, key: &str) -> Option<bool> {
        self.get(section, key).and_then(parse_bool)
    }

    pub fn set(&mut self, section: &str, key: &str, value: impl Into<String>) {
        self.ensure_section(section);
        self.sections
            .get_mut(section)
            .expect("section just created")
            .insert(key.to_string(), value.into());
    }

    pub fn set_i64(&mut self, section: &str, key: &str, value: i64) {
        self.set(section, key, value.to_string());
    }

    pub fn remove(&mut self, section: &str, key: &str) -> Option<String> {
        self.sections.get_mut(section)?.remove(key)
    }

    pub fn section(&self, section: &str) -> Option<&BTreeMap<String, String>> {
        self.sections.get(section)
    }

    pub fn sections(&self) -> impl Iterator<Item = (&str, &BTreeMap<String, String>)> {
        self.sections.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn section_names(&self) -> Vec<String> {
        self.order.clone()
    }

    pub fn contains_section(&self, section: &str) -> bool {
        self.sections.contains_key(section)
    }

    pub fn merge(&mut self, other: &Ini) {
        for (section, values) in &other.sections {
            for (key, value) in values {
                self.set(section, key, value.clone());
            }
        }
    }
}

impl std::fmt::Display for Ini {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for section in &self.order {
            let Some(values) = self.sections.get(section) else {
                continue;
            };
            write!(f, "[{section}]\r\n")?;
            for (key, value) in values {
                write!(f, "{key}={value}\r\n")?;
            }
            f.write_str("\r\n")?;
        }
        Ok(())
    }
}

pub fn decode_text(raw: &[u8]) -> String {
    if raw.starts_with(&[0xFF, 0xFE]) {
        let (text, _, _) = encoding_rs::UTF_16LE.decode(&raw[2..]);
        text.into_owned()
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        let (text, _, _) = encoding_rs::UTF_16BE.decode(&raw[2..]);
        text.into_owned()
    } else if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(&raw[3..]).into_owned()
    } else if raw.iter().take(64).filter(|b| **b == 0).count() > 8 {
        // Heuristic for BOM-less UTF-16LE files produced by some updater tools.
        let (text, _, _) = encoding_rs::UTF_16LE.decode(raw);
        text.into_owned()
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

pub fn encode_utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2 + 2);
    out.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

pub fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "-1" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Read an INI file relative to a root, accepting either encoding.
pub fn load_relative(root: impl AsRef<Path>, relative: &str) -> Ini {
    let path = PathBuf::from(root.as_ref()).join(relative);
    Ini::load_or_default(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utf16() {
        let raw = encode_utf16le("[Main]\r\nDisplayName=English\r\nA=1\r\n");
        let ini = Ini::parse_bytes(&raw);
        assert_eq!(ini.get("Main", "DisplayName"), Some("English"));
        assert_eq!(ini.get_i64("Main", "A"), Some(1));
    }

    #[test]
    fn round_trips() {
        let mut ini = Ini::new();
        ini.set("X", "Y", "Z");
        let text = ini.to_string();
        let back = Ini::parse_str(&text);
        assert_eq!(back.get("X", "Y"), Some("Z"));
    }

    #[test]
    fn merges() {
        let mut a = Ini::new();
        a.set("s", "a", "1");
        let mut b = Ini::new();
        b.set("s", "b", "2");
        a.merge(&b);
        assert_eq!(a.get("s", "a"), Some("1"));
        assert_eq!(a.get("s", "b"), Some("2"));
    }
}
