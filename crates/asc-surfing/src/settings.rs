//! Surfing Protection settings from `Adblock/db/settings.ini` and
//! `Adblock/db/prefs.json`.
//!
//! `settings.ini` is UTF-16LE with a BOM in the shipped product:
//!
//! ```ini
//! [Settings]
//! language=en
//! pluginversion=2.0.1
//! ```
//!
//! `prefs.json` stores the filter-list update state used by the adblock
//! engine. Unknown fields are ignored, so newer list packages keep loading.

use std::path::Path;

use asc_core::ini::{decode_text, encode_utf16le, Ini};
use asc_core::{AscError, Result};
use serde::{Deserialize, Serialize};

/// `prefs.json` contents. The mixed camelCase/snake_case keys come from the
/// shipped file and are preserved verbatim.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PrefsFile {
    #[serde(rename = "currentVersion", default)]
    pub current_version: String,
    #[serde(rename = "notificationdata", default)]
    pub notification_data: NotificationData,
    #[serde(rename = "update_soft_expiration", default)]
    pub update_soft_expiration: Option<i64>,
    #[serde(rename = "update_hard_expiration", default)]
    pub update_hard_expiration: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NotificationData {
    #[serde(rename = "lastCheck", default)]
    pub last_check: Option<i64>,
    #[serde(rename = "softExpiration", default)]
    pub soft_expiration: Option<i64>,
    #[serde(rename = "hardExpiration", default)]
    pub hard_expiration: Option<i64>,
    #[serde(rename = "lastError", default)]
    pub last_error: i64,
    #[serde(rename = "downloadStatus", default)]
    pub download_status: String,
    #[serde(default)]
    pub data: NotificationPayload,
    #[serde(rename = "downloadCount", default)]
    pub download_count: u64,
    #[serde(default)]
    pub shown: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NotificationPayload {
    #[serde(default)]
    pub notifications: Vec<serde_json::Value>,
    #[serde(default)]
    pub version: String,
}

/// Effective Surfing Protection settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SPSettings {
    pub language: String,
    pub plugin_version: String,
    /// Protection toggle. The shipped ini does not always contain it; the
    /// product defaults to enabled.
    pub enabled: bool,
    pub prefs: PrefsFile,
}

impl Default for SPSettings {
    fn default() -> Self {
        Self {
            language: "en".to_string(),
            plugin_version: String::new(),
            enabled: true,
            prefs: PrefsFile::default(),
        }
    }
}

impl SPSettings {
    /// Load `<dir>/settings.ini` and `<dir>/prefs.json`. Missing files are
    /// defaults; malformed JSON is an error. `dir` may also be the
    /// `Surfing Protection` root, in which case `Adblock/db` is used.
    pub fn load(dir: &Path) -> Result<Self> {
        let base = settings_base(dir);
        let ini_path = base.join("settings.ini");
        let prefs_path = base.join("prefs.json");
        let ini_bytes = if ini_path.is_file() {
            Some(std::fs::read(&ini_path).map_err(|e| AscError::io(&ini_path, e))?)
        } else {
            None
        };
        let prefs_bytes = if prefs_path.is_file() {
            Some(std::fs::read(&prefs_path).map_err(|e| AscError::io(&prefs_path, e))?)
        } else {
            None
        };
        Self::from_bytes(ini_bytes.as_deref(), prefs_bytes.as_deref()).map_err(|err| match err {
            AscError::InvalidData(message) if prefs_path.is_file() => {
                AscError::InvalidData(format!("{}: {message}", prefs_path.display()))
            }
            other => other,
        })
    }

    /// Load, falling back to defaults when anything is missing or malformed.
    pub fn load_or_default(dir: &Path) -> Self {
        Self::load(dir).unwrap_or_default()
    }

    /// Parse in-memory contents (used by tests and the update pipeline).
    pub fn from_bytes(ini_bytes: Option<&[u8]>, prefs_bytes: Option<&[u8]>) -> Result<Self> {
        let mut settings = SPSettings::default();
        if let Some(raw) = ini_bytes {
            let ini = Ini::parse_bytes(raw);
            settings.language = ini
                .get("Settings", "language")
                .or_else(|| ini.get("Settings", "Language"))
                .unwrap_or("en")
                .trim()
                .to_string();
            settings.plugin_version = ini
                .get("Settings", "pluginversion")
                .or_else(|| ini.get("Settings", "PluginVersion"))
                .unwrap_or("")
                .trim()
                .to_string();
            settings.enabled = ini
                .get_bool("Settings", "enabled")
                .or_else(|| ini.get_bool("Settings", "Enabled"))
                .unwrap_or(true);
        }
        if let Some(raw) = prefs_bytes {
            if !raw.is_empty() {
                let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
                let text = std::str::from_utf8(raw)
                    .map_err(|e| AscError::InvalidData(format!("prefs.json is not UTF-8: {e}")))?;
                settings.prefs = serde_json::from_str(text)
                    .map_err(|e| AscError::InvalidData(format!("invalid prefs.json: {e}")))?;
            }
        }
        Ok(settings)
    }

    pub fn current_version(&self) -> &str {
        &self.prefs.current_version
    }

    pub fn update_soft_expiration(&self) -> Option<i64> {
        self.prefs
            .update_soft_expiration
            .or(self.prefs.notification_data.soft_expiration)
    }

    pub fn update_hard_expiration(&self) -> Option<i64> {
        self.prefs
            .update_hard_expiration
            .or(self.prefs.notification_data.hard_expiration)
    }

    /// Whether the filter-list package should be refreshed by `now_ms`
    /// (Unix epoch milliseconds, the unit used by the shipped prefs file).
    pub fn is_update_expired(&self, now_ms: i64) -> bool {
        match self.update_hard_expiration() {
            Some(expiration) => now_ms >= expiration,
            None => true,
        }
    }

    pub fn last_check(&self) -> Option<i64> {
        self.prefs.notification_data.last_check
    }

    pub fn download_status(&self) -> &str {
        &self.prefs.notification_data.download_status
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn to_prefs_json(&self) -> Result<String> {
        serde_json::to_string_pretty(&self.prefs)
            .map_err(|e| AscError::InvalidData(format!("cannot serialise prefs.json: {e}")))
    }

    /// Persist settings using the product's encodings: UTF-16LE+BOM ini and
    /// UTF-8 JSON without a BOM.
    pub fn save(&self, dir: &Path) -> Result<()> {
        let dir = settings_base(dir);
        std::fs::create_dir_all(&dir).map_err(|e| AscError::io(&dir, e))?;
        let ini_path = dir.join("settings.ini");
        let mut ini = if ini_path.is_file() {
            Ini::load(&ini_path).unwrap_or_default()
        } else {
            Ini::new()
        };
        ini.set("Settings", "language", self.language.clone());
        ini.set("Settings", "pluginversion", self.plugin_version.clone());
        ini.set("Settings", "enabled", if self.enabled { "1" } else { "0" });
        let ini_bytes = encode_utf16le(&ini_to_string(&ini));
        std::fs::write(&ini_path, ini_bytes).map_err(|e| AscError::io(&ini_path, e))?;

        let prefs_path = dir.join("prefs.json");
        let mut json = serde_json::to_vec_pretty(&self.prefs)
            .map_err(|e| AscError::InvalidData(format!("cannot serialise prefs.json: {e}")))?;
        json.push(b'\n');
        std::fs::write(&prefs_path, json).map_err(|e| AscError::io(&prefs_path, e))?;
        Ok(())
    }

    /// Load from the `Surfing Protection` root rather than `Adblock/db`.
    pub fn load_from_root(root: &Path) -> Result<Self> {
        Self::load(&root.join("Adblock/db"))
    }

    /// Cheap accessor for the decoded ini bytes (useful for the tray/GUI).
    pub fn decode_ini(raw: &[u8]) -> String {
        decode_text(raw)
    }
}

fn settings_base(dir: &Path) -> std::path::PathBuf {
    if dir.join("settings.ini").is_file() || dir.join("prefs.json").is_file() {
        dir.to_path_buf()
    } else if dir.join("Adblock/db").is_dir() {
        dir.join("Adblock/db")
    } else {
        dir.to_path_buf()
    }
}

fn ini_to_string(ini: &Ini) -> String {
    let mut out = String::new();
    for (section, values) in ini.sections() {
        out.push('[');
        out.push_str(section);
        out.push_str("]\r\n");
        for (key, value) in values {
            out.push_str(key);
            out.push('=');
            out.push_str(value);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped_prefs() -> &'static str {
        r#"{"currentVersion":"1.5","notificationdata":{"lastCheck":1460204249109,"softExpiration":1460258685618,"hardExpiration":1460344649895,"lastError":0,"downloadStatus":"synchronize_ok","data":{"notifications":[],"version":"201604090317"},"downloadCount":2,"shown":[]},"update_soft_expiration":1460086412584,"update_hard_expiration":1460186072708}"#
    }

    #[test]
    fn parses_utf16_ini_and_prefs_json() {
        let ini = encode_utf16le("\u{feff}[Settings]\r\nlanguage=en\r\npluginversion=2.0.1\r\n");
        let settings =
            SPSettings::from_bytes(Some(&ini), Some(shipped_prefs().as_bytes())).unwrap();
        assert_eq!(settings.language, "en");
        assert_eq!(settings.plugin_version, "2.0.1");
        assert!(settings.enabled);
        assert_eq!(settings.current_version(), "1.5");
        assert_eq!(settings.download_status(), "synchronize_ok");
        assert_eq!(settings.last_check(), Some(1460204249109));
        assert_eq!(settings.prefs.notification_data.download_count, 2);
        assert_eq!(
            settings.prefs.notification_data.data.version,
            "201604090317"
        );
        assert_eq!(settings.update_hard_expiration(), Some(1460186072708));
        assert!(settings.is_update_expired(1460186072708));
        assert!(!settings.is_update_expired(1460186072707));
    }

    #[test]
    fn missing_files_and_malformed_prefs_are_handled() {
        let dir = tempfile::tempdir().unwrap();
        let settings = SPSettings::load(dir.path()).unwrap();
        assert_eq!(settings.language, "en");
        assert!(settings.enabled);
        assert!(settings.is_update_expired(0));

        assert!(SPSettings::from_bytes(None, Some(b"{not json")).is_err());
        let fallback = SPSettings::load_or_default(dir.path());
        assert_eq!(fallback, SPSettings::default());
    }

    #[test]
    fn round_trips_through_save() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = SPSettings::from_bytes(None, Some(shipped_prefs().as_bytes())).unwrap();
        settings.language = "de".into();
        settings.plugin_version = "2.0.2".into();
        settings.set_enabled(false);
        settings.save(dir.path()).unwrap();

        let loaded = SPSettings::load(dir.path()).unwrap();
        assert_eq!(loaded.language, "de");
        assert_eq!(loaded.plugin_version, "2.0.2");
        assert!(!loaded.enabled);
        assert_eq!(loaded.current_version(), "1.5");
        assert_eq!(loaded.last_check(), Some(1460204249109));
    }
}
