//! `HealthLevel.ini` reader/writer.
//!
//! Observed location (`Display.log`):
//! `C:\Users\<user>\AppData\LocalLow\IObit\Advanced SystemCare\HealthLevel.ini`.
//! The service, main UI and tray update the same file; `Display.log` records
//! the writer markers `By_Service`, `By_ASC` and the `PostMessage A13` refresh
//! sent to `ASCTray`, `Monitor` and `ASC`.

use std::path::{Path, PathBuf};

use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use asc_core::error::{AscError, Result};
use asc_core::ini::Ini;
use asc_core::paths::AppPaths;

/// Contents of `HealthLevel.ini`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthLevel {
    /// Clamped to `0..=100`.
    pub level: u8,
    pub last_update: Option<DateTime<Utc>>,
    /// Writer marker: `By_Service`, `By_ASC` or `By_Tray`.
    pub by: String,
}

impl Default for HealthLevel {
    fn default() -> Self {
        Self {
            level: 100,
            last_update: None,
            by: String::new(),
        }
    }
}

impl HealthLevel {
    pub fn new(level: u8, by: impl Into<String>) -> Self {
        Self {
            level: level.min(100),
            last_update: Some(Utc::now()),
            by: by.into(),
        }
    }

    /// Read from an arbitrary path. A missing file yields [`Self::default`].
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let ini = match Ini::load(path) {
            Ok(ini) => ini,
            Err(AscError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(err) => return Err(err),
        };
        Ok(Self::from_ini(&ini))
    }

    pub fn load_or_default(path: impl AsRef<Path>) -> Self {
        Self::load(path).unwrap_or_default()
    }

    /// Read `AppPaths::health_ini()` for the current installation.
    pub fn load_at(paths: &AppPaths) -> Self {
        Self::load_or_default(paths.health_ini())
    }

    pub fn from_ini(ini: &Ini) -> Self {
        let level = ini
            .get("Health", "Level")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(100)
            .clamp(0, 100) as u8;
        let last_update = ini.get("Health", "LastUpdate").and_then(parse_timestamp);
        let by = ini
            .get("Health", "By")
            .unwrap_or_default()
            .trim()
            .to_string();
        Self {
            level,
            last_update,
            by,
        }
    }

    pub fn to_ini(&self) -> Ini {
        let mut ini = Ini::new();
        ini.set("Health", "Level", self.level.min(100).to_string());
        if let Some(ts) = self.last_update {
            ini.set(
                "Health",
                "LastUpdate",
                ts.to_rfc3339_opts(SecondsFormat::Secs, true),
            );
        }
        ini.set("Health", "By", self.by.clone());
        ini
    }

    /// Write to `AppPaths::health_ini()` (creates the LocalLow directory).
    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        self.save_to(paths.health_ini())
    }

    /// Write to an arbitrary path, UTF-16LE with BOM like the product's INIs.
    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        self.to_ini().save(path)
    }

    pub fn path_for(paths: &AppPaths) -> PathBuf {
        paths.health_ini()
    }
}

/// Who is publishing a health level. The string values match `Display.log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthWriter {
    Service,
    Asc,
    Tray,
}

impl HealthWriter {
    pub fn by_name(self) -> &'static str {
        match self {
            Self::Service => "By_Service",
            Self::Asc => "By_ASC",
            Self::Tray => "By_Tray",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "by_service" | "service" => Some(Self::Service),
            "by_asc" | "asc" => Some(Self::Asc),
            "by_tray" | "tray" => Some(Self::Tray),
            _ => None,
        }
    }

    /// Publish `level` to `AppPaths::health_ini()` and return the stored state.
    pub fn write(self, level: u8, paths: &AppPaths) -> Result<HealthLevel> {
        self.write_to(level, paths.health_ini())
    }

    /// Publish `level` to an arbitrary path.
    pub fn write_to(self, level: u8, path: impl AsRef<Path>) -> Result<HealthLevel> {
        let state = HealthLevel::new(level, self.by_name());
        state.save_to(path)?;
        Ok(state)
    }
}

impl std::fmt::Display for HealthWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.by_name())
    }
}

/// Convenience form matching `HealthWriter::write(level, by)`.
pub fn write_health_level(level: u8, by: HealthWriter, paths: &AppPaths) -> Result<HealthLevel> {
    by.write(level, paths)
}

fn parse_timestamp(value: &str) -> Option<DateTime<Utc>> {
    let value = value.trim();
    if let Ok(parsed) = DateTime::parse_from_rfc3339(value) {
        return Some(parsed.with_timezone(&Utc));
    }
    // The original service may write a local `YYYY-MM-DD HH:MM:SS` stamp.
    if let Ok(naive) = NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S") {
        return Some(naive.and_utc());
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M") {
        return Some(naive.and_utc());
    }
    if let Ok(date) = NaiveDate::parse_from_str(value, "%Y-%m-%d") {
        return Some(date.and_hms_opt(0, 0, 0)?.and_utc());
    }
    // Also accept a Unix timestamp, as some service builds used one.
    value
        .parse::<i64>()
        .ok()
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_utf16_ini() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("HealthLevel.ini");
        let written = HealthWriter::Service.write_to(77, &path).unwrap();
        assert_eq!(written.by, "By_Service");
        assert_eq!(written.level, 77);

        let loaded = HealthLevel::load(&path).unwrap();
        assert_eq!(loaded.level, 77);
        assert_eq!(loaded.by, "By_Service");
        assert!(loaded.last_update.is_some());

        // The product writes UTF-16LE with a BOM.
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[..2], &[0xFF, 0xFE]);
    }

    #[test]
    fn writer_names_match_display_log() {
        assert_eq!(HealthWriter::Service.by_name(), "By_Service");
        assert_eq!(HealthWriter::Asc.by_name(), "By_ASC");
        assert_eq!(HealthWriter::Tray.by_name(), "By_Tray");
        assert_eq!(HealthWriter::from_name("By_ASC"), Some(HealthWriter::Asc));
        assert_eq!(HealthWriter::from_name("by_tray"), Some(HealthWriter::Tray));
        assert_eq!(HealthWriter::from_name("nobody"), None);
    }

    #[test]
    fn parses_alternate_timestamp_and_clamps_level() {
        let mut ini = Ini::new();
        ini.set("Health", "Level", "150");
        ini.set("Health", "LastUpdate", "1764028854");
        ini.set("Health", "By", "By_Tray");
        let state = HealthLevel::from_ini(&ini);
        assert_eq!(state.level, 100);
        assert_eq!(state.by, "By_Tray");
        assert_eq!(state.last_update.unwrap().timestamp(), 1_764_028_854);

        ini.set("Health", "LastUpdate", "2026-11-24 01:28:35");
        assert_eq!(
            HealthLevel::from_ini(&ini)
                .last_update
                .unwrap()
                .to_rfc3339(),
            "2026-11-24T01:28:35+00:00"
        );
    }

    #[test]
    fn missing_file_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let state = HealthLevel::load(dir.path().join("absent.ini")).unwrap();
        assert_eq!(state, HealthLevel::default());
        assert_eq!(state.level, 100);
    }

    #[test]
    fn writes_to_app_paths() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths {
            local_low_dir: dir
                .path()
                .join("LocalLow")
                .join("IObit")
                .join("Advanced SystemCare"),
            ..AppPaths::default()
        };
        let state = write_health_level(42, HealthWriter::Asc, &paths).unwrap();
        assert_eq!(state.level, 42);
        assert!(paths.health_ini().exists());
        assert_eq!(HealthLevel::load_at(&paths).level, 42);
        assert_eq!(HealthLevel::load_at(&paths).by, "By_ASC");
    }
}
