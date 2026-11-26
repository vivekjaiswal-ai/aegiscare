//! `ASCServiceLog\history.ini` reader/writer.
//!
//! The service appends an hourly entry in the observed format:
//!
//! ```ini
//!
//! [2026-11-24]
//! 02:40:54=2 GB
//! 03:11:06=1 GB
//! 05:42:09=881 MB
//! [2026-11-25]
//! 10:17:06=719 MB
//! ```
//!
//! The file is UTF-16LE with a BOM. Entries older than 90 days are pruned by
//! the service. Sizes are the compact product style (`2 GB`, `881 MB`) rather
//! than the two-decimal `human_size` used by the fix reports.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration as ChronoDuration, Local, NaiveDate, NaiveTime, Timelike};
use serde::{Deserialize, Serialize};

use asc_core::error::{AscError, Result};
use asc_core::ini::{decode_text, encode_utf16le};
use asc_core::paths::AppPaths;

/// Number of days the service keeps in `history.ini`.
pub const HISTORY_RETENTION_DAYS: i64 = 90;

const KB: u64 = 1024;
const MB: u64 = 1024 * KB;
const GB: u64 = 1024 * MB;
const TB: u64 = 1024 * GB;

/// One `HH:MM:SS=size` row under a `[YYYY-MM-DD]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHistoryEntry {
    pub date: NaiveDate,
    pub time: NaiveTime,
    pub bytes: u64,
}

impl ServiceHistoryEntry {
    pub fn size_text(&self) -> String {
        format_size(self.bytes)
    }
}

/// Parsed and appendable service history.
#[derive(Debug, Clone, Default)]
pub struct ServiceHistory {
    path: PathBuf,
    entries: BTreeMap<NaiveDate, BTreeMap<NaiveTime, u64>>,
}

impl ServiceHistory {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            entries: BTreeMap::new(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn set_path(&mut self, path: impl Into<PathBuf>) {
        self.path = path.into();
    }

    /// `ASCServiceLog\history.ini` inside the installation.
    pub fn path_for(paths: &AppPaths) -> PathBuf {
        paths.service_log_dir().join("history.ini")
    }

    /// Convenience alias for [`parse_size`].
    pub fn parse_size(text: &str) -> Option<u64> {
        parse_size(text)
    }

    /// Convenience alias for [`format_size`].
    pub fn format_size(bytes: u64) -> String {
        format_size(bytes)
    }

    /// Load from disk. A missing file is an empty history, not an error.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new(path)),
            Err(err) => return Err(AscError::io(path, err)),
        };
        Ok(Self::parse_bytes_with_path(path, &raw))
    }

    pub fn load_at(paths: &AppPaths) -> Result<Self> {
        Self::load(Self::path_for(paths))
    }

    pub fn parse_str(text: &str) -> Self {
        let mut history = Self::default();
        history.parse_into(text);
        history
    }

    pub fn parse_bytes(raw: &[u8]) -> Self {
        Self::parse_str(&decode_text(raw))
    }

    fn parse_bytes_with_path(path: &Path, raw: &[u8]) -> Self {
        let mut history = Self::parse_bytes(raw);
        history.path = path.to_path_buf();
        history
    }

    fn parse_into(&mut self, text: &str) {
        let mut current: Option<NaiveDate> = None;
        for raw_line in text.lines() {
            let line = raw_line.trim_matches('\u{feff}').trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let section = line[1..line.len() - 1].trim();
                current = NaiveDate::parse_from_str(section, "%Y-%m-%d").ok();
                continue;
            }
            let Some(date) = current else {
                continue;
            };
            let Some((time_text, size_text)) = line.split_once('=') else {
                continue;
            };
            let Ok(time) = NaiveTime::parse_from_str(time_text.trim(), "%H:%M:%S") else {
                continue;
            };
            let Some(bytes) = parse_size(size_text) else {
                continue;
            };
            self.entries.entry(date).or_default().insert(time, bytes);
        }
    }

    /// All entries in chronological order.
    pub fn entries(&self) -> Vec<ServiceHistoryEntry> {
        let mut out = Vec::new();
        for (date, times) in &self.entries {
            for (time, bytes) in times {
                out.push(ServiceHistoryEntry {
                    date: *date,
                    time: *time,
                    bytes: *bytes,
                });
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.entries.values().map(BTreeMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> u64 {
        self.entries
            .values()
            .flat_map(BTreeMap::values)
            .fold(0u64, |acc, bytes| acc.saturating_add(*bytes))
    }

    pub fn latest(&self) -> Option<ServiceHistoryEntry> {
        self.entries()
            .into_iter()
            .max_by_key(|entry| (entry.date, entry.time))
    }

    pub fn insert(&mut self, date: NaiveDate, time: NaiveTime, bytes: u64) {
        self.entries.entry(date).or_default().insert(time, bytes);
    }

    /// Append a live timestamp (sub-second precision is truncated).
    pub fn append(&mut self, at: DateTime<Local>, bytes: u64) {
        let time = NaiveTime::from_hms_opt(at.hour(), at.minute(), at.second())
            .unwrap_or_else(|| at.time());
        self.insert(at.date_naive(), time, bytes);
    }

    /// Append a live timestamp using the product's size text (e.g. `"2 GB"`).
    /// Returns `false` when the text cannot be parsed.
    pub fn append_text(&mut self, at: DateTime<Local>, size: &str) -> bool {
        match parse_size(size) {
            Some(bytes) => {
                self.append(at, bytes);
                true
            }
            None => false,
        }
    }

    pub fn append_naive(&mut self, date: NaiveDate, time: NaiveTime, bytes: u64) {
        self.insert(date, time, bytes);
    }

    /// Remove entries older than `keep_days` before `today` and return how many
    /// rows were removed. Entries exactly `keep_days` old are kept.
    pub fn prune(&mut self, today: NaiveDate, keep_days: i64) -> usize {
        let cutoff = today
            .checked_sub_signed(ChronoDuration::days(keep_days.max(0)))
            .unwrap_or(NaiveDate::MIN);
        let before = self.len();
        self.entries.retain(|date, _| *date >= cutoff);
        before - self.len()
    }

    /// Prune against the current local date with [`HISTORY_RETENTION_DAYS`].
    pub fn prune_now(&mut self) -> usize {
        self.prune(Local::now().date_naive(), HISTORY_RETENTION_DAYS)
    }

    pub fn save(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Err(AscError::InvalidData(
                "service history has no path; use ServiceHistory::new".into(),
            ));
        }
        self.save_to(&self.path)
    }

    /// Write UTF-16LE with BOM and the observed layout. The stored path is not
    /// changed.
    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| AscError::io(parent, err))?;
        }
        let mut text = String::from("\r\n");
        for (date, times) in &self.entries {
            text.push('[');
            text.push_str(&date.format("%Y-%m-%d").to_string());
            text.push_str("]\r\n");
            for (time, bytes) in times {
                text.push_str(&time.format("%H:%M:%S").to_string());
                text.push('=');
                text.push_str(&format_size(*bytes));
                text.push_str("\r\n");
            }
        }
        std::fs::write(path, encode_utf16le(&text)).map_err(|err| AscError::io(path, err))
    }
}

/// Format bytes in the product's compact history style: `2 GB`, `881 MB`,
/// `313 MB`, `976 MB`, `512 KB`, `12 B`.
pub fn format_size(bytes: u64) -> String {
    if bytes >= TB {
        format!("{} TB", divide_round(bytes, TB))
    } else if bytes >= GB {
        format!("{} GB", divide_round(bytes, GB))
    } else if bytes >= MB {
        format!("{} MB", divide_round(bytes, MB))
    } else if bytes >= KB {
        format!("{} KB", divide_round(bytes, KB))
    } else {
        format!("{bytes} B")
    }
}

fn divide_round(value: u64, unit: u64) -> u64 {
    (value.saturating_add(unit / 2)) / unit
}

/// Parse `"2 GB"`, `"881 MB"`, `"719 MB"`, `"512 KB"`, `"12 B"`, a bare byte
/// count, or decimal forms such as `"1.5 GB"`. Case-insensitive; SI spellings
/// (`GB`, `GiB`, `G`) are all interpreted as binary units, matching the
/// product's history file.
pub fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let split = text
        .find(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: f64 = number.trim().parse().ok()?;
    if !number.is_finite() || number < 0.0 {
        return None;
    }
    let unit = unit.trim().to_ascii_uppercase().replace([' ', '_'], "");
    let multiplier = match unit.as_str() {
        "" | "B" | "BYTE" | "BYTES" => 1u64,
        "K" | "KB" | "KIB" => KB,
        "M" | "MB" | "MIB" => MB,
        "G" | "GB" | "GIB" => GB,
        "T" | "TB" | "TIB" => TB,
        _ => return None,
    };
    let bytes = number * multiplier as f64;
    if !bytes.is_finite() || bytes > u64::MAX as f64 {
        None
    } else {
        Some(bytes.round() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const OBSERVED: &str = "\r\n[2026-11-24]\r\n02:40:54=2 GB\r\n03:11:06=1 GB\r\n05:42:09=881 MB\r\n06:12:20=313 MB\r\n[2026-11-26]\r\n10:41:14=2 GB\r\n";

    fn date(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap()
    }

    fn time(h: u32, m: u32, s: u32) -> NaiveTime {
        NaiveTime::from_hms_opt(h, m, s).unwrap()
    }

    #[test]
    fn parses_observed_history() {
        let history = ServiceHistory::parse_str(OBSERVED);
        assert_eq!(history.len(), 5);
        assert!(history.entries().windows(2).all(|w| w[0].date <= w[1].date));
        let first = &history.entries()[0];
        assert_eq!(first.date, date(2026, 11, 24));
        assert_eq!(first.time, time(2, 40, 54));
        assert_eq!(first.bytes, 2 * GB);
        assert_eq!(first.size_text(), "2 GB");
        let third = &history.entries()[2];
        assert_eq!(third.bytes, 881 * MB);
        assert_eq!(
            history.total_bytes(),
            2 * GB + GB + 881 * MB + 313 * MB + 2 * GB
        );
        assert_eq!(history.latest().unwrap().date, date(2026, 11, 26));
    }

    #[test]
    fn parses_and_formats_product_sizes() {
        assert_eq!(parse_size("2 GB"), Some(2 * GB));
        assert_eq!(parse_size("881 MB"), Some(881 * MB));
        assert_eq!(parse_size("313 mb"), Some(313 * MB));
        assert_eq!(parse_size("1.5 GB"), Some(GB + GB / 2));
        assert_eq!(parse_size("512KB"), Some(512 * KB));
        assert_eq!(parse_size("12 B"), Some(12));
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("nonsense"), None);
        assert_eq!(parse_size("-2 GB"), None);
        assert_eq!(parse_size("2 parsecs"), None);

        assert_eq!(format_size(2 * GB), "2 GB");
        assert_eq!(format_size(881 * MB), "881 MB");
        assert_eq!(format_size(313 * MB), "313 MB");
        assert_eq!(format_size(976 * MB), "976 MB");
        assert_eq!(format_size(512 * KB), "512 KB");
        assert_eq!(format_size(12), "12 B");
    }

    #[test]
    fn append_and_round_trip_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ASCServiceLog").join("history.ini");
        let mut history = ServiceHistory::new(&path);
        history.append_naive(date(2026, 11, 26), time(10, 41, 14), 2 * GB);
        history.append_naive(date(2026, 11, 26), time(11, 11, 20), 881 * MB);
        history.append_naive(date(2026, 11, 27), time(0, 1, 2), 3 * GB);
        history.save().unwrap();

        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[..2], &[0xFF, 0xFE]);
        let loaded = ServiceHistory::load(&path).unwrap();
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded.entries(), history.entries());
        assert_eq!(loaded.path(), path);

        // Same timestamp is replaced, not duplicated.
        let mut loaded = loaded;
        loaded.insert(date(2026, 11, 26), time(10, 41, 14), GB);
        assert_eq!(loaded.len(), 3);
    }

    #[test]
    fn prune_keeps_ninety_days() {
        let mut history = ServiceHistory::new("history.ini");
        let today = date(2026, 11, 26);
        history.insert(today - ChronoDuration::days(120), time(1, 0, 0), GB);
        history.insert(today - ChronoDuration::days(91), time(2, 0, 0), GB);
        history.insert(today - ChronoDuration::days(90), time(3, 0, 0), GB);
        history.insert(today - ChronoDuration::days(10), time(4, 0, 0), GB);
        history.insert(today, time(5, 0, 0), GB);

        let removed = history.prune(today, HISTORY_RETENTION_DAYS);
        assert_eq!(removed, 2);
        assert_eq!(history.len(), 3);
        assert!(history
            .entries()
            .iter()
            .all(|entry| entry.date >= today - ChronoDuration::days(90)));
        assert_eq!(history.prune(today, 90), 0);
    }

    #[test]
    fn append_text_accepts_observed_sizes() {
        let mut history = ServiceHistory::new("history.ini");
        let at = Local.with_ymd_and_hms(2026, 11, 26, 10, 41, 14).unwrap();
        let later = Local.with_ymd_and_hms(2026, 11, 26, 11, 41, 14).unwrap();
        assert!(history.append_text(at, "2 GB"));
        assert!(history.append_text(later, "719 MB"));
        assert!(!history.append_text(at, "many"));
        assert_eq!(history.len(), 2);
        assert_eq!(history.entries()[0].time, time(10, 41, 14));
        assert_eq!(history.entries()[1].bytes, 719 * MB);
    }

    #[test]
    fn loads_from_app_paths() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths {
            install_dir: dir.path().join("install"),
            ..AppPaths::default()
        };
        let path = ServiceHistory::path_for(&paths);
        assert!(path.ends_with("ASCServiceLog/history.ini"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, encode_utf16le(OBSERVED)).unwrap();
        let history = ServiceHistory::load_at(&paths).unwrap();
        assert_eq!(history.len(), 5);
    }

    #[test]
    fn missing_file_loads_empty() {
        let dir = tempfile::tempdir().unwrap();
        let history = ServiceHistory::load(dir.path().join("nope.ini")).unwrap();
        assert!(history.is_empty());
        assert_eq!(history.total_bytes(), 0);
    }
}
