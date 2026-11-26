use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use asc_core::{AscError, Result};
use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, NaiveTime};
use serde::{Deserialize, Serialize};

use crate::state::atomic_write;

const KB: u64 = 1024;
const MB: u64 = 1024 * KB;
const GB: u64 = 1024 * MB;
const TB: u64 = 1024 * GB;

/// One `HH:MM:SS=2 GB` line in `history.ini`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthSample {
    pub at: NaiveDateTime,
    pub bytes: u64,
}

impl HealthSample {
    pub fn new(at: NaiveDateTime, bytes: u64) -> Self {
        Self { at, bytes }
    }

    pub fn formatted_size(&self) -> String {
        format_size(self.bytes)
    }
}

/// Writer/reader for `ASCServiceLog/history.ini`.
///
/// The shipped file is UTF-16LE with a BOM and CRLF line endings:
///
/// ```text
/// \r\n[2026-11-24]\r\n02:40:54=2 GB\r\n03:11:06=1 GB\r\n...
/// ```
///
/// `history.ini` is small, so every append rewrites the complete document
/// through [`atomic_write`]. That keeps the section ordering, removes duplicate
/// timestamps and never leaves a half-written UTF-16 line.
#[derive(Debug, Clone)]
pub struct HealthHistory {
    path: PathBuf,
    sections: BTreeMap<NaiveDate, Vec<HealthSample>>,
}

impl HealthHistory {
    /// Create an empty history bound to `path` (nothing is written until the
    /// first append/save).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            sections: BTreeMap::new(),
        }
    }

    /// The product location inside the writable data directory.
    pub fn at(data_dir: impl AsRef<Path>) -> Self {
        Self::new(data_dir.as_ref().join("ASCServiceLog").join("history.ini"))
    }

    /// Open an existing file, decoding UTF-16LE (product) or UTF-8.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let mut history = Self::new(path.clone());
        if path.exists() {
            let bytes = std::fs::read(&path).map_err(|e| AscError::io(&path, e))?;
            let text = decode(&bytes);
            history.sections = parse_sections(&text);
        }
        Ok(history)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a sample in local time and persist immediately.
    pub fn append(&mut self, at: DateTime<Local>, bytes: u64) -> Result<()> {
        self.append_naive(at.naive_local(), bytes)
    }

    /// Append a pre-computed local timestamp (used by tests and imports).
    pub fn append_naive(&mut self, at: NaiveDateTime, bytes: u64) -> Result<()> {
        let date = at.date();
        let entries = self.sections.entry(date).or_default();
        let sample = HealthSample::new(at, bytes);
        if let Some(existing) = entries.iter_mut().find(|s| s.at.time() == at.time()) {
            *existing = sample;
        } else {
            entries.push(sample);
            entries.sort_by_key(|s| s.at);
        }
        self.save()
    }

    /// All samples in chronological order.
    pub fn samples(&self) -> Vec<&HealthSample> {
        self.sections.values().flatten().collect()
    }

    pub fn len(&self) -> usize {
        self.sections.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn dates(&self) -> impl Iterator<Item = &NaiveDate> {
        self.sections.keys()
    }

    /// Render the exact product text format (CRLF, no trailing blank line).
    pub fn render(&self) -> String {
        let mut out = String::new();
        // The shipped file starts with an empty line after the BOM.
        out.push_str("\r\n");
        for (date, samples) in &self.sections {
            out.push('[');
            out.push_str(&date.format("%Y-%m-%d").to_string());
            out.push_str("]\r\n");
            for sample in samples {
                out.push_str(&sample.at.format("%H:%M:%S").to_string());
                out.push('=');
                out.push_str(&format_size(sample.bytes));
                out.push_str("\r\n");
            }
        }
        out
    }

    /// Persist the document as UTF-16LE with BOM and CRLF line endings.
    pub fn save(&self) -> Result<()> {
        let text = self.render();
        let mut bytes = Vec::with_capacity(2 + text.len() * 2);
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        atomic_write(&self.path, &bytes)
    }
}

/// Format a byte count the way the service log does: `2 GB`, `881 MB`,
/// `313 MB`. Values are rounded to the nearest whole unit.
pub fn format_size(bytes: u64) -> String {
    if bytes >= TB {
        format!("{} TB", (bytes + TB / 2) / TB)
    } else if bytes >= GB {
        format!("{} GB", (bytes + GB / 2) / GB)
    } else if bytes >= MB {
        format!("{} MB", (bytes + MB / 2) / MB)
    } else if bytes >= KB {
        format!("{} KB", (bytes + KB / 2) / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Parse strings such as `2 GB`, `881 MB` or `313 mb` back to bytes.
pub fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let split = text
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == ','))
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let value: f64 = number.replace(',', ".").parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let multiplier = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => KB,
        "M" | "MB" | "MIB" => MB,
        "G" | "GB" | "GIB" => GB,
        "T" | "TB" | "TIB" => TB,
        _ => return None,
    };
    Some((value * multiplier as f64).round() as u64)
}

fn decode(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(&bytes[3..]).into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn parse_sections(text: &str) -> BTreeMap<NaiveDate, Vec<HealthSample>> {
    let mut sections: BTreeMap<NaiveDate, Vec<HealthSample>> = BTreeMap::new();
    let mut current: Option<NaiveDate> = None;

    for raw in text.lines() {
        let line = raw.trim().trim_start_matches('\u{feff}');
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = &line[1..line.len() - 1];
            current = NaiveDate::parse_from_str(inner, "%Y-%m-%d").ok();
            if let Some(date) = current {
                sections.entry(date).or_default();
            }
            continue;
        }
        let Some(date) = current else { continue };
        let Some((time, size)) = line.split_once('=') else {
            continue;
        };
        let Ok(time) = NaiveTime::parse_from_str(time.trim(), "%H:%M:%S") else {
            continue;
        };
        let Some(bytes) = parse_size(size) else {
            continue;
        };
        let sample = HealthSample::new(date.and_time(time), bytes);
        let entries = sections.entry(date).or_default();
        if let Some(existing) = entries.iter_mut().find(|s| s.at.time() == time) {
            *existing = sample;
        } else {
            entries.push(sample);
            entries.sort_by_key(|s| s.at);
        }
    }
    sections
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at: NaiveDateTime, bytes: u64) -> HealthSample {
        HealthSample::new(at, bytes)
    }

    #[test]
    fn format_and_parse_sizes() {
        assert_eq!(format_size(2 * GB), "2 GB");
        assert_eq!(format_size(881 * MB), "881 MB");
        assert_eq!(format_size(313 * MB), "313 MB");
        assert_eq!(format_size(0), "0 B");
        assert_eq!(parse_size("2 GB"), Some(2 * GB));
        assert_eq!(parse_size("881 MB"), Some(881 * MB));
        assert_eq!(parse_size("1.5 GB"), Some(GB + GB / 2));
        assert_eq!(parse_size("nonsense"), None);
    }

    #[test]
    fn appends_in_product_history_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ASCServiceLog/history.ini");
        let mut history = HealthHistory::open(&path).unwrap();

        let day1 = NaiveDate::from_ymd_opt(2026, 11, 24).unwrap();
        let day2 = NaiveDate::from_ymd_opt(2026, 11, 25).unwrap();
        history
            .append_naive(day1.and_hms_opt(2, 40, 54).unwrap(), 2 * GB)
            .unwrap();
        history
            .append_naive(day1.and_hms_opt(3, 11, 6).unwrap(), GB)
            .unwrap();
        // Out-of-order insert is sorted by time.
        history
            .append_naive(day1.and_hms_opt(2, 50, 0).unwrap(), 881 * MB)
            .unwrap();
        history
            .append_naive(day2.and_hms_opt(10, 17, 6).unwrap(), 719 * MB)
            .unwrap();

        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let text = decode(&bytes);
        assert!(text.starts_with("\r\n[2026-11-24]\r\n02:40:54=2 GB\r\n"));
        assert!(text.contains("02:50:00=881 MB\r\n03:11:06=1 GB\r\n"));
        assert!(text.contains("\r\n[2026-11-25]\r\n10:17:06=719 MB\r\n"));

        let reread = HealthHistory::open(&path).unwrap();
        assert_eq!(reread.len(), 4);
        let samples = reread.samples();
        assert_eq!(
            samples[0],
            &sample(day1.and_hms_opt(2, 40, 54).unwrap(), 2 * GB)
        );
        assert_eq!(
            samples[3],
            &sample(day2.and_hms_opt(10, 17, 6).unwrap(), 719 * MB)
        );

        // Same second replaces rather than duplicates.
        history
            .append_naive(day1.and_hms_opt(2, 40, 54).unwrap(), 3 * GB)
            .unwrap();
        assert_eq!(HealthHistory::open(&path).unwrap().len(), 4);
    }

    #[test]
    fn parses_existing_utf16_file() {
        let text = "\r\n[2026-11-26]\r\n10:41:14=2 GB\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.ini");
        std::fs::write(&path, &bytes).unwrap();

        let history = HealthHistory::open(&path).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history.samples()[0].bytes, 2 * GB);
        assert_eq!(history.samples()[0].formatted_size(), "2 GB");
    }
}
