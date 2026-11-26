//! Parser for the shipped boot-time telemetry logs.
//!
//! `smBootTime.log` is UTF-16LE and looks like:
//!
//! ```text
//! 2026-11-24 01:28:22.228  TMainCtl.GetAllData 1
//! 2026-11-24 01:28:22.228  TMainCtl.GetStartupData 1
//! ...
//! 2026-11-24 01:28:28.697  TMainCtl.GetAllData 8
//! ```
//!
//! Each `GetAllData 1` … `GetAllData 8` span is one boot measurement. Some
//! builds additionally log `totalTime: <ms>` (as seen in `smBootTimebase.log`);
//! that value is preferred over the timestamp delta when present.

use std::path::Path;

use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

use crate::util::read_text_file;
use asc_core::{AscError, Result};

/// One measured boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootSample {
    /// Local wall-clock time at the start of the measurement.
    pub timestamp: NaiveDateTime,
    /// Time from `GetAllData 1` to `GetAllData 8`, in milliseconds.
    pub boot_ms: u64,
    /// Number of `GetStartupData` stages observed in the same span (or an
    /// explicit `StartupCount=` value when the log carries one).
    pub startup_count: u64,
}

/// All samples parsed from one log.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BootReport {
    pub samples: Vec<BootSample>,
}

impl BootReport {
    pub fn parse(text: &str) -> Self {
        Self {
            samples: parse_boot_report(text),
        }
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            samples: parse_boot_log(path)?,
        })
    }

    pub fn latest(&self) -> Option<&BootSample> {
        self.samples.last()
    }

    /// Average boot duration in milliseconds, ignoring an empty report.
    pub fn average_ms(&self) -> Option<u64> {
        if self.samples.is_empty() {
            return None;
        }
        Some(self.samples.iter().map(|s| s.boot_ms).sum::<u64>() / self.samples.len() as u64)
    }
}

/// Parse `smBootTime.log` text (already decoded to UTF-8) into boot samples.
pub fn parse_boot_report(text: &str) -> Vec<BootSample> {
    let mut samples = Vec::new();
    let mut session: Option<Session> = None;

    for raw in text.lines() {
        let line = raw.trim_matches('\r').trim_start_matches('\u{feff}');
        let Some((timestamp, message)) = split_log_line(line) else {
            continue;
        };
        let message_lower = message.to_ascii_lowercase();

        let stage = message
            .strip_prefix("TMainCtl.GetAllData")
            .and_then(|rest| rest.trim().parse::<u32>().ok());
        if stage == Some(1) {
            if let Some(previous) = session.take() {
                samples.push(previous.finish());
            }
            session = Some(Session::new(timestamp));
            continue;
        }

        if message.starts_with("TMainCtl.GetAllData") {
            if let Some(stage) = stage {
                if stage >= 8 {
                    if let Some(mut active) = session.take() {
                        active.last = timestamp;
                        samples.push(active.finish());
                    }
                } else if let Some(active) = session.as_mut() {
                    active.last = timestamp;
                }
            }
            continue;
        }

        let Some(active) = session.as_mut() else {
            // Tolerate a truncated log that starts in the middle of a boot.
            continue;
        };
        active.last = timestamp;

        if message.starts_with("TMainCtl.GetStartupData") {
            active.startup_count += 1;
        } else if let Some(value) = number_after(&message_lower, "totaltime:") {
            active.total_ms = Some(value);
        } else if let Some(value) = number_after(&message_lower, "tottaltime:") {
            active.total_ms = Some(value);
        } else if let Some(value) = number_after(&message_lower, "startupcount=") {
            active.explicit_count = Some(value);
        } else if let Some(value) = number_after(&message_lower, "startup count=") {
            active.explicit_count = Some(value);
        }
    }

    if let Some(previous) = session {
        samples.push(previous.finish());
    }
    samples
}

/// Read and parse an `smBootTime.log` (or `smBootTimebase.log`) file.
pub fn parse_boot_log(path: impl AsRef<Path>) -> Result<Vec<BootSample>> {
    let path = path.as_ref();
    let text = read_text_file(path).map_err(|error| AscError::io(path, error))?;
    Ok(parse_boot_report(&text))
}

/// Convenience wrapper returning the most recent boot, if any.
pub fn latest_boot_sample(path: impl AsRef<Path>) -> Result<Option<BootSample>> {
    Ok(parse_boot_log(path)?.pop())
}

#[derive(Debug)]
struct Session {
    start: NaiveDateTime,
    last: NaiveDateTime,
    startup_count: u64,
    explicit_count: Option<u64>,
    total_ms: Option<u64>,
}

impl Session {
    fn new(start: NaiveDateTime) -> Self {
        Self {
            start,
            last: start,
            startup_count: 0,
            explicit_count: None,
            total_ms: None,
        }
    }

    fn finish(self) -> BootSample {
        let delta = self
            .last
            .signed_duration_since(self.start)
            .num_milliseconds()
            .max(0) as u64;
        BootSample {
            timestamp: self.start,
            boot_ms: self.total_ms.unwrap_or(delta),
            startup_count: self.explicit_count.unwrap_or(self.startup_count),
        }
    }
}

fn split_log_line(line: &str) -> Option<(NaiveDateTime, &str)> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    // `YYYY-MM-DD HH:MM:SS.mmm  message`. The shipped logs use two spaces,
    // but accept a tab or single space as well.
    let (stamp, message) = if let Some(split) = line.find("  ") {
        (line[..split].trim(), line[split..].trim_start())
    } else {
        let split = line
            .find('\t')
            .or_else(|| {
                line.get(23..)
                    .and_then(|rest| rest.find(' '))
                    .map(|index| index + 23)
            })
            .unwrap_or(line.len());
        (line[..split].trim(), line[split..].trim_start())
    };
    let timestamp = NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M:%S%.3f")
        .or_else(|_| NaiveDateTime::parse_from_str(stamp, "%Y-%m-%d %H:%M:%S"))
        .ok()?;
    Some((timestamp, message))
}

fn number_after(message: &str, needle: &str) -> Option<u64> {
    let index = message.find(needle)?;
    let rest = &message[index + needle.len()..];
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_single_boot_span() {
        let log = "2026-01-02 03:04:05.000  TMainCtl.GetAllData 1\n\
                   2026-01-02 03:04:05.100  TMainCtl.GetStartupData 1\n\
                   2026-01-02 03:04:05.200  TMainCtl.GetStartupData 2\n\
                   2026-01-02 03:04:06.500  TMainCtl.GetAllData 8\n";
        let samples = parse_boot_report(log);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].boot_ms, 1500);
        assert_eq!(samples[0].startup_count, 2);
    }

    #[test]
    fn prefers_explicit_total_time() {
        let log = "2026-01-02 03:04:05.000  TMainCtl.GetAllData 1\n\
                   2026-01-02 03:04:05.100  TMainCtl.GetStartupData 1\n\
                   2026-01-02 03:04:06.000  TManagerData.isSystemStartAtTheEnd totalTime: 39733\n\
                   2026-01-02 03:04:06.500  TMainCtl.GetAllData 8\n";
        let samples = parse_boot_report(log);
        assert_eq!(samples[0].boot_ms, 39_733);
        assert_eq!(samples[0].startup_count, 1);
    }
}
