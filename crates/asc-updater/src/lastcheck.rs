use std::borrow::Borrow;
use std::path::{Path, PathBuf};

use asc_core::ini::Ini;
use asc_core::AppPaths;
use chrono::{DateTime, Duration, Local, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Result, UpdaterError};
use crate::ini_util::{get_any, read_ini};

/// Delphi's `TDateTime` counts days from 1899-12-30. Unix time starts at the
/// Delphi value 25569 (1970-01-01).
pub const DELPHI_UNIX_EPOCH_DAYS: f64 = 25_569.0;
const MILLIS_PER_DAY: f64 = 86_400_000.0;

/// Timestamp stored in `Update/LastCheck.ini` as `[CurrRun] Live=<days>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LastCheck {
    /// Delphi `TDateTime`, in days since 1899-12-30.
    pub live: f64,
}

impl LastCheck {
    pub fn new(live: f64) -> Self {
        Self { live }
    }

    /// Current local wall-clock time, matching how the original updater writes
    /// Delphi timestamps (the reference value equals the local log time).
    pub fn now() -> Self {
        Self::from_naive(Local::now().naive_local())
    }

    pub fn from_naive(datetime: NaiveDateTime) -> Self {
        let base = delphi_epoch();
        let millis = datetime.signed_duration_since(base).num_milliseconds() as f64;
        Self {
            live: millis / MILLIS_PER_DAY,
        }
    }

    pub fn to_naive(self) -> Option<NaiveDateTime> {
        if !self.live.is_finite() {
            return None;
        }
        let millis = (self.live * MILLIS_PER_DAY).round();
        if millis < i64::MIN as f64 || millis > i64::MAX as f64 {
            return None;
        }
        delphi_epoch().checked_add_signed(Duration::milliseconds(millis as i64))
    }

    pub fn from_datetime_utc(datetime: DateTime<Utc>) -> Self {
        Self::from_naive(datetime.naive_utc())
    }

    pub fn to_datetime_utc(self) -> Option<DateTime<Utc>> {
        let naive = self.to_naive()?;
        Some(Utc.from_utc_datetime(&naive))
    }

    pub fn from_unix(seconds: i64) -> Self {
        Self {
            live: DELPHI_UNIX_EPOCH_DAYS + seconds as f64 / 86_400.0,
        }
    }

    pub fn to_unix(self) -> Option<i64> {
        if !self.live.is_finite() {
            return None;
        }
        Some(((self.live - DELPHI_UNIX_EPOCH_DAYS) * 86_400.0).round() as i64)
    }

    /// True when the timestamp is older than `max_age`.
    pub fn is_stale(self, now: LastCheck, max_age: chrono::Duration) -> bool {
        let (Some(then), Some(now)) = (self.to_naive(), now.to_naive()) else {
            return true;
        };
        now.signed_duration_since(then) > max_age
    }

    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        read_last_check_from(path)
    }

    pub fn write(&self, path: impl AsRef<Path>) -> Result<()> {
        write_last_check_to(path, self)
    }
}

fn delphi_epoch() -> NaiveDateTime {
    chrono::NaiveDate::from_ymd_opt(1899, 12, 30)
        .expect("valid Delphi epoch")
        .and_hms_opt(0, 0, 0)
        .expect("valid midnight")
}

pub fn last_check_path(paths: &AppPaths) -> PathBuf {
    paths.update_dir().join("LastCheck.ini")
}

/// Read `Update/LastCheck.ini`. A missing file or missing `Live` value yields
/// `LastCheck { live: 0.0 }`; malformed timestamps never break the updater.
pub fn read_last_check(paths: &AppPaths) -> Result<LastCheck> {
    read_last_check_from(last_check_path(paths))
}

pub fn read_last_check_from(path: impl AsRef<Path>) -> Result<LastCheck> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(LastCheck::default());
    }
    let ini = read_ini(path)?;
    let live = get_any(&ini, &["CurrRun"], "Live")
        .and_then(|value| value.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite())
        .unwrap_or(0.0);
    Ok(LastCheck { live })
}

/// Write `Update/LastCheck.ini` as UTF-16LE with BOM, matching the original.
pub fn write_last_check(paths: &AppPaths, last: impl Borrow<LastCheck>) -> Result<()> {
    write_last_check_to(last_check_path(paths), last)
}

pub fn write_last_check_to(path: impl AsRef<Path>, last: impl Borrow<LastCheck>) -> Result<()> {
    let path = path.as_ref();
    let last = last.borrow();
    if !last.live.is_finite() || last.live < 0.0 {
        return Err(UpdaterError::Other(format!(
            "invalid Delphi TDateTime: {}",
            last.live
        )));
    }
    let mut ini = Ini::new();
    ini.set("CurrRun", "Live", format_delphi(last.live));
    ini.save(path).map_err(UpdaterError::from)
}

fn format_delphi(value: f64) -> String {
    // `f64::to_string` emits the shortest text that parses back exactly, so a
    // round-trip preserves more precision than a fixed five-decimal format
    // while still producing `46352.44788` for the shipped file.
    let text = value.to_string();
    if text.contains(['e', 'E']) {
        format!("{value:.10}")
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::reference_paths;

    fn approx(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-6, "{a} != {b}");
    }

    fn requires_reference() -> bool {
        if crate::test_support::reference_available() {
            true
        } else {
            eprintln!("skipping: external reference corpus is not available");
            false
        }
    }

    #[test]
    fn reads_the_reference_last_check() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let last = read_last_check(&paths).expect("LastCheck.ini parses");
        approx(last.live, 46352.44788);
        let datetime = last.to_naive().expect("valid datetime");
        assert_eq!(datetime.date().to_string(), "2026-11-26");
        assert_eq!(datetime.time().to_string(), "10:44:56.832");
    }

    #[test]
    #[allow(clippy::needless_borrows_for_generic_args)]
    fn last_check_round_trips_through_utf16_ini() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();

        let original = LastCheck::new(46352.44788);
        write_last_check(&paths, &original).expect("write");
        let path = last_check_path(&paths);
        let raw = std::fs::read(&path).expect("read raw");
        assert!(raw.starts_with(&[0xFF, 0xFE]), "written as UTF-16LE BOM");

        let back = read_last_check(&paths).expect("read");
        approx(back.live, original.live);

        let other = LastCheck::new(45000.25);
        write_last_check(&paths, other).expect("write by value");
        approx(read_last_check(&paths).expect("read").live, 45000.25);

        let precise = LastCheck::new(46352.123456789);
        write_last_check(&paths, precise).expect("write precise");
        approx(read_last_check(&paths).expect("read").live, 46352.123456789);
    }

    #[test]
    fn converts_delphi_epoch_and_unix_time() {
        let epoch = LastCheck::new(0.0);
        assert_eq!(
            epoch.to_naive().map(|d| d.to_string()),
            Some("1899-12-30 00:00:00".to_string())
        );
        let unix_epoch = LastCheck::new(DELPHI_UNIX_EPOCH_DAYS);
        assert_eq!(unix_epoch.to_unix(), Some(0));
        assert_eq!(
            LastCheck::from_unix(0).to_naive().map(|d| d.to_string()),
            Some("1970-01-01 00:00:00".to_string())
        );
        let now = LastCheck::new(46352.44788);
        assert_eq!(
            now.to_datetime_utc().map(|d| d.to_rfc3339()),
            Some("2026-11-26T10:44:56.832+00:00".to_string())
        );
    }

    #[test]
    fn malformed_last_check_falls_back_to_zero() {
        let temp = tempfile::tempdir().expect("tempdir");
        let update_dir = temp.path().join("Update");
        std::fs::create_dir_all(&update_dir).expect("mkdir");
        std::fs::write(
            update_dir.join("LastCheck.ini"),
            b"[CurrRun]\nLive=not-a-number\n",
        )
        .expect("write");
        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();
        assert_eq!(read_last_check(&paths).expect("tolerant read").live, 0.0);
    }
}
