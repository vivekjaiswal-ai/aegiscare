#[cfg(unix)]
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use asc_core::{AscError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::SERVICE_STATE_FILE;

pub const SERVICE_STATE_VERSION: u32 = 1;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Durable service counters.
///
/// The JSON document is written with [`atomic_write`] (temporary file in the
/// same directory + `rename` + `sync_all`), so a crash or power loss leaves
/// either the previous or the new complete document, never a partial one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceState {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub installed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_stopped_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub start_count: u64,
    #[serde(default)]
    pub tick_count: u64,
    #[serde(default)]
    pub last_tick_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_job: Option<String>,
    #[serde(default)]
    pub last_job_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_job_ok: Option<bool>,
    #[serde(default)]
    pub last_health_level: Option<u8>,
}

fn default_version() -> u32 {
    SERVICE_STATE_VERSION
}

impl Default for ServiceState {
    fn default() -> Self {
        Self {
            version: SERVICE_STATE_VERSION,
            name: String::new(),
            installed_at: None,
            last_started_at: None,
            last_stopped_at: None,
            start_count: 0,
            tick_count: 0,
            last_tick_at: None,
            last_job: None,
            last_job_at: None,
            last_job_ok: None,
            last_health_level: None,
        }
    }
}

impl ServiceState {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    pub fn path(data_dir: impl AsRef<Path>) -> PathBuf {
        data_dir.as_ref().join(SERVICE_STATE_FILE)
    }

    /// Load the state; a missing file is a normal first start.
    pub fn load(data_dir: impl AsRef<Path>) -> Result<Self> {
        Self::load_from(Self::path(data_dir))
    }

    pub fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
        let state: Self = serde_json::from_slice(&bytes).map_err(|e| {
            AscError::InvalidData(format!("invalid service state {}: {e}", path.display()))
        })?;
        Ok(state)
    }

    pub fn save(&self, data_dir: impl AsRef<Path>) -> Result<()> {
        self.save_to(Self::path(data_dir))
    }

    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| AscError::InvalidData(format!("serialize service state: {e}")))?;
        bytes.push(b'\n');
        atomic_write(path, &bytes)
    }

    pub fn mark_installed(&mut self, at: DateTime<Utc>) {
        self.installed_at.get_or_insert(at);
    }

    pub fn mark_started(&mut self, at: DateTime<Utc>) {
        self.last_started_at = Some(at);
        self.start_count = self.start_count.saturating_add(1);
    }

    pub fn mark_stopped(&mut self, at: DateTime<Utc>) {
        self.last_stopped_at = Some(at);
    }

    pub fn record_tick(&mut self, at: DateTime<Utc>) {
        self.tick_count = self.tick_count.saturating_add(1);
        self.last_tick_at = Some(at);
    }

    pub fn record_job(&mut self, job: impl Into<String>, at: DateTime<Utc>, success: bool) {
        self.last_job = Some(job.into());
        self.last_job_at = Some(at);
        self.last_job_ok = Some(success);
    }

    pub fn record_health(&mut self, level: Option<u8>) {
        if level.is_some() {
            self.last_health_level = level;
        }
    }
}

/// Write `bytes` to `path` atomically.
///
/// A uniquely named sibling is created, flushed and synced, then renamed over
/// the destination. The parent directory is synced on Unix where supported so
/// the rename itself is durable.
pub fn atomic_write(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());
    let nonce = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".{file_name}.{}.{}.tmp", std::process::id(), nonce));

    let result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        #[cfg(unix)]
        {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(e) = result {
        let _ = std::fs::remove_file(&temp);
        return Err(AscError::io(path, e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_state_round_trips_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = ServiceState::path(dir.path());
        let now = Utc::now();

        let mut state = ServiceState::new("AegisService");
        state.mark_installed(now);
        state.mark_started(now);
        state.record_tick(now);
        state.record_job("AutoCare", now, true);
        state.record_health(Some(88));
        state.save(dir.path()).unwrap();

        let loaded = ServiceState::load(dir.path()).unwrap();
        assert_eq!(loaded.name, "AegisService");
        assert_eq!(loaded.start_count, 1);
        assert_eq!(loaded.tick_count, 1);
        assert_eq!(loaded.last_job.as_deref(), Some("AutoCare"));
        assert_eq!(loaded.last_job_ok, Some(true));
        assert_eq!(loaded.last_health_level, Some(88));

        // Only the final document remains: the temporary file was renamed.
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![SERVICE_STATE_FILE.to_string()]);
        assert!(path.exists());

        // A second save replaces the document in place.
        state.record_tick(now);
        state.save(dir.path()).unwrap();
        assert_eq!(ServiceState::load(dir.path()).unwrap().tick_count, 2);
    }

    #[test]
    fn missing_state_is_default_and_corrupt_state_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServiceState::load(dir.path()).unwrap();
        assert_eq!(state, ServiceState::default());

        let path = ServiceState::path(dir.path());
        std::fs::write(&path, b"{not json").unwrap();
        assert!(ServiceState::load(dir.path()).is_err());
    }
}
