//! Change journal for optimization fixes.
//!
//! Every applied or planned change records the previous and new value, the
//! target and whether it was a real or simulated change. The journal can be
//! saved as JSON Lines next to the `.reg` backups so a user can audit what the
//! optimizer did (and restore from the matching `.reg` file).

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use asc_core::{AscError, ModuleId, Result};

/// One old/new pair in an optimization change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub timestamp: DateTime<Utc>,
    pub module: ModuleId,
    /// Short action verb, e.g. `registry.set`, `ram.trim`, `disk.defrag`.
    pub action: String,
    /// Registry value name, process name or drive.
    pub target: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    /// `false` for dry-run plans.
    pub applied: bool,
    /// `true` on non-Windows builds where the change is simulated.
    pub simulated: bool,
    pub dry_run: bool,
    pub error: Option<String>,
}

impl ActionRecord {
    pub fn new(
        module: ModuleId,
        action: impl Into<String>,
        target: impl Into<String>,
        applied: bool,
        dry_run: bool,
    ) -> Self {
        Self {
            timestamp: Utc::now(),
            module,
            action: action.into(),
            target: target.into(),
            old_value: None,
            new_value: None,
            applied,
            simulated: false,
            dry_run,
            error: None,
        }
    }

    pub fn with_values(
        mut self,
        old_value: Option<impl Into<String>>,
        new_value: Option<impl Into<String>>,
    ) -> Self {
        self.old_value = old_value.map(Into::into);
        self.new_value = new_value.map(Into::into);
        self
    }

    pub fn simulated(mut self) -> Self {
        self.simulated = true;
        self
    }

    pub fn with_simulated(mut self, simulated: bool) -> Self {
        self.simulated = simulated;
        self
    }

    pub fn with_error(mut self, error: impl Into<String>) -> Self {
        self.error = Some(error.into());
        self
    }
}

/// Append-only journal. Cloning is cheap enough for tests and the log is
/// normally short-lived for a single fix operation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionLog {
    entries: Vec<ActionRecord>,
}

impl ActionLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, record: ActionRecord) {
        self.entries.push(record);
    }

    pub fn entries(&self) -> &[ActionRecord] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn changed_count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.applied).count()
    }

    /// Serialize as one JSON object per line.
    pub fn to_json_lines(&self) -> String {
        let mut out = String::new();
        for entry in &self.entries {
            match serde_json::to_string(entry) {
                Ok(line) => {
                    out.push_str(&line);
                    out.push('\n');
                }
                Err(_) => continue,
            }
        }
        out
    }

    /// Save the journal to `dir` and return the file path.
    pub fn save(&self, dir: &Path, prefix: &str) -> Result<PathBuf> {
        std::fs::create_dir_all(dir).map_err(|e| AscError::io(dir, e))?;
        let path = dir.join(format!(
            "{prefix}-{}-actions.jsonl",
            Utc::now().timestamp_millis()
        ));
        std::fs::write(&path, self.to_json_lines()).map_err(|e| AscError::io(&path, e))?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_old_and_new_and_persists_jsonl() {
        let mut log = ActionLog::new();
        log.record(
            ActionRecord::new(
                ModuleId::InternetBoost,
                "registry.set",
                "Tcp1323Opts",
                true,
                false,
            )
            .with_values(Some("1"), Some("3")),
        );
        log.record(ActionRecord::new(
            ModuleId::RamClean,
            "ram.trim",
            "chrome.exe",
            false,
            true,
        ));
        assert_eq!(log.len(), 2);
        assert_eq!(log.changed_count(), 1);
        assert_eq!(log.entries()[0].old_value.as_deref(), Some("1"));
        assert_eq!(log.entries()[0].new_value.as_deref(), Some("3"));

        let dir = tempfile::tempdir().unwrap();
        let path = log.save(dir.path(), "internet-boost").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        let first: ActionRecord = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first.old_value.as_deref(), Some("1"));
        assert!(first.applied);
    }
}
