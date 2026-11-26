//! The writable ASC-RS SQLite store.
//!
//! The shipped product keeps its rule databases (`.db`, `.dbd`) inside the
//! installation directory and a mixture of INI files elsewhere. This crate
//! provides a clean-room store for mutable state (scan/fix history, ignores,
//! whitelist lookups, settings, backups and monitor samples) and seeds it from
//! the read-only bundled data.

use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row};

use asc_core::error::AscError;
use asc_core::model::{FixResult, ModuleId, ScanSummary};
use asc_core::paths::AppPaths;
use asc_core::Result;

use crate::seed;
use crate::types::{
    Artifact, AuditEntry, BackupRecord, HistoryEntry, HistoryKind, MonitorSnapshot,
    PolicyRunRecord, QuarantineRecord, SeedReport, StartupRate, StartupRecord, WhitelistKind,
};

/// File name used inside [`AppPaths::data_dir`].
pub const DB_FILE_NAME: &str = "asc.db";

/// Schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 2;

const MIGRATION_V1: &str = r#"
CREATE TABLE IF NOT EXISTS artifacts (
    path     TEXT PRIMARY KEY,
    kind     TEXT NOT NULL DEFAULT '',
    sha256   TEXT NOT NULL DEFAULT '',
    size     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scan_history (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at       TEXT NOT NULL,
    finished_at      TEXT NOT NULL,
    deep             INTEGER NOT NULL DEFAULT 0,
    total_problems   INTEGER NOT NULL DEFAULT 0,
    total_bytes      INTEGER NOT NULL DEFAULT 0,
    cleaned_count    INTEGER NOT NULL DEFAULT 0,
    optimized_count  INTEGER NOT NULL DEFAULT 0,
    security_count   INTEGER NOT NULL DEFAULT 0,
    module_count     INTEGER NOT NULL DEFAULT 0,
    results_json     TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS fix_history (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    fixed_at          TEXT NOT NULL,
    module            TEXT NOT NULL,
    fixed             INTEGER NOT NULL DEFAULT 0,
    failed            INTEGER NOT NULL DEFAULT 0,
    bytes_freed       INTEGER NOT NULL DEFAULT 0,
    backup_id         TEXT,
    duration_ms       INTEGER NOT NULL DEFAULT 0,
    fixed_items_json  TEXT NOT NULL DEFAULT '[]',
    errors_json       TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS ignored_ids (
    id          TEXT PRIMARY KEY,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist (
    kind   TEXT NOT NULL,
    key    TEXT NOT NULL,
    value  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (kind, key)
);

CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_manifest (
    id             TEXT PRIMARY KEY,
    kind           TEXT NOT NULL DEFAULT '',
    root           TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL,
    items          INTEGER NOT NULL DEFAULT 0,
    bytes          INTEGER NOT NULL DEFAULT 0,
    manifest_json  TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS monitor_samples (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    sampled_at      TEXT NOT NULL,
    cpu_percent     REAL NOT NULL DEFAULT 0,
    memory_percent  REAL NOT NULL DEFAULT 0,
    disk_percent    REAL NOT NULL DEFAULT 0,
    net_rx_bytes    INTEGER NOT NULL DEFAULT 0,
    net_tx_bytes    INTEGER NOT NULL DEFAULT 0,
    health_level    INTEGER NOT NULL DEFAULT 0,
    payload_json    TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS startup_cache (
    key             TEXT PRIMARY KEY,
    kind            TEXT NOT NULL DEFAULT '',
    md5             TEXT,
    name            TEXT,
    file_name       TEXT,
    publisher       TEXT,
    recommendation  INTEGER,
    rate            TEXT,
    payload_json    TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_scan_history_finished_at
    ON scan_history(finished_at DESC);
CREATE INDEX IF NOT EXISTS idx_fix_history_fixed_at
    ON fix_history(fixed_at DESC);
CREATE INDEX IF NOT EXISTS idx_monitor_samples_sampled_at
    ON monitor_samples(sampled_at DESC);
CREATE INDEX IF NOT EXISTS idx_whitelist_kind
    ON whitelist(kind, key);
CREATE INDEX IF NOT EXISTS idx_startup_cache_md5
    ON startup_cache(md5);
CREATE INDEX IF NOT EXISTS idx_startup_cache_name
    ON startup_cache(name);
"#;

const MIGRATION_V2: &str = r#"
CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT NOT NULL,
    actor         TEXT NOT NULL,
    action        TEXT NOT NULL,
    target        TEXT NOT NULL DEFAULT '',
    dry_run       INTEGER NOT NULL DEFAULT 0,
    backup_id     TEXT,
    outcome       TEXT NOT NULL DEFAULT '',
    details_json  TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS quarantine_records (
    id             TEXT PRIMARY KEY,
    created_at     TEXT NOT NULL,
    original_path  TEXT NOT NULL,
    threat_name    TEXT NOT NULL DEFAULT '',
    sha256         TEXT NOT NULL DEFAULT '',
    size           INTEGER NOT NULL DEFAULT 0,
    vault_file     TEXT NOT NULL DEFAULT '',
    restored       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS policy_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at    TEXT NOT NULL,
    finished_at   TEXT NOT NULL,
    policy_name   TEXT NOT NULL,
    profile       TEXT NOT NULL DEFAULT '',
    dry_run       INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT '',
    summary_json  TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp
    ON audit_log(timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_actor
    ON audit_log(actor, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_log_action
    ON audit_log(action, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_quarantine_records_created_at
    ON quarantine_records(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_policy_runs_started_at
    ON policy_runs(started_at DESC, id DESC);
"#;

const MONITOR_V2_COLUMNS: &[(&str, &str)] = &[
    ("swap_percent", "REAL NOT NULL DEFAULT 0"),
    ("load_1m", "REAL NOT NULL DEFAULT 0"),
    ("cpu_temp_c", "REAL"),
    ("disk_temp_c", "REAL"),
    ("top_processes_json", "TEXT NOT NULL DEFAULT '[]'"),
];

/// Handle to the writable ASC-RS database.
///
/// A single `rusqlite::Connection` is used; `rusqlite` methods take `&self`, so
/// the public API follows the contract's `&self` signatures. Share a `Db` via
/// `Arc<Mutex<Db>>` when multiple threads need to mutate it.
pub struct Db {
    conn: Connection,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db").finish_non_exhaustive()
    }
}

impl Db {
    /// Open (creating if needed) the database at
    /// `<data_dir>/asc.db` and run migrations.
    pub fn open(paths: &AppPaths) -> Result<Self> {
        Self::open_at(database_path(paths))
    }

    /// Open a database at an explicit path. Useful for tests and portable
    /// installations.
    pub fn open_at(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
            }
        }
        let conn = Connection::open(path).map_err(db_error)?;
        let db = Self { conn };
        db.configure()?;
        db.migrate()?;
        Ok(db)
    }

    /// An isolated in-memory database, normally used by tests and preview
    /// modes.
    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(db_error)?;
        let db = Self { conn };
        db.configure()?;
        db.migrate()?;
        Ok(db)
    }

    /// Open an existing SQLite file read-only. Migrations are intentionally
    /// not run and `PRAGMA query_only=ON` rejects accidental writes.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let conn =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| {
                AscError::Database(format!("cannot open {} read-only: {e}", path.display()))
            })?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(db_error)?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(db_error)?;
        Ok(Self { conn })
    }

    fn configure(&self) -> Result<()> {
        self.conn
            .busy_timeout(Duration::from_secs(5))
            .map_err(db_error)?;
        self.conn
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA foreign_keys = ON;",
            )
            .map_err(db_error)?;
        Ok(())
    }

    /// Active SQLite `journal_mode` (e.g. `wal` for file-backed databases,
    /// `memory` for in-memory databases).
    pub fn journal_mode(&self) -> Result<String> {
        self.conn
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .map_err(db_error)
    }

    /// Create every table and index. Safe to call repeatedly; existing data is
    /// preserved and `user_version` moves forward only.
    pub fn migrate(&self) -> Result<()> {
        let current = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .map_err(db_error)?;
        self.conn.execute_batch(MIGRATION_V1).map_err(db_error)?;
        self.conn.execute_batch(MIGRATION_V2).map_err(db_error)?;
        self.ensure_monitor_v2_columns()?;
        if current < SCHEMA_VERSION {
            self.conn
                .execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))
                .map_err(db_error)?;
        }
        Ok(())
    }

    fn ensure_monitor_v2_columns(&self) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare("PRAGMA table_info(monitor_samples)")
            .map_err(db_error)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(db_error)?;
        let mut existing = Vec::new();
        for row in rows {
            existing.push(row.map_err(db_error)?);
        }
        drop(stmt);

        for (column, definition) in MONITOR_V2_COLUMNS {
            if !existing
                .iter()
                .any(|name| name.eq_ignore_ascii_case(column))
            {
                self.conn
                    .execute_batch(&format!(
                        "ALTER TABLE monitor_samples ADD COLUMN {column} {definition};"
                    ))
                    .map_err(db_error)?;
            }
        }
        Ok(())
    }

    /// Current `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<i64> {
        self.conn
            .query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
            .map_err(db_error)
    }

    /// Whether a table with this exact name exists. Intended for diagnostics
    /// and migration tests.
    pub fn table_exists(&self, name: &str) -> Result<bool> {
        let exists = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                params![name],
                |_| Ok(()),
            )
            .optional()
            .map_err(db_error)?;
        Ok(exists.is_some())
    }

    /// Read the bundled read-only databases and upsert their contents into
    /// `whitelist` and `startup_cache`.
    ///
    /// Runs in one transaction. Missing optional files are skipped; the call
    /// fails only when no known database directory exists or a present file
    /// cannot be parsed.
    pub fn seed_from_resources(&self, paths: &AppPaths) -> Result<SeedReport> {
        seed::seed_from_resources(&self.conn, paths)
    }

    // ------------------------------------------------------------------
    // Ignore list
    // ------------------------------------------------------------------

    pub fn is_ignored(&self, id: &str) -> Result<bool> {
        let id = normalize_key(id);
        if id.is_empty() {
            return Ok(false);
        }
        let found = self
            .conn
            .query_row(
                "SELECT 1 FROM ignored_ids WHERE id = ?1",
                params![id],
                |_| Ok(()),
            )
            .optional()
            .map_err(db_error)?;
        Ok(found.is_some())
    }

    pub fn ignore(&self, id: &str) -> Result<()> {
        let id = normalize_key(id);
        if id.is_empty() {
            return Ok(());
        }
        self.conn
            .execute(
                "INSERT INTO ignored_ids(id, created_at) VALUES(?1, ?2)
                 ON CONFLICT(id) DO NOTHING",
                params![id, now_string()],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn unignore(&self, id: &str) -> Result<()> {
        let id = normalize_key(id);
        self.conn
            .execute("DELETE FROM ignored_ids WHERE id = ?1", params![id])
            .map_err(db_error)?;
        Ok(())
    }

    pub fn ignored_ids(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM ignored_ids ORDER BY created_at, id")
            .map_err(db_error)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // History
    // ------------------------------------------------------------------

    /// Persist a completed scan and return the inserted `scan_history.id`.
    pub fn record_scan(&self, summary: &ScanSummary) -> Result<i64> {
        let results_json = serde_json::to_string(&summary.results).map_err(|e| {
            AscError::InvalidData(format!("cannot encode scan results as JSON: {e}"))
        })?;
        let (cleaned, optimized, security) = summary.counts();
        self.conn
            .execute(
                "INSERT INTO scan_history(
                     started_at, finished_at, deep, total_problems, total_bytes,
                     cleaned_count, optimized_count, security_count,
                     module_count, results_json
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    timestamp(&summary.started_at),
                    timestamp(&summary.finished_at),
                    bool_i64(summary.deep),
                    clamp_i64(summary.total_problems),
                    clamp_i64(summary.total_bytes),
                    clamp_i64(cleaned),
                    clamp_i64(optimized),
                    clamp_i64(security),
                    clamp_i64(summary.results.len() as u64),
                    results_json
                ],
            )
            .map_err(db_error)?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Persist one module fix result.
    pub fn record_fix(&self, result: &FixResult) -> Result<()> {
        let fixed_items_json = serde_json::to_string(&result.fixed_items).map_err(|e| {
            AscError::InvalidData(format!("cannot encode fixed items as JSON: {e}"))
        })?;
        let errors_json = serde_json::to_string(&result.errors)
            .map_err(|e| AscError::InvalidData(format!("cannot encode fix errors as JSON: {e}")))?;
        self.conn
            .execute(
                "INSERT INTO fix_history(
                     fixed_at, module, fixed, failed, bytes_freed, backup_id,
                     duration_ms, fixed_items_json, errors_json
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    now_string(),
                    result.module.key(),
                    clamp_i64(result.fixed),
                    clamp_i64(result.failed),
                    clamp_i64(result.bytes_freed),
                    result.backup_id.as_deref(),
                    clamp_i64(result.duration_ms),
                    fixed_items_json,
                    errors_json
                ],
            )
            .map_err(db_error)?;
        Ok(())
    }

    /// Newest history rows across both scan and fix tables.
    ///
    /// A `limit` of zero returns an empty vector.
    pub fn history(&self, limit: usize) -> Result<Vec<HistoryEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, 'scan' AS kind, finished_at AS ts, NULL AS module,
                        total_problems AS problems, total_bytes AS bytes,
                        0 AS fixed, 0 AS failed, deep AS deep,
                        NULL AS backup_id
                 FROM scan_history
                 UNION ALL
                 SELECT id, 'fix' AS kind, fixed_at AS ts, module AS module,
                        0 AS problems, 0 AS bytes, fixed AS fixed,
                        failed AS failed, 0 AS deep, backup_id AS backup_id
                 FROM fix_history
                 ORDER BY ts DESC, kind DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(db_error)?;

        let rows = stmt
            .query_map(params![limit], history_from_row)
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // Whitelist
    // ------------------------------------------------------------------

    /// True when `(kind, key)` exists. Keys are compared case-insensitively.
    pub fn lookup_whitelist(&self, kind: WhitelistKind, key: &str) -> Result<bool> {
        self.lookup_whitelist_raw(kind.as_str(), key)
    }

    /// Raw-kind variant used for section-qualified queries such as
    /// `startup_service` with `win10|dnscache`.
    pub fn lookup_whitelist_raw(&self, kind: &str, key: &str) -> Result<bool> {
        let key = normalize_key(key);
        if key.is_empty() {
            return Ok(false);
        }
        let found = self
            .conn
            .query_row(
                "SELECT 1 FROM whitelist WHERE kind = ?1 AND key = ?2",
                params![kind, key],
                |_| Ok(()),
            )
            .optional()
            .map_err(db_error)?;
        Ok(found.is_some())
    }

    /// Retrieve the stored value (JSON for startup entries and driver
    /// features, the raw rating for services, the byte pattern for default
    /// programs, or empty for plain lists).
    pub fn whitelist_value(&self, kind: WhitelistKind, key: &str) -> Result<Option<String>> {
        self.whitelist_value_raw(kind.as_str(), key)
    }

    pub fn whitelist_value_raw(&self, kind: &str, key: &str) -> Result<Option<String>> {
        let key = normalize_key(key);
        if key.is_empty() {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT value FROM whitelist WHERE kind = ?1 AND key = ?2",
                params![kind, key],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(db_error)
    }

    /// Add or update a whitelist entry. Used by the UI, tests and future rule
    /// packs in addition to [`Db::seed_from_resources`].
    pub fn insert_whitelist(&self, kind: WhitelistKind, key: &str, value: &str) -> Result<()> {
        let key = normalize_key(key);
        if key.is_empty() {
            return Ok(());
        }
        self.conn
            .execute(
                "INSERT INTO whitelist(kind, key, value) VALUES(?1, ?2, ?3)
                 ON CONFLICT(kind, key) DO UPDATE SET value = excluded.value",
                params![kind.as_str(), key, value],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn count_whitelist(&self, kind: WhitelistKind) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM whitelist WHERE kind = ?1",
                params![kind.as_str()],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        Ok(from_i64(count))
    }

    pub fn count_whitelist_prefix(&self, kind: &str, prefix: &str) -> Result<u64> {
        let prefix = normalize_key(prefix);
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM whitelist
                 WHERE kind = ?1 AND substr(key, 1, length(?2)) = ?2",
                params![kind, prefix],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        Ok(from_i64(count))
    }

    /// Canonical service recommendation (`2`..`4` in the shipped data; `0`
    /// and `1` also appear in the historical description tables).
    pub fn startup_service_rating(&self, service: &str) -> Result<Option<u8>> {
        let key = normalize_key(service);
        self.service_rating_for_key(&key)
    }

    /// Section-qualified service recommendation, for example
    /// `startup_service_rating_in("win10", "Dnscache")`.
    pub fn startup_service_rating_in(&self, section: &str, service: &str) -> Result<Option<u8>> {
        let key = format!("{}|{}", normalize_key(section), normalize_key(service));
        self.service_rating_for_key(&key)
    }

    fn service_rating_for_key(&self, key: &str) -> Result<Option<u8>> {
        if key.is_empty() {
            return Ok(None);
        }
        let value = self
            .conn
            .query_row(
                "SELECT value FROM whitelist WHERE kind = 'startup_service' AND key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(db_error)?;
        Ok(value.as_deref().and_then(parse_rating))
    }

    /// Byte patterns from `defaultProgramTzm.db` for an OS section
    /// (`win10_64_17763`, `win11_64_22000`, ...), ordered by index.
    pub fn default_program_patterns(&self, os_section: &str) -> Result<Vec<String>> {
        let prefix = format!("{}|", normalize_key(os_section));
        let mut stmt = self
            .conn
            .prepare(
                "SELECT value FROM whitelist
                 WHERE kind = 'default_program'
                   AND substr(key, 1, length(?1)) = ?1
                 ORDER BY key",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![prefix], |row| row.get::<_, String>(0))
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    /// JSON for one `InBoxDriverFeature/<arch>.ini` section.
    pub fn driver_feature(&self, arch: &str, section: &str) -> Result<Option<String>> {
        let key = format!("{}|{}", normalize_key(arch), normalize_key(section));
        self.whitelist_value_raw("driver_feature", &key)
    }

    // ------------------------------------------------------------------
    // Startup cache
    // ------------------------------------------------------------------

    pub fn startup_record_by_md5(&self, md5: &str) -> Result<Option<StartupRecord>> {
        let key = normalize_key(md5);
        if key.is_empty() {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT key, kind, md5, name, file_name, publisher,
                        recommendation, rate, payload_json
                 FROM startup_cache
                 WHERE key = ?1 OR md5 = ?1
                 ORDER BY CASE WHEN md5 = ?1 THEN 0 ELSE 1 END
                 LIMIT 1",
                params![key],
                startup_from_row,
            )
            .optional()
            .map_err(db_error)
    }

    pub fn startup_record_by_name(&self, name: &str) -> Result<Option<StartupRecord>> {
        let name = normalize_key(name);
        if name.is_empty() {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT key, kind, md5, name, file_name, publisher,
                        recommendation, rate, payload_json
                 FROM startup_cache
                 WHERE lower(name) = ?1 OR key = ?2
                 LIMIT 1",
                params![name, format!("exe:{name}")],
                startup_from_row,
            )
            .optional()
            .map_err(db_error)
    }

    pub fn startup_rate(&self, md5: &str) -> Result<Option<StartupRate>> {
        let key = normalize_key(md5);
        if key.is_empty() {
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                "SELECT md5, rate, recommendation
                 FROM startup_cache
                 WHERE (key = ?1 OR md5 = ?1) AND rate IS NOT NULL
                 LIMIT 1",
                params![key],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(db_error)?;

        match row {
            Some((db_md5, Some(rate), recommendation)) => Ok(Some(StartupRate {
                md5: db_md5.unwrap_or(key),
                rate,
                recommendation: recommendation.unwrap_or(0),
            })),
            _ => Ok(None),
        }
    }

    pub fn startup_cache_len(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM startup_cache", [], |row| row.get(0))
            .map_err(db_error)?;
        Ok(from_i64(count))
    }

    // ------------------------------------------------------------------
    // Settings, artifacts, backups and monitor samples
    // ------------------------------------------------------------------

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO settings(key, value) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(db_error)
    }

    pub fn record_artifact(
        &self,
        path: impl AsRef<Path>,
        kind: &str,
        sha256: &str,
        size: u64,
    ) -> Result<()> {
        let path = path.as_ref().to_string_lossy().into_owned();
        self.conn
            .execute(
                "INSERT INTO artifacts(path, kind, sha256, size) VALUES(?1, ?2, ?3, ?4)
                 ON CONFLICT(path) DO UPDATE SET
                     kind = excluded.kind,
                     sha256 = excluded.sha256,
                     size = excluded.size",
                params![path, kind, sha256, clamp_i64(size)],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn upsert_artifact(&self, artifact: &Artifact) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO artifacts(path, kind, sha256, size) VALUES(?1, ?2, ?3, ?4)
                 ON CONFLICT(path) DO UPDATE SET
                     kind = excluded.kind,
                     sha256 = excluded.sha256,
                     size = excluded.size",
                params![
                    artifact.path,
                    artifact.kind,
                    artifact.sha256,
                    clamp_i64(artifact.size)
                ],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn artifact(&self, path: impl AsRef<Path>) -> Result<Option<Artifact>> {
        let path = path.as_ref().to_string_lossy().into_owned();
        self.conn
            .query_row(
                "SELECT path, kind, sha256, size FROM artifacts WHERE path = ?1",
                params![path],
                |row| {
                    Ok(Artifact {
                        path: row.get(0)?,
                        kind: row.get(1)?,
                        sha256: row.get(2)?,
                        size: from_i64(row.get::<_, i64>(3)?),
                    })
                },
            )
            .optional()
            .map_err(db_error)
    }

    pub fn record_backup(&self, record: &BackupRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO backup_manifest(
                     id, kind, root, created_at, items, bytes, manifest_json
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                     kind = excluded.kind,
                     root = excluded.root,
                     created_at = excluded.created_at,
                     items = excluded.items,
                     bytes = excluded.bytes,
                     manifest_json = excluded.manifest_json",
                params![
                    record.id,
                    record.kind,
                    record.root,
                    timestamp(&record.created_at),
                    clamp_i64(record.items),
                    clamp_i64(record.bytes),
                    record.manifest_json
                ],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn backups(&self, limit: usize) -> Result<Vec<BackupRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, kind, root, created_at, items, bytes, manifest_json
                 FROM backup_manifest
                 ORDER BY created_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(BackupRecord {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    root: row.get(2)?,
                    created_at: parse_time(&row.get::<_, String>(3)?),
                    items: from_i64(row.get::<_, i64>(4)?),
                    bytes: from_i64(row.get::<_, i64>(5)?),
                    manifest_json: row.get(6)?,
                })
            })
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    pub fn record_monitor_sample(&self, sample: &MonitorSnapshot) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO monitor_samples(
                     sampled_at, cpu_percent, memory_percent, disk_percent,
                     net_rx_bytes, net_tx_bytes, health_level, payload_json,
                     swap_percent, load_1m, cpu_temp_c, disk_temp_c, top_processes_json
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    timestamp(&sample.sampled_at),
                    sample.cpu_percent,
                    sample.memory_percent,
                    sample.disk_percent,
                    clamp_i64(sample.net_rx_bytes),
                    clamp_i64(sample.net_tx_bytes),
                    i64::from(sample.health_level),
                    sample.payload_json,
                    sample.swap_percent,
                    sample.load_1m,
                    sample.cpu_temp_c,
                    sample.disk_temp_c,
                    sample.top_processes_json
                ],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn monitor_history(&self, limit: usize) -> Result<Vec<MonitorSnapshot>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT sampled_at, cpu_percent, memory_percent, disk_percent,
                        net_rx_bytes, net_tx_bytes, health_level, payload_json,
                        swap_percent, load_1m, cpu_temp_c, disk_temp_c, top_processes_json
                 FROM monitor_samples
                 ORDER BY sampled_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(MonitorSnapshot {
                    sampled_at: parse_time(&row.get::<_, String>(0)?),
                    cpu_percent: row.get(1)?,
                    memory_percent: row.get(2)?,
                    disk_percent: row.get(3)?,
                    net_rx_bytes: from_i64(row.get::<_, i64>(4)?),
                    net_tx_bytes: from_i64(row.get::<_, i64>(5)?),
                    health_level: row.get::<_, i64>(6)?.clamp(0, 100) as u8,
                    payload_json: row.get(7)?,
                    swap_percent: row.get(8)?,
                    load_1m: row.get(9)?,
                    cpu_temp_c: row.get(10)?,
                    disk_temp_c: row.get(11)?,
                    top_processes_json: row.get(12)?,
                })
            })
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // Schema v2: audit_log, quarantine_records, policy_runs
    // ------------------------------------------------------------------

    /// Append a structured audit entry and return its assigned row id.
    pub fn record_audit(&self, entry: &AuditEntry) -> Result<i64> {
        self.conn
            .execute(
                "INSERT INTO audit_log(
                     timestamp, actor, action, target, dry_run,
                     backup_id, outcome, details_json
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    timestamp(&entry.timestamp),
                    entry.actor,
                    entry.action,
                    entry.target,
                    bool_i64(entry.dry_run),
                    entry.backup_id.as_deref(),
                    entry.outcome,
                    entry.details_json
                ],
            )
            .map_err(db_error)?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Most recent `limit` rows from `audit_log`, newest first.
    pub fn audit_log(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp, actor, action, target, dry_run,
                        backup_id, outcome, details_json
                 FROM audit_log
                 ORDER BY timestamp DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![limit], audit_from_row)
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    /// Filter `audit_log` rows by exact `actor` (e.g. `cli`, `gui`, `mcp`, `agent`).
    pub fn audit_log_by_actor(&self, actor: &str, limit: usize) -> Result<Vec<AuditEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp, actor, action, target, dry_run,
                        backup_id, outcome, details_json
                 FROM audit_log
                 WHERE actor = ?1
                 ORDER BY timestamp DESC, id DESC
                 LIMIT ?2",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![actor, limit], audit_from_row)
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    /// Filter `audit_log` rows by exact `action`.
    pub fn audit_log_by_action(&self, action: &str, limit: usize) -> Result<Vec<AuditEntry>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp, actor, action, target, dry_run,
                        backup_id, outcome, details_json
                 FROM audit_log
                 WHERE action = ?1
                 ORDER BY timestamp DESC, id DESC
                 LIMIT ?2",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![action, limit], audit_from_row)
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    /// Insert or update a quarantine vault record.
    pub fn record_quarantine(&self, record: &QuarantineRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO quarantine_records(
                     id, created_at, original_path, threat_name,
                     sha256, size, vault_file, restored
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                     created_at = excluded.created_at,
                     original_path = excluded.original_path,
                     threat_name = excluded.threat_name,
                     sha256 = excluded.sha256,
                     size = excluded.size,
                     vault_file = excluded.vault_file,
                     restored = excluded.restored",
                params![
                    record.id,
                    timestamp(&record.created_at),
                    record.original_path,
                    record.threat_name,
                    record.sha256,
                    clamp_i64(record.size),
                    record.vault_file,
                    bool_i64(record.restored)
                ],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn quarantine_record(&self, id: &str) -> Result<Option<QuarantineRecord>> {
        self.conn
            .query_row(
                "SELECT id, created_at, original_path, threat_name,
                        sha256, size, vault_file, restored
                 FROM quarantine_records
                 WHERE id = ?1",
                params![id],
                quarantine_from_row,
            )
            .optional()
            .map_err(db_error)
    }

    /// List quarantine records newest first. When `include_restored` is false,
    /// only currently quarantined (unrestored) entries are returned.
    pub fn quarantine_records(
        &self,
        include_restored: bool,
        limit: usize,
    ) -> Result<Vec<QuarantineRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let sql = if include_restored {
            "SELECT id, created_at, original_path, threat_name,
                    sha256, size, vault_file, restored
             FROM quarantine_records
             ORDER BY created_at DESC, id DESC
             LIMIT ?1"
        } else {
            "SELECT id, created_at, original_path, threat_name,
                    sha256, size, vault_file, restored
             FROM quarantine_records
             WHERE restored = 0
             ORDER BY created_at DESC, id DESC
             LIMIT ?1"
        };
        let mut stmt = self.conn.prepare(sql).map_err(db_error)?;
        let rows = stmt
            .query_map(params![limit], quarantine_from_row)
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    /// Mark a quarantine entry as restored; returns true if a row was updated.
    pub fn mark_quarantine_restored(&self, id: &str) -> Result<bool> {
        let updated = self
            .conn
            .execute(
                "UPDATE quarantine_records SET restored = 1 WHERE id = ?1",
                params![id],
            )
            .map_err(db_error)?;
        Ok(updated > 0)
    }

    /// Delete a quarantine metadata record; returns true if a row was deleted.
    pub fn delete_quarantine_record(&self, id: &str) -> Result<bool> {
        let deleted = self
            .conn
            .execute("DELETE FROM quarantine_records WHERE id = ?1", params![id])
            .map_err(db_error)?;
        Ok(deleted > 0)
    }

    /// Persist a policy execution summary and return its assigned row id.
    pub fn record_policy_run(&self, run: &PolicyRunRecord) -> Result<i64> {
        self.conn
            .execute(
                "INSERT INTO policy_runs(
                     started_at, finished_at, policy_name, profile,
                     dry_run, status, summary_json
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    timestamp(&run.started_at),
                    timestamp(&run.finished_at),
                    run.policy_name,
                    run.profile,
                    bool_i64(run.dry_run),
                    run.status,
                    run.summary_json
                ],
            )
            .map_err(db_error)?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Most recent `limit` policy runs, newest first.
    pub fn policy_runs(&self, limit: usize) -> Result<Vec<PolicyRunRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, started_at, finished_at, policy_name, profile,
                        dry_run, status, summary_json
                 FROM policy_runs
                 ORDER BY started_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![limit], policy_run_from_row)
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }

    /// Policy runs filtered by exact `policy_name`, newest first.
    pub fn policy_runs_by_name(
        &self,
        policy_name: &str,
        limit: usize,
    ) -> Result<Vec<PolicyRunRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, started_at, finished_at, policy_name, profile,
                        dry_run, status, summary_json
                 FROM policy_runs
                 WHERE policy_name = ?1
                 ORDER BY started_at DESC, id DESC
                 LIMIT ?2",
            )
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![policy_name, limit], policy_run_from_row)
            .map_err(db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_error)?);
        }
        Ok(out)
    }
}

fn audit_from_row(row: &Row<'_>) -> rusqlite::Result<AuditEntry> {
    Ok(AuditEntry {
        id: row.get(0)?,
        timestamp: parse_time(&row.get::<_, String>(1)?),
        actor: row.get(2)?,
        action: row.get(3)?,
        target: row.get(4)?,
        dry_run: row.get::<_, i64>(5)? != 0,
        backup_id: row.get(6)?,
        outcome: row.get(7)?,
        details_json: row.get(8)?,
    })
}

fn quarantine_from_row(row: &Row<'_>) -> rusqlite::Result<QuarantineRecord> {
    Ok(QuarantineRecord {
        id: row.get(0)?,
        created_at: parse_time(&row.get::<_, String>(1)?),
        original_path: row.get(2)?,
        threat_name: row.get(3)?,
        sha256: row.get(4)?,
        size: from_i64(row.get::<_, i64>(5)?),
        vault_file: row.get(6)?,
        restored: row.get::<_, i64>(7)? != 0,
    })
}

fn policy_run_from_row(row: &Row<'_>) -> rusqlite::Result<PolicyRunRecord> {
    Ok(PolicyRunRecord {
        id: row.get(0)?,
        started_at: parse_time(&row.get::<_, String>(1)?),
        finished_at: parse_time(&row.get::<_, String>(2)?),
        policy_name: row.get(3)?,
        profile: row.get(4)?,
        dry_run: row.get::<_, i64>(5)? != 0,
        status: row.get(6)?,
        summary_json: row.get(7)?,
    })
}

/// Default database path: `%APPDATA%\IObit\Advanced SystemCare\asc.db` on
/// Windows, or the isolated simulation data directory on other platforms.
pub fn database_path(paths: &AppPaths) -> PathBuf {
    paths.data_dir.join(DB_FILE_NAME)
}

fn history_from_row(row: &Row<'_>) -> rusqlite::Result<HistoryEntry> {
    let kind = match row.get::<_, String>(1)?.as_str() {
        "fix" => HistoryKind::Fix,
        _ => HistoryKind::Scan,
    };
    let module = row
        .get::<_, Option<String>>(3)?
        .as_deref()
        .and_then(ModuleId::from_key);
    Ok(HistoryEntry {
        id: row.get(0)?,
        kind,
        timestamp: parse_time(&row.get::<_, String>(2)?),
        module,
        problems: from_i64(row.get::<_, i64>(4)?),
        bytes: from_i64(row.get::<_, i64>(5)?),
        fixed: from_i64(row.get::<_, i64>(6)?),
        failed: from_i64(row.get::<_, i64>(7)?),
        deep: row.get::<_, i64>(8)? != 0,
        backup_id: row.get(9)?,
    })
}

fn startup_from_row(row: &Row<'_>) -> rusqlite::Result<StartupRecord> {
    Ok(StartupRecord {
        key: row.get(0)?,
        kind: row.get(1)?,
        md5: row.get(2)?,
        name: row.get(3)?,
        file_name: row.get(4)?,
        publisher: row.get(5)?,
        recommendation: row.get(6)?,
        rate: row.get(7)?,
        payload_json: row.get(8)?,
    })
}

pub(crate) fn db_error(error: rusqlite::Error) -> AscError {
    AscError::Database(error.to_string())
}

pub(crate) fn normalize_key(key: &str) -> String {
    key.trim().trim_matches('\u{feff}').trim().to_lowercase()
}

fn parse_rating(value: &str) -> Option<u8> {
    value
        .split('|')
        .next()
        .and_then(|first| first.trim().parse::<u8>().ok())
}

fn timestamp(value: &DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn now_string() -> String {
    timestamp(&Utc::now())
}

fn parse_time(value: &str) -> DateTime<Utc> {
    match DateTime::parse_from_rfc3339(value) {
        Ok(parsed) => parsed.with_timezone(&Utc),
        Err(_) => Utc::now(),
    }
}

fn bool_i64(value: bool) -> i64 {
    if value {
        1
    } else {
        0
    }
}

fn clamp_i64(value: u64) -> i64 {
    if value > i64::MAX as u64 {
        i64::MAX
    } else {
        value as i64
    }
}

fn from_i64(value: i64) -> u64 {
    if value < 0 {
        0
    } else {
        value as u64
    }
}
