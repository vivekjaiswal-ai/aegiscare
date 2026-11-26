//! Targeted deletion inside browser SQLite databases.
//!
//! The shipped cleaner keeps `History`/`Cookies` files and removes rows
//! (`Chromium_Fix_History History`, `Chromium_Fix_Cookies (Network\Cookies,
//! Cookies)` in `ASC.exe` strings). Doing the same avoids invalidating
//! bookmark references, extensions and the browser's schema.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use asc_core::Result;

#[cfg(not(feature = "sqlite"))]
use asc_core::AscError;

/// One `DELETE FROM <table> [WHERE <clause>]` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteDelete {
    pub table: String,
    #[serde(default)]
    pub where_clause: Option<String>,
}

impl SqliteDelete {
    pub fn new(table: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            where_clause: None,
        }
    }

    /// Restrict the deletion. The clause is validated before being embedded in
    /// SQL; it must not contain statement separators or comments.
    pub fn where_clause(mut self, clause: impl Into<String>) -> Self {
        self.where_clause = Some(clause.into());
        self
    }
}

/// A set of row deletions for a single database file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteCleanSpec {
    #[serde(default)]
    pub deletes: Vec<SqliteDelete>,
    /// Run `VACUUM` after the deletes. Off by default: targeted row deletion
    /// is enough and vacuuming rewrites the full database.
    #[serde(default)]
    pub vacuum: bool,
}

impl SqliteCleanSpec {
    pub fn new(deletes: Vec<SqliteDelete>) -> Self {
        Self {
            deletes,
            vacuum: false,
        }
    }

    pub fn push(mut self, delete: SqliteDelete) -> Self {
        self.deletes.push(delete);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.deletes.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableCleanReport {
    pub table: String,
    pub deleted: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteCleanReport {
    pub database: PathBuf,
    pub tables: Vec<TableCleanReport>,
    /// Tables that were absent from this database version and were skipped.
    pub skipped: Vec<String>,
    pub deleted: u64,
}

#[cfg(feature = "sqlite")]
mod backend {
    use std::path::Path;
    use std::time::Duration;

    use rusqlite::Connection;

    use asc_core::{AscError, Result};

    use super::{SqliteCleanReport, SqliteCleanSpec, TableCleanReport};

    fn database_error(db: &Path, message: impl std::fmt::Display) -> AscError {
        AscError::Database(format!("{}: {message}", db.display()))
    }

    fn valid_identifier(value: &str) -> bool {
        !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    fn valid_where(clause: &str) -> bool {
        !clause.contains(';')
            && !clause.contains("--")
            && !clause.contains("/*")
            && !clause.contains('\0')
    }

    pub(super) fn clean(db: &Path, spec: &SqliteCleanSpec) -> Result<SqliteCleanReport> {
        if !db.is_file() {
            return Err(AscError::NotFound(db.display().to_string()));
        }
        let conn = Connection::open(db).map_err(|e| database_error(db, e))?;
        let _ = conn.busy_timeout(Duration::from_secs(2));

        let mut report = SqliteCleanReport {
            database: db.to_path_buf(),
            tables: Vec::new(),
            skipped: Vec::new(),
            deleted: 0,
        };

        for delete in &spec.deletes {
            if !valid_identifier(&delete.table) {
                return Err(AscError::InvalidData(format!(
                    "unsafe SQLite table name: {}",
                    delete.table
                )));
            }
            if let Some(clause) = &delete.where_clause {
                if !valid_where(clause) {
                    return Err(AscError::InvalidData(format!(
                        "unsafe SQLite WHERE clause for table {}",
                        delete.table
                    )));
                }
            }

            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                    [delete.table.as_str()],
                    |row| row.get(0),
                )
                .unwrap_or(false);
            if !exists {
                report.skipped.push(delete.table.clone());
                continue;
            }

            let mut sql = format!("DELETE FROM \"{}\"", delete.table);
            if let Some(clause) = &delete.where_clause {
                sql.push_str(" WHERE ");
                sql.push_str(clause);
            }
            let deleted = conn.execute(&sql, []).map_err(|e| database_error(db, e))?;
            let deleted = deleted as u64;
            report.deleted += deleted;
            report.tables.push(TableCleanReport {
                table: delete.table.clone(),
                deleted,
            });
        }

        // Make row deletions durable and return the WAL to a predictable size.
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        if spec.vacuum {
            conn.execute_batch("VACUUM;")
                .map_err(|e| database_error(db, e))?;
        }
        drop(conn);
        Ok(report)
    }
}

/// Delete rows from the given `tables` inside `db`.
///
/// Missing tables are skipped (browser schemas differ between versions).
/// `where_clause` is applied to every table when supplied; use
/// [`clean_sqlite_specs`] when individual conditions are needed.
#[cfg(feature = "sqlite")]
pub fn clean_sqlite(
    db: impl AsRef<Path>,
    tables: &[&str],
    where_clause: Option<&str>,
) -> Result<SqliteCleanReport> {
    let spec = SqliteCleanSpec::new(
        tables
            .iter()
            .map(|table| {
                let mut delete = SqliteDelete::new(*table);
                if let Some(clause) = where_clause {
                    delete.where_clause = Some(clause.to_string());
                }
                delete
            })
            .collect(),
    );
    clean_sqlite_specs(db, &spec)
}

/// Count the rows in the first existing table named by the clean spec.
///
/// Used only for reporting how many individual traces a grouped privacy item
/// represents; a locked or unreadable database falls back to `None`.
#[cfg(feature = "sqlite")]
pub fn count_sqlite_rows(db: impl AsRef<Path>, spec: &SqliteCleanSpec) -> Option<u64> {
    use rusqlite::{Connection, OpenFlags};

    fn valid(value: &str) -> bool {
        !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    let db = db.as_ref();
    if !db.is_file() {
        return None;
    }
    let conn = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let _ = conn.busy_timeout(std::time::Duration::from_millis(150));
    for delete in &spec.deletes {
        if !valid(&delete.table) {
            continue;
        }
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
                [delete.table.as_str()],
                |row| row.get(0),
            )
            .ok()?;
        if !exists {
            continue;
        }
        let sql = format!("SELECT COUNT(*) FROM \"{}\"", delete.table);
        return conn.query_row(&sql, [], |row| row.get::<_, u64>(0)).ok();
    }
    None
}

#[cfg(not(feature = "sqlite"))]
pub fn count_sqlite_rows(_db: impl AsRef<Path>, _spec: &SqliteCleanSpec) -> Option<u64> {
    None
}

/// Apply a [`SqliteCleanSpec`] to a database.
#[cfg(feature = "sqlite")]
pub fn clean_sqlite_specs(
    db: impl AsRef<Path>,
    spec: &SqliteCleanSpec,
) -> Result<SqliteCleanReport> {
    backend::clean(db.as_ref(), spec)
}

#[cfg(not(feature = "sqlite"))]
pub fn clean_sqlite(
    _db: impl AsRef<Path>,
    _tables: &[&str],
    _where_clause: Option<&str>,
) -> Result<SqliteCleanReport> {
    Err(AscError::Unsupported(
        "asc-privacy was built without the `sqlite` feature".into(),
    ))
}

#[cfg(not(feature = "sqlite"))]
pub fn clean_sqlite_specs(
    _db: impl AsRef<Path>,
    _spec: &SqliteCleanSpec,
) -> Result<SqliteCleanReport> {
    Err(AscError::Unsupported(
        "asc-privacy was built without the `sqlite` feature".into(),
    ))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use asc_core::AscError;
    use rusqlite::Connection;

    fn history_db(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);
             CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER);
             CREATE TABLE downloads (id INTEGER PRIMARY KEY, name TEXT);
             INSERT INTO urls (url) VALUES ('https://example.com'), ('https://rust-lang.org');
             INSERT INTO visits (url) VALUES (1), (2);
             INSERT INTO downloads (name) VALUES ('kept.bin');",
        )
        .unwrap();
    }

    #[test]
    fn targeted_delete_keeps_other_tables() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("History");
        history_db(&db);
        let report = clean_sqlite(&db, &["visits", "urls"], None).unwrap();
        assert_eq!(report.deleted, 4);
        assert!(report.skipped.is_empty());
        assert_eq!(report.tables.len(), 2);

        let conn = Connection::open(&db).unwrap();
        let urls: i64 = conn
            .query_row("SELECT COUNT(*) FROM urls", [], |r| r.get(0))
            .unwrap();
        let visits: i64 = conn
            .query_row("SELECT COUNT(*) FROM visits", [], |r| r.get(0))
            .unwrap();
        let downloads: i64 = conn
            .query_row("SELECT COUNT(*) FROM downloads", [], |r| r.get(0))
            .unwrap();
        assert_eq!((urls, visits, downloads), (0, 0, 1));
    }

    #[test]
    fn counts_the_first_existing_table() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("History");
        history_db(&db);
        let spec =
            SqliteCleanSpec::new(vec![SqliteDelete::new("visits"), SqliteDelete::new("urls")]);
        assert_eq!(count_sqlite_rows(&db, &spec), Some(2));
        let missing = SqliteCleanSpec::new(vec![SqliteDelete::new("absent")]);
        assert_eq!(count_sqlite_rows(&db, &missing), None);
    }

    #[test]
    fn missing_tables_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("Cookies");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE cookies (id INTEGER PRIMARY KEY);")
            .unwrap();
        drop(conn);
        let report = clean_sqlite(&db, &["cookies", "meta", "missing"], None).unwrap();
        assert_eq!(report.tables.len(), 1);
        assert_eq!(report.skipped, vec!["meta", "missing"]);
    }

    #[test]
    fn where_clause_is_applied() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("History");
        history_db(&db);
        let report = clean_sqlite(&db, &["urls"], Some("id = 1")).unwrap();
        assert_eq!(report.deleted, 1);
        let conn = Connection::open(&db).unwrap();
        let remaining: String = conn
            .query_row("SELECT url FROM urls", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, "https://rust-lang.org");
    }

    #[test]
    fn unsafe_clauses_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("History");
        history_db(&db);
        let err = clean_sqlite(&db, &["urls"], Some("1=1; DROP TABLE urls")).unwrap_err();
        assert!(matches!(err, AscError::InvalidData(_)));
        let err = clean_sqlite(&db, &["urls --"], None).unwrap_err();
        assert!(matches!(err, AscError::InvalidData(_)));
    }
}
