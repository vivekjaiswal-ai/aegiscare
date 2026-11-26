//! `asc-db` — SQLite store, bundled seed data and `.dbd` container reader for
//! the clean-room Advanced SystemCare 20 rebuild.
//!
//! The crate owns three concerns:
//!
//! * [`Db`]: a writable `rusqlite` database for artifacts, scan/fix history,
//!   ignore lists, whitelists, settings, backup manifests, monitor samples and
//!   the startup recommendation cache.
//! * [`seed`]: read-only ingestion of the databases in
//!   `reference/asc/Database/` (SQLite, UTF-16LE text, plain lists and INI).
//! * [`dbd`]: verification of the fixed 16-byte `.dbd` container prefix and
//!   honest reporting of opaque payloads.
//!
//! No function in this crate writes to the installation or `reference/`
//! directory. Bundled SQLite files are opened with `SQLITE_OPEN_READ_ONLY` and
//! `PRAGMA query_only=ON`.

pub mod db;
pub mod dbd;
pub mod seed;
pub mod types;

pub use db::{database_path, Db, DB_FILE_NAME, SCHEMA_VERSION};
pub use dbd::{
    file_has_known_magic, has_known_magic, is_known_magic, verify_magic, DbdFile, DbdPayload,
    DBD_MAGIC, DBD_MAGIC_HEX, DBD_PREFIX_LEN, MAX_ZLIB_DECODED,
};
pub use seed::resolve_database_dir;
pub use types::{
    Artifact, AuditEntry, BackupRecord, HistoryEntry, HistoryKind, MonitorSnapshot,
    PolicyRunRecord, QuarantineRecord, SeedReport, StartupRate, StartupRecord, WhitelistKind,
};

#[cfg(test)]
mod tests;
