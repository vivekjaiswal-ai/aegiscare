//! Seed the writable ASC-RS database from the read-only bundled resources.
//!
//! Sources observed in `reference/asc/Database/`:
//!
//! * SQLite: `StartupDRate.db`, `startupBlack.db`, `startupSignature.db`,
//!   `startupWhite.db`
//! * UTF-16LE text databases: `StartupInfoBlack.db`, `startupService.db`
//! * Plain text lists despite the extension: `HomepageWhite.dbd`,
//!   `HomepageWhiteExe.dbd`, `ignore.dbd`
//! * INI-like files: `defaultProgramTzm.db`, `InBoxDriverFeature/*.ini`
//!
//! Every source is opened read-only. SQLite sources additionally set
//! `PRAGMA query_only=ON`, so a seeding bug can never mutate `reference/`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use asc_core::error::AscError;
use asc_core::ini::{decode_text, Ini};
use asc_core::paths::AppPaths;
use asc_core::Result;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

use crate::db::{db_error, normalize_key};
use crate::types::SeedReport;

const SQLITE_SOURCES: [&str; 4] = [
    "startupWhite.db",
    "startupBlack.db",
    "startupSignature.db",
    "StartupDRate.db",
];

const TEXT_SOURCES: [&str; 5] = [
    "StartupInfoBlack.db",
    "startupService.db",
    "HomepageWhite.dbd",
    "HomepageWhiteExe.dbd",
    "ignore.dbd",
];

const INI_SOURCES: [&str; 1] = ["defaultProgramTzm.db"];

/// Locate the directory containing the bundled databases.
///
/// Search order: the installation's `Database/` directory, staged
/// `resources/Database`, then the repository's read-only evidence copy. A
/// directory is accepted only when it contains at least one known database,
/// which prevents an empty staging directory from shadowing the reference.
pub fn resolve_database_dir(paths: &AppPaths) -> Option<PathBuf> {
    let mut candidates = vec![
        paths.database_dir(),
        paths.resources_dir().join("Database"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("reference")
            .join("asc")
            .join("Database"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources")
            .join("Database"),
    ];
    candidates.dedup();
    candidates.into_iter().find(|dir| dir_has_databases(dir))
}

fn dir_has_databases(dir: &Path) -> bool {
    SQLITE_SOURCES
        .iter()
        .chain(TEXT_SOURCES.iter())
        .chain(INI_SOURCES.iter())
        .any(|name| dir.join(name).is_file())
}

pub(crate) fn seed_from_resources(conn: &Connection, paths: &AppPaths) -> Result<SeedReport> {
    let dir = resolve_database_dir(paths).ok_or_else(|| {
        AscError::NotFound(format!(
            "bundled Database directory not found (looked under {})",
            paths.database_dir().display()
        ))
    })?;

    let tx = conn.unchecked_transaction().map_err(db_error)?;
    let mut report = SeedReport::default();

    let white = dir.join("startupWhite.db");
    if white.is_file() {
        seed_startup_white(&tx, &white, &mut report)?;
    }

    let black = dir.join("startupBlack.db");
    if black.is_file() {
        seed_startup_black(&tx, &black, &mut report)?;
    }

    let signatures = dir.join("startupSignature.db");
    if signatures.is_file() {
        seed_signatures(&tx, &signatures, &mut report)?;
    }

    let rates = dir.join("StartupDRate.db");
    if rates.is_file() {
        seed_disable_rates(&tx, &rates, &mut report)?;
    }

    let info_black = dir.join("StartupInfoBlack.db");
    if info_black.is_file() {
        seed_startup_info_black(&tx, &info_black, &mut report)?;
    }

    let services = dir.join("startupService.db");
    if services.is_file() {
        seed_startup_services(&tx, &services, &mut report)?;
    }

    for (name, kind) in [
        ("HomepageWhite.dbd", "homepage_white"),
        ("HomepageWhiteExe.dbd", "homepage_white_exe"),
        ("ignore.dbd", "ignore"),
    ] {
        let path = dir.join(name);
        if path.is_file() {
            seed_plain_list(&tx, &path, kind, &mut report)?;
        }
    }

    let defaults = dir.join("defaultProgramTzm.db");
    if defaults.is_file() {
        seed_default_programs(&tx, &defaults, &mut report)?;
    }

    let feature_dir = dir.join("InBoxDriverFeature");
    if feature_dir.is_dir() {
        seed_driver_features(&tx, &feature_dir, &mut report)?;
    }

    if report.files == 0 {
        return Err(AscError::NotFound(format!(
            "no known bundled database files found in {}",
            dir.display()
        )));
    }

    tx.commit().map_err(db_error)?;
    Ok(report)
}

#[derive(Debug)]
struct StartupDbRow {
    md5: String,
    name: String,
    file_name: Option<String>,
    publisher: Option<String>,
    type_id: Option<i64>,
}

fn seed_startup_white(conn: &Connection, path: &Path, report: &mut SeedReport) -> Result<()> {
    let source = open_read_only_sqlite(path)?;
    let rows = if table_exists(&source, "whiteList")? {
        read_startup_rows(&source, "whiteList")?
    } else {
        Vec::new()
    };
    let signatures = if table_exists(&source, "signatureList")? {
        read_signatures(&source, "signatureList")?
    } else {
        Vec::new()
    };

    for row in rows {
        let md5 = normalize_key(&row.md5);
        if md5.is_empty() {
            continue;
        }
        let payload = startup_payload(&row, "startupWhite.db")?;
        seed_whitelist(conn, "startup_white", &md5, &payload)?;
        seed_startup_cache(
            conn,
            &md5,
            "white",
            Some(&md5),
            Some(&row.name),
            row.file_name.as_deref(),
            row.publisher.as_deref(),
            None,
            None,
            &payload,
        )?;
        report.rows += 1;
    }
    for signature in signatures {
        let key = normalize_key(&signature);
        if !key.is_empty() {
            seed_whitelist(conn, "startup_signature", &key, "")?;
            report.rows += 1;
        }
    }

    report.files += 1;
    Ok(())
}

fn seed_startup_black(conn: &Connection, path: &Path, report: &mut SeedReport) -> Result<()> {
    let source = open_read_only_sqlite(path)?;
    let rows = if table_exists(&source, "blackList")? {
        read_startup_rows(&source, "blackList")?
    } else {
        Vec::new()
    };

    for row in rows {
        let md5 = normalize_key(&row.md5);
        if md5.is_empty() {
            continue;
        }
        let payload = startup_payload(&row, "startupBlack.db")?;
        seed_whitelist(conn, "startup_black", &md5, &payload)?;
        seed_startup_cache(
            conn,
            &md5,
            "black",
            Some(&md5),
            Some(&row.name),
            row.file_name.as_deref(),
            row.publisher.as_deref(),
            None,
            None,
            &payload,
        )?;
        report.rows += 1;
    }

    report.files += 1;
    Ok(())
}

fn seed_signatures(conn: &Connection, path: &Path, report: &mut SeedReport) -> Result<()> {
    let source = open_read_only_sqlite(path)?;
    let signatures = if table_exists(&source, "signatureList")? {
        read_signatures(&source, "signatureList")?
    } else {
        Vec::new()
    };

    for signature in signatures {
        let key = normalize_key(&signature);
        if !key.is_empty() {
            seed_whitelist(conn, "startup_signature", &key, "")?;
            report.rows += 1;
        }
    }

    report.files += 1;
    Ok(())
}

#[derive(Debug)]
struct RateRow {
    md5: String,
    rate: Option<String>,
    recommendation: Option<i64>,
}

fn seed_disable_rates(conn: &Connection, path: &Path, report: &mut SeedReport) -> Result<()> {
    let source = open_read_only_sqlite(path)?;
    if !table_exists(&source, "disableRate")? {
        report.files += 1;
        return Ok(());
    }

    let mut stmt = source
        .prepare("SELECT MD5, rate, recommendation FROM disableRate")
        .map_err(db_error)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(RateRow {
                md5: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                rate: row.get::<_, Option<String>>(1)?,
                recommendation: row.get::<_, Option<i64>>(2)?,
            })
        })
        .map_err(db_error)?;

    for row in rows {
        let row = row.map_err(db_error)?;
        let md5 = normalize_key(&row.md5);
        if md5.is_empty() {
            continue;
        }
        seed_startup_cache(
            conn,
            &md5,
            "rate",
            Some(&md5),
            None,
            None,
            None,
            row.recommendation,
            row.rate.as_deref(),
            "{}",
        )?;
        report.rows += 1;
    }

    report.files += 1;
    Ok(())
}

fn seed_startup_info_black(conn: &Connection, path: &Path, report: &mut SeedReport) -> Result<()> {
    let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
    let text = decode_text(&bytes);

    for raw in text.lines() {
        let line = raw.trim_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let (name, publisher, type_id) = parse_info_black_line(line);
        let key = normalize_key(&name);
        if key.is_empty() {
            continue;
        }
        let payload = to_json(&serde_json::json!({
            "publisher": publisher,
            "type": type_id,
            "raw": line,
        }))?;
        seed_whitelist(conn, "startup_info_black", &key, &payload)?;
        seed_startup_cache(
            conn,
            &format!("exe:{key}"),
            "info_black",
            None,
            Some(&name),
            None,
            publisher.as_deref(),
            type_id,
            None,
            &payload,
        )?;
        report.rows += 1;
    }

    report.files += 1;
    Ok(())
}

fn seed_startup_services(conn: &Connection, path: &Path, report: &mut SeedReport) -> Result<()> {
    let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
    let text = decode_text(&bytes);
    let ini = Ini::parse_str(&text);

    // Canonical rows without a section prefix, so callers that do not know the
    // exact OS section can still query a sensible recommendation. Prefer the
    // modern sections; the historical `[Services*]` description tables rank
    // last.
    let mut canonical: BTreeMap<String, (usize, String)> = BTreeMap::new();

    for section in ini.section_names() {
        let Some(values) = ini.section(&section) else {
            continue;
        };
        let section_key = section.trim().to_ascii_lowercase();
        if section_key.is_empty() {
            continue;
        }
        let rank = service_section_rank(&section_key);

        for (service, value) in values {
            let service_key = normalize_key(service);
            if service_key.is_empty() {
                continue;
            }
            seed_whitelist(
                conn,
                "startup_service",
                &format!("{section_key}|{service_key}"),
                value,
            )?;
            report.rows += 1;

            match canonical.get_mut(&service_key) {
                Some(entry) if rank < entry.0 => {
                    entry.0 = rank;
                    entry.1 = value.clone();
                }
                Some(_) => {}
                None => {
                    canonical.insert(service_key, (rank, value.clone()));
                }
            }
        }
    }

    for (service, (_, value)) in canonical {
        seed_whitelist(conn, "startup_service", &service, &value)?;
    }

    report.files += 1;
    Ok(())
}

fn seed_plain_list(
    conn: &Connection,
    path: &Path,
    kind: &str,
    report: &mut SeedReport,
) -> Result<()> {
    let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
    let text = decode_text(&bytes);
    let mut first_content = true;

    for raw in text.lines() {
        let line = raw.trim_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        // HomepageWhite*.dbd begin with an MM/DD/YYYY revision date.
        if first_content {
            first_content = false;
            if is_date_line(line) {
                continue;
            }
        }
        let key = normalize_key(line);
        if key.is_empty() {
            continue;
        }
        seed_whitelist(conn, kind, &key, "")?;
        report.rows += 1;
    }

    report.files += 1;
    Ok(())
}

fn seed_default_programs(conn: &Connection, path: &Path, report: &mut SeedReport) -> Result<()> {
    let bytes = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
    let ini = Ini::parse_bytes(&bytes);

    for section in ini.section_names() {
        let Some(values) = ini.section(&section) else {
            continue;
        };
        let section_key = section.trim().to_ascii_lowercase();
        if section_key.is_empty() {
            continue;
        }
        for (index, pattern) in values {
            let index_key = index.trim().to_ascii_lowercase();
            if index_key.is_empty() {
                continue;
            }
            seed_whitelist(
                conn,
                "default_program",
                &format!("{section_key}|{index_key}"),
                pattern,
            )?;
            report.rows += 1;
        }
    }

    report.files += 1;
    Ok(())
}

fn seed_driver_features(conn: &Connection, dir: &Path, report: &mut SeedReport) -> Result<()> {
    let mut paths = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|e| AscError::io(dir, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| AscError::io(dir, e))?;
        let path = entry.path();
        let is_ini = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("ini"))
            .unwrap_or(false);
        if is_ini {
            paths.push(path);
        }
    }
    paths.sort();

    for path in paths {
        let bytes = std::fs::read(&path).map_err(|e| AscError::io(&path, e))?;
        let ini = Ini::parse_bytes(&bytes);
        let arch = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(|stem| stem.to_ascii_lowercase())
            .unwrap_or_else(|| "unknown".to_string());

        for section in ini.section_names() {
            let Some(values) = ini.section(&section) else {
                continue;
            };
            if values.is_empty() {
                continue;
            }
            let section_key = section.trim().to_ascii_lowercase();
            if section_key.is_empty() {
                continue;
            }
            let payload = serde_json::to_string(values).map_err(|e| {
                AscError::InvalidData(format!(
                    "{}: invalid driver feature data: {e}",
                    path.display()
                ))
            })?;
            seed_whitelist(
                conn,
                "driver_feature",
                &format!("{arch}|{section_key}"),
                &payload,
            )?;
            report.rows += 1;
        }

        report.files += 1;
    }

    Ok(())
}

fn open_read_only_sqlite(path: &Path) -> Result<Connection> {
    let conn =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| {
            AscError::Database(format!("cannot open {} read-only: {e}", path.display()))
        })?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(db_error)?;
    conn.execute_batch("PRAGMA query_only=ON;")
        .map_err(db_error)?;
    Ok(conn)
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
        params![table],
        |_| Ok(()),
    )
    .optional()
    .map_err(db_error)
    .map(|found| found.is_some())
}

fn read_startup_rows(conn: &Connection, table: &str) -> Result<Vec<StartupDbRow>> {
    let sql = format!("SELECT MD5, StartupName, FileName, MFName, Type FROM {table}");
    let mut stmt = conn.prepare(&sql).map_err(db_error)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(StartupDbRow {
                md5: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                name: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                file_name: row.get::<_, Option<String>>(2)?,
                publisher: row.get::<_, Option<String>>(3)?,
                type_id: row.get::<_, Option<i64>>(4)?,
            })
        })
        .map_err(db_error)?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(db_error)?);
    }
    Ok(out)
}

fn read_signatures(conn: &Connection, table: &str) -> Result<Vec<String>> {
    let sql = format!("SELECT signature FROM {table}");
    let mut stmt = conn.prepare(&sql).map_err(db_error)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, Option<String>>(0))
        .map_err(db_error)?;

    let mut out = Vec::new();
    for row in rows {
        if let Some(signature) = row.map_err(db_error)? {
            out.push(signature);
        }
    }
    Ok(out)
}

fn startup_payload(row: &StartupDbRow, source: &str) -> Result<String> {
    to_json(&serde_json::json!({
        "startup_name": &row.name,
        "file_name": &row.file_name,
        "publisher": &row.publisher,
        "type": row.type_id,
        "source": source,
    }))
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value)
        .map_err(|e| AscError::InvalidData(format!("cannot encode bundled data as JSON: {e}")))
}

fn seed_whitelist(conn: &Connection, kind: &str, key: &str, value: &str) -> Result<()> {
    let key = normalize_key(key);
    if key.is_empty() {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO whitelist(kind, key, value) VALUES(?1, ?2, ?3)
         ON CONFLICT(kind, key) DO UPDATE SET
             value = CASE WHEN excluded.value <> '' THEN excluded.value ELSE whitelist.value END",
        params![kind, key, value],
    )
    .map_err(db_error)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seed_startup_cache(
    conn: &Connection,
    key: &str,
    kind: &str,
    md5: Option<&str>,
    name: Option<&str>,
    file_name: Option<&str>,
    publisher: Option<&str>,
    recommendation: Option<i64>,
    rate: Option<&str>,
    payload_json: &str,
) -> Result<()> {
    let key = normalize_key(key);
    if key.is_empty() {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO startup_cache(
             key, kind, md5, name, file_name, publisher,
             recommendation, rate, payload_json
         ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(key) DO UPDATE SET
             kind = CASE
                 WHEN excluded.kind = '' THEN startup_cache.kind
                 WHEN startup_cache.kind = '' THEN excluded.kind
                 WHEN excluded.kind = 'rate' THEN startup_cache.kind
                 WHEN instr(startup_cache.kind, excluded.kind) > 0 THEN startup_cache.kind
                 ELSE startup_cache.kind || '+' || excluded.kind
             END,
             md5 = COALESCE(startup_cache.md5, excluded.md5),
             name = COALESCE(startup_cache.name, excluded.name),
             file_name = COALESCE(startup_cache.file_name, excluded.file_name),
             publisher = COALESCE(startup_cache.publisher, excluded.publisher),
             recommendation = COALESCE(excluded.recommendation, startup_cache.recommendation),
             rate = COALESCE(excluded.rate, startup_cache.rate),
             payload_json = CASE
                 WHEN startup_cache.payload_json = '' OR startup_cache.payload_json = '{}'
                 THEN excluded.payload_json
                 ELSE startup_cache.payload_json
             END",
        params![
            key,
            kind,
            md5,
            name,
            file_name,
            publisher,
            recommendation,
            rate,
            payload_json
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

fn service_section_rank(section: &str) -> usize {
    const PREFERENCE: [&str; 16] = [
        "win10",
        "win11_x64",
        "win11_x86",
        "win10_64",
        "win10_32",
        "win8.1_x64",
        "win8.1_x86",
        "win8_x64",
        "win8_x86",
        "win7_x64",
        "win7_x86",
        "vista_x64",
        "vista_x86",
        "xp_x64",
        "xp_x86",
        "servicesvista",
    ];
    PREFERENCE
        .iter()
        .position(|candidate| *candidate == section)
        .unwrap_or(usize::MAX)
}

fn parse_info_black_line(line: &str) -> (String, Option<String>, Option<i64>) {
    let parts: Vec<&str> = line.rsplitn(3, '_').collect();
    match parts.as_slice() {
        [type_part, publisher, name] => (
            name.trim().to_string(),
            Some(publisher.trim().to_string()),
            type_part.trim().parse::<i64>().ok(),
        ),
        [single] => (single.trim().to_string(), None, None),
        _ => (line.trim().to_string(), None, None),
    }
}

fn is_date_line(line: &str) -> bool {
    let parts: Vec<&str> = line.split('/').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            !part.is_empty() && part.len() <= 4 && part.chars().all(|c| c.is_ascii_digit())
        })
        && parts[0].len() <= 2
        && parts[1].len() <= 2
        && parts[2].len() == 4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_black_lines_split_from_the_right() {
        let (name, publisher, kind) = parse_info_black_line("pcalua.exe_microsoft corporation_3");
        assert_eq!(name, "pcalua.exe");
        assert_eq!(publisher.as_deref(), Some("microsoft corporation"));
        assert_eq!(kind, Some(3));

        let (name, publisher, kind) =
            parse_info_black_line("CredentialEnrollmentManager.exe_Microsoft Corporation_2");
        assert_eq!(name, "CredentialEnrollmentManager.exe");
        assert_eq!(publisher.as_deref(), Some("Microsoft Corporation"));
        assert_eq!(kind, Some(2));
    }

    #[test]
    fn dates_are_not_whitelist_tokens() {
        assert!(is_date_line("05/29/2019"));
        assert!(!is_date_line("http://www.google.com/"));
        assert!(!is_date_line("01net.com"));
    }
}
