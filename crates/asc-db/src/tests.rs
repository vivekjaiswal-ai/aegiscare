use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use rusqlite::Connection;
use tempfile::TempDir;

use asc_core::ini::encode_utf16le;
use asc_core::model::{FixResult, ModuleId, ProblemItem, ScanResult, ScanSummary};
use asc_core::paths::AppPaths;

use crate::dbd::{DbdFile, DbdPayload, DBD_MAGIC};
use crate::types::{HistoryKind, WhitelistKind};
use crate::{database_path, Db, SCHEMA_VERSION};

fn test_paths(root: &Path) -> AppPaths {
    AppPaths {
        install_dir: root.join("install"),
        data_dir: root.join("data"),
        local_low_dir: root.join("locallow"),
        common_app_data: root.join("common"),
        program_files: root.join("program-files"),
        program_files_x86: root.join("program-files-x86"),
        windows_dir: root.join("windows"),
        temp_dir: root.join("temp"),
        user_profile: root.join("user"),
    }
}

fn database_dir(paths: &AppPaths) -> PathBuf {
    let dir = paths.database_dir();
    std::fs::create_dir_all(&dir).expect("create synthetic Database directory");
    dir
}

fn write_utf16(path: &Path, text: &str) {
    std::fs::write(path, encode_utf16le(text)).expect("write UTF-16 fixture");
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).expect("zlib write");
    encoder.finish().expect("zlib finish")
}

#[test]
fn migrate_creates_required_tables_idempotently() {
    let db = Db::open_memory().expect("open in-memory db");
    assert_eq!(db.schema_version().expect("schema version"), SCHEMA_VERSION);

    for table in [
        "artifacts",
        "scan_history",
        "fix_history",
        "ignored_ids",
        "whitelist",
        "settings",
        "backup_manifest",
        "monitor_samples",
        "startup_cache",
    ] {
        assert!(
            db.table_exists(table).expect("table lookup"),
            "missing required table {table}"
        );
    }

    // A second migration must be a no-op and preserve the version.
    db.migrate().expect("second migration");
    assert_eq!(db.schema_version().expect("schema version"), SCHEMA_VERSION);
    db.set_setting("Language", "English")
        .expect("settings table works after migration");
    assert_eq!(
        db.setting("Language").expect("read setting").as_deref(),
        Some("English")
    );
}

#[test]
fn open_creates_database_under_data_dir_and_reopens() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_paths(temp.path());
    assert!(!paths.data_dir.exists());

    let configured = {
        let db = Db::open(&paths).expect("open file db");
        db.set_setting("Edition", "Pro").expect("write setting");
        db
    };
    drop(configured);

    assert!(database_path(&paths).is_file());
    let reopened = Db::open(&paths).expect("reopen file db");
    assert_eq!(
        reopened
            .setting("Edition")
            .expect("read setting")
            .as_deref(),
        Some("Pro")
    );
}

#[test]
fn ignore_roundtrip_is_case_insensitive_and_idempotent() {
    let db = Db::open_memory().expect("open db");
    assert!(!db.is_ignored("ABCDEF").expect("initial lookup"));

    db.ignore("ABCDEF").expect("ignore");
    db.ignore("abcdef").expect("ignore again");
    assert!(db.is_ignored("AbCdEf").expect("lookup after ignore"));
    assert_eq!(db.ignored_ids().expect("list ignores"), vec!["abcdef"]);

    db.unignore("abcdef").expect("unignore");
    assert!(!db.is_ignored("abcdef").expect("lookup after unignore"));
}

#[test]
fn scan_and_fix_history_are_recorded_and_ordered() {
    let db = Db::open_memory().expect("open db");

    let started = Utc::now() - ChronoDuration::seconds(60);
    let mut scan_result = ScanResult::empty(ModuleId::JunkFilesClean);
    scan_result.push(
        ProblemItem::new(ModuleId::JunkFilesClean, "Temporary file")
            .with_path("/tmp/asc-test.tmp")
            .with_size(123),
    );
    let scan_result = ScanResult::finish(scan_result, Duration::from_millis(25));
    let mut summary = ScanSummary::from_results(vec![scan_result], started, true);
    summary.finished_at = Utc::now() - ChronoDuration::seconds(30);

    let scan_id = db.record_scan(&summary).expect("record scan");
    assert!(scan_id > 0);

    let mut fix = FixResult::new(ModuleId::JunkFilesClean);
    fix.fixed = 1;
    fix.failed = 0;
    fix.bytes_freed = 123;
    fix.backup_id = Some("backup-1".to_string());
    fix.fixed_items = vec!["item-1".to_string()];
    fix.duration_ms = 5;
    db.record_fix(&fix).expect("record fix");

    let history = db.history(10).expect("read history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].kind, HistoryKind::Fix);
    assert!(history[0].is_fix());
    assert_eq!(history[0].module, Some(ModuleId::JunkFilesClean));
    assert_eq!(history[0].fixed, 1);
    assert_eq!(history[0].bytes, 0);
    assert_eq!(history[0].backup_id.as_deref(), Some("backup-1"));

    assert!(history[1].is_scan());
    assert_eq!(history[1].problems, 1);
    assert_eq!(history[1].bytes, 123);
    assert!(history[1].deep);
    assert_eq!(
        history[1].summary(),
        "scan finished: 1 problems, 123 bytes (deep=true)"
    );

    assert_eq!(db.history(1).expect("limited history").len(), 1);
    assert!(db.history(0).expect("zero limit").is_empty());
}

#[test]
fn whitelist_lookup_is_case_insensitive_and_kind_scoped() {
    let db = Db::open_memory().expect("open db");
    db.insert_whitelist(WhitelistKind::StartupSignature, " Qi Wang ", "signed")
        .expect("insert whitelist");

    assert!(db
        .lookup_whitelist(WhitelistKind::StartupSignature, "qi wang")
        .expect("lookup"));
    assert!(!db
        .lookup_whitelist(WhitelistKind::StartupBlack, "qi wang")
        .expect("kind is scoped"));
    assert_eq!(
        db.whitelist_value(WhitelistKind::StartupSignature, "QI WANG")
            .expect("value")
            .as_deref(),
        Some("signed")
    );
    assert_eq!(
        db.count_whitelist(WhitelistKind::StartupSignature)
            .expect("count"),
        1
    );
}

#[test]
fn seeds_utf16_startup_info_black() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_paths(temp.path());
    let dir = database_dir(&paths);
    write_utf16(
        &dir.join("StartupInfoBlack.db"),
        "pcalua.exe_microsoft corporation_3\r\n\
         CredentialEnrollmentManager.exe_Microsoft Corporation_2\r\n",
    );

    let db = Db::open_memory().expect("open db");
    let report = db.seed_from_resources(&paths).expect("seed");
    assert_eq!(report.files, 1);
    assert_eq!(report.rows, 2);

    assert!(db
        .lookup_whitelist(WhitelistKind::StartupInfoBlack, "PCALUA.EXE")
        .expect("lookup"));
    let value = db
        .whitelist_value(WhitelistKind::StartupInfoBlack, "pcalua.exe")
        .expect("value")
        .expect("present");
    assert!(value.contains("microsoft corporation"));
    assert!(value.contains("\"type\":3"));

    let record = db
        .startup_record_by_name("pcalua.exe")
        .expect("cache lookup")
        .expect("cache row");
    assert_eq!(record.publisher.as_deref(), Some("microsoft corporation"));
    assert_eq!(record.recommendation, Some(3));

    // Seeding again is safe: whitelist and cache entries are upserted.
    let second = db.seed_from_resources(&paths).expect("seed again");
    assert_eq!(second.files, report.files);
    assert_eq!(second.rows, report.rows);
    assert_eq!(
        db.count_whitelist(WhitelistKind::StartupInfoBlack)
            .expect("whitelist count"),
        2
    );
    assert_eq!(db.startup_cache_len().expect("cache count"), 2);
}

#[test]
fn seeds_utf16_startup_service_with_sections_and_canonical_rows() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_paths(temp.path());
    let dir = database_dir(&paths);
    write_utf16(
        &dir.join("startupService.db"),
        "[win10_64]\r\nDnscache=2\r\nBITS=3\r\n\r\n\
         [Win10]\r\nDnscache=4\r\nSpooler=3\r\n",
    );

    let db = Db::open_memory().expect("open db");
    let report = db.seed_from_resources(&paths).expect("seed");
    assert_eq!(report.files, 1);
    assert_eq!(report.rows, 4);

    assert_eq!(
        db.startup_service_rating("Dnscache").expect("canonical"),
        Some(4)
    );
    assert_eq!(
        db.startup_service_rating_in("win10_64", "Dnscache")
            .expect("section"),
        Some(2)
    );
    assert!(db
        .lookup_whitelist(WhitelistKind::StartupService, "win10|dnscache")
        .expect("qualified lookup"));
    assert_eq!(
        db.startup_service_rating_in("Win10", "Spooler")
            .expect("spooler"),
        Some(3)
    );
}

#[test]
fn seeds_plain_lists_default_programs_and_driver_features() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_paths(temp.path());
    let dir = database_dir(&paths);

    std::fs::write(
        dir.join("HomepageWhite.dbd"),
        "05/29/2019\r\nsecuredsearch.lavasoft.com\r\niobit.com\r\n",
    )
    .expect("homepage whitelist");
    std::fs::write(
        dir.join("HomepageWhiteExe.dbd"),
        "06/30/2020\r\nasc.exe\r\nchrome.exe\r\n",
    )
    .expect("homepage exe");
    std::fs::write(dir.join("ignore.dbd"), "01net.com\r\n1881.no\r\n").expect("ignore list");
    std::fs::write(
        dir.join("defaultProgramTzm.db"),
        "[win10_64_19041]\r\n0=0C|50 6A 01\r\n1=0D|AA BB\r\n",
    )
    .expect("default programs");

    let features = dir.join("InBoxDriverFeature");
    std::fs::create_dir_all(&features).expect("feature dir");
    std::fs::write(
        features.join("Win1064.ini"),
        "[ABC123]\r\n\
         INFFileName=1394.inf\r\n\
         INFFileVersion=10.0.9926.0\r\n\
         INFData=06/21/2006\r\n\
         InfProvider=Microsoft\r\n",
    )
    .expect("driver feature");

    let db = Db::open_memory().expect("open db");
    let report = db.seed_from_resources(&paths).expect("seed");
    assert_eq!(report.files, 5);
    assert_eq!(report.rows, 9);

    assert!(db
        .lookup_whitelist(WhitelistKind::HomepageWhite, "IOBIT.COM")
        .expect("homepage lookup"));
    assert!(!db
        .lookup_whitelist(WhitelistKind::HomepageWhite, "05/29/2019")
        .expect("date skipped"));
    assert!(db
        .lookup_whitelist(WhitelistKind::HomepageWhiteExe, "ASC.EXE")
        .expect("exe lookup"));
    assert!(db
        .lookup_whitelist(WhitelistKind::Ignore, "01NET.COM")
        .expect("ignore lookup"));

    let patterns = db
        .default_program_patterns("win10_64_19041")
        .expect("patterns");
    assert_eq!(patterns.len(), 2);
    assert!(patterns[0].starts_with("0C|"));

    let feature = db
        .driver_feature("win1064", "abc123")
        .expect("feature lookup")
        .expect("feature");
    assert!(feature.contains("1394.inf"));
    assert_eq!(
        db.count_whitelist_prefix("driver_feature", "win1064|")
            .expect("feature count"),
        1
    );
}

#[test]
fn dbd_magic_is_verified_and_opaque_payloads_are_not_decrypted() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("Cus.dbd");
    let mut bytes = DBD_MAGIC.to_vec();
    bytes.extend_from_slice(&[0xAA; 64]);
    std::fs::write(&path, &bytes).expect("write dbd");

    let file = DbdFile::inspect(&path).expect("inspect");
    assert!(file.magic_ok);
    assert!(file.is_known_magic());
    assert_eq!(file.total_len, 80);
    assert_eq!(file.payload, DbdPayload::Opaque { len: 64 });
    assert_eq!(file.payload_len(), 64);
    assert!(!file.is_zlib());
    assert!(crate::has_known_magic(&bytes));
    assert!(crate::file_has_known_magic(&path).expect("file magic"));
    assert!(crate::is_known_magic(&path).expect("free magic helper"));
    crate::verify_magic(&path).expect("verify magic");
}

#[test]
fn dbd_zlib_payload_is_inflated_without_claiming_decryption() {
    let temp = TempDir::new().expect("tempdir");
    let plain = b"ASC-RS SysSpeed fixture: \0\0 compressed bytes".repeat(8);
    let compressed = zlib(&plain);
    assert_eq!(&compressed[..2], &[0x78, 0x9c]);

    let framed = temp.path().join("framed.dbd");
    let mut framed_bytes = DBD_MAGIC.to_vec();
    framed_bytes.extend_from_slice(&compressed);
    std::fs::write(&framed, framed_bytes).expect("write framed zlib");

    let file = DbdFile::inspect(&framed).expect("inspect framed zlib");
    assert!(file.is_known_magic());
    match &file.payload {
        DbdPayload::Zlib { len, decoded } => {
            assert_eq!(*len, compressed.len());
            assert_eq!(decoded, &plain);
        }
        other => panic!("expected zlib payload, got {other:?}"),
    }

    // Observed SysSpeed.dbd shape: unframed zlib. It is accepted, but the
    // reader honestly reports that the 16-byte magic was absent.
    let unframed = temp.path().join("SysSpeed.dbd");
    std::fs::write(&unframed, &compressed).expect("write unframed zlib");
    let file = DbdFile::inspect(&unframed).expect("inspect unframed zlib");
    assert!(!file.is_known_magic());
    assert!(file.is_zlib());
    assert_eq!(file.payload.decoded(), Some(plain.as_slice()));
}

#[test]
fn dbd_rejects_files_without_magic_or_zlib() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("Def.dbd");
    std::fs::write(&path, [0u8; 16]).expect("write opaque file");

    let err = DbdFile::inspect(&path).expect_err("missing magic must fail");
    assert!(format!("{err}").contains("missing .dbd prefix"));
    assert!(!crate::file_has_known_magic(&path).expect("magic check"));
    assert!(crate::verify_magic(&path).is_err());

    let short = temp.path().join("short.dbd");
    std::fs::write(&short, [0x00]).expect("write short file");
    assert!(DbdFile::inspect(&short).is_err());
}

#[test]
fn seeding_sqlite_sources_never_modifies_them() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_paths(temp.path());
    let dir = database_dir(&paths);
    let source = dir.join("startupWhite.db");

    {
        let conn = Connection::open(&source).expect("create source sqlite");
        conn.execute_batch(
            "CREATE TABLE whiteList (
                 MD5 TEXT, StartupName TEXT, FileName TEXT, MFName TEXT, Type INTEGER
             );
             INSERT INTO whiteList
                 VALUES('B34A25A58098F4FEA717D9526C6735CD', 'TestStartup',
                        'test.exe', 'Test Vendor', 3);",
        )
        .expect("populate source");
    }

    let before = std::fs::read(&source).expect("read source before");
    let db = Db::open_memory().expect("open db");
    let report = db
        .seed_from_resources(&paths)
        .expect("seed read-only source");
    let after = std::fs::read(&source).expect("read source after");

    assert_eq!(report.files, 1);
    assert_eq!(report.rows, 1);
    assert_eq!(
        before, after,
        "bundled SQLite source must stay byte-identical"
    );
    assert!(db
        .lookup_whitelist(
            WhitelistKind::StartupWhite,
            "b34a25a58098f4fea717d9526c6735cd"
        )
        .expect("whitelist lookup"));
}

#[test]
fn read_only_database_rejects_writes() {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("asc.db");
    {
        let db = Db::open_at(&path).expect("create writable db");
        db.set_setting("Existing", "yes").expect("write setting");
    }

    let db = Db::open_read_only(&path).expect("open read-only");
    assert_eq!(
        db.setting("Existing").expect("read existing").as_deref(),
        Some("yes")
    );
    assert!(db.set_setting("New", "no").is_err());
    assert!(db.ignore("id-1").is_err());
}

#[test]
fn inspects_real_dbd_containers_when_available() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let database = root.join("reference").join("asc").join("Database");

    let opaque = database.join("Cus.dbd");
    if opaque.is_file() {
        let file = DbdFile::inspect(&opaque).expect("inspect Cus.dbd");
        assert!(file.is_known_magic());
        assert_eq!(file.total_len, 420);
        assert!(matches!(file.payload, DbdPayload::Opaque { len } if len == 404));
    }

    // The observed SysSpeed.dbd is a raw zlib stream without the 16-byte
    // prefix. The reader accepts it but reports magic_ok = false.
    let sys_speed = database.join("SysSpeed.dbd");
    if sys_speed.is_file() {
        let file = DbdFile::inspect(&sys_speed).expect("inspect SysSpeed.dbd");
        assert!(!file.is_known_magic());
        assert!(file.is_zlib());
        let decoded = file.payload.decoded().expect("decoded zlib");
        assert!(!decoded.is_empty());
        let text = String::from_utf8_lossy(decoded);
        assert!(
            text.contains("Sysperformance"),
            "expected the inflated SysSpeed rule text"
        );
    }
}

#[test]
fn seeds_real_reference_resources_when_available() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let install = root.join("reference").join("asc");
    let database = install.join("Database");
    if !database.join("startupWhite.db").is_file() {
        return;
    }

    let sqlite_names = [
        "startupWhite.db",
        "startupBlack.db",
        "startupSignature.db",
        "StartupDRate.db",
    ];
    let before: Vec<(PathBuf, Vec<u8>)> = sqlite_names
        .iter()
        .map(|name| {
            let path = database.join(name);
            let bytes = std::fs::read(&path).expect("read reference sqlite");
            (path, bytes)
        })
        .collect();

    let temp = TempDir::new().expect("tempdir");
    let mut paths = test_paths(temp.path());
    paths.install_dir = install.clone();

    let db = Db::open_memory().expect("open db");
    let report = db.seed_from_resources(&paths).expect("seed reference");
    assert!(report.files >= 20, "files: {}", report.files);
    assert!(report.rows > 27_000, "rows: {}", report.rows);

    assert!(db
        .lookup_whitelist(
            WhitelistKind::StartupWhite,
            "B34A25A58098F4FEA717D9526C6735CD"
        )
        .expect("white lookup"));
    assert!(db
        .lookup_whitelist(
            WhitelistKind::StartupBlack,
            "272E048C7E4F88148747BD7B9430F49E"
        )
        .expect("black lookup"));
    assert!(db
        .lookup_whitelist(WhitelistKind::StartupSignature, "Qi Wang")
        .expect("signature lookup"));
    assert!(db
        .lookup_whitelist(WhitelistKind::StartupInfoBlack, "PCALUA.EXE")
        .expect("info black lookup"));
    assert!(db
        .lookup_whitelist(WhitelistKind::HomepageWhite, "IOBIT.COM")
        .expect("homepage lookup"));
    assert!(db
        .lookup_whitelist(WhitelistKind::HomepageWhiteExe, "ASC.EXE")
        .expect("homepage exe lookup"));
    assert!(db
        .lookup_whitelist(WhitelistKind::Ignore, "01NET.COM")
        .expect("ignore lookup"));

    assert!(db
        .startup_service_rating("Dnscache")
        .expect("service rating")
        .is_some());
    assert!(!db
        .default_program_patterns("win10_64_17763")
        .expect("default programs")
        .is_empty());
    assert!(
        db.count_whitelist_prefix("driver_feature", "win1064|")
            .expect("driver features")
            > 0
    );

    let rate = db
        .startup_rate("9d6891c04cc54cbcc2154d7aa5baa756")
        .expect("startup rate")
        .expect("rate row");
    assert_eq!(rate.rate, "0.13%");
    assert_eq!(rate.recommendation, 3);

    let record = db
        .startup_record_by_md5("b34a25a58098f4fea717d9526c6735cd")
        .expect("startup record")
        .expect("startup record exists");
    assert!(record.is_whitelisted());
    assert_eq!(record.name.as_deref(), Some("SmartDefragUpdate"));
    assert!(db.startup_cache_len().expect("cache length") > 18_000);

    for (path, expected) in before {
        let actual = std::fs::read(&path).expect("re-read reference sqlite");
        assert_eq!(
            actual,
            expected,
            "reference database {} was modified",
            path.display()
        );
    }
}

#[test]
fn fresh_v2_db_has_new_tables_and_wal_mode() {
    let temp = TempDir::new().expect("tempdir");
    let db_path = temp.path().join("asc.db");
    let db = Db::open_at(&db_path).expect("open v2 db");
    assert_eq!(SCHEMA_VERSION, 2);
    assert_eq!(db.schema_version().expect("version"), 2);
    assert_eq!(
        db.journal_mode()
            .expect("journal mode")
            .to_ascii_lowercase(),
        "wal"
    );

    for table in ["audit_log", "quarantine_records", "policy_runs"] {
        assert!(
            db.table_exists(table).expect("table exists"),
            "missing v2 table {table}"
        );
    }
}

#[test]
fn migrates_v1_database_to_v2_preserving_existing_data() {
    let temp = TempDir::new().expect("tempdir");
    let db_path = temp.path().join("legacy_v1.db");

    // Seed a genuine v1 schema database with existing rows.
    {
        let conn = Connection::open(&db_path).expect("create v1 sqlite");
        conn.execute_batch(
            "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE ignored_ids (id TEXT PRIMARY KEY, created_at TEXT NOT NULL);
             CREATE TABLE monitor_samples (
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
             INSERT INTO settings(key, value) VALUES('Edition', 'Pro');
             INSERT INTO ignored_ids(id, created_at) VALUES('item-v1', '2026-01-01T00:00:00.000Z');
             INSERT INTO monitor_samples(
                 sampled_at, cpu_percent, memory_percent, disk_percent,
                 net_rx_bytes, net_tx_bytes, health_level, payload_json
             ) VALUES('2026-01-01T00:00:00.000Z', 12.5, 45.0, 20.0, 100, 200, 91, '{}');
             PRAGMA user_version = 1;",
        )
        .expect("populate v1");
    }

    let db = Db::open_at(&db_path).expect("upgrade v1 -> v2");
    assert_eq!(db.schema_version().expect("version"), 2);
    assert_eq!(
        db.setting("Edition").expect("setting").as_deref(),
        Some("Pro")
    );
    assert!(db.is_ignored("item-v1").expect("v1 ignore preserved"));

    let history = db.monitor_history(10).expect("v1 monitor sample readable");
    assert_eq!(history.len(), 1);
    assert!((history[0].cpu_percent - 12.5).abs() < 0.001);
    assert_eq!(history[0].swap_percent, 0.0);
    assert_eq!(history[0].cpu_temp_c, None);
    assert_eq!(history[0].top_processes_json, "[]");

    // Second migration is idempotent.
    db.migrate().expect("idempotent re-migrate");
    assert_eq!(db.schema_version().expect("version"), 2);
}

#[test]
fn audit_quarantine_policy_and_extended_monitor_crud() {
    use crate::types::{AuditEntry, MonitorSnapshot, PolicyRunRecord, QuarantineRecord};

    let db = Db::open_memory().expect("open memory db");

    // Audit log CRUD + filtering
    let e1 = AuditEntry::new("cli", "clean_junk", "/tmp/cache", true, "dry_run_ok")
        .with_details_json(r#"{"files":3}"#);
    let mut e2 = AuditEntry::new("mcp", "terminate_process", "pid:4242", false, "allowed")
        .with_backup_id("bak-99")
        .with_details_json(r#"{"signal":"SIGTERM"}"#);
    e2.timestamp = e1.timestamp + ChronoDuration::seconds(5);

    let id1 = db.record_audit(&e1).expect("record audit 1");
    let id2 = db.record_audit(&e2).expect("record audit 2");
    assert!(id2 > id1);

    let all = db.audit_log(10).expect("list audit");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].actor, "mcp");
    assert_eq!(all[0].backup_id.as_deref(), Some("bak-99"));
    assert_eq!(all[1].actor, "cli");
    assert!(all[1].dry_run);

    let mcp_only = db.audit_log_by_actor("mcp", 10).expect("by actor");
    assert_eq!(mcp_only.len(), 1);
    assert_eq!(mcp_only[0].action, "terminate_process");

    let clean_only = db.audit_log_by_action("clean_junk", 10).expect("by action");
    assert_eq!(clean_only.len(), 1);
    assert_eq!(clean_only[0].target, "/tmp/cache");

    // Quarantine records CRUD
    let q = QuarantineRecord {
        id: "q-001".into(),
        created_at: chrono::DateTime::parse_from_rfc3339("2026-11-26T12:00:00.125Z")
            .unwrap()
            .with_timezone(&Utc),
        original_path: "/tmp/invoice.pdf.exe".into(),
        threat_name: "double_extension".into(),
        sha256: "deadbeef".into(),
        size: 4096,
        vault_file: "q-001.vault".into(),
        restored: false,
    };
    db.record_quarantine(&q).expect("record quarantine");
    assert_eq!(
        db.quarantine_record("q-001").expect("get").as_ref(),
        Some(&q)
    );
    assert_eq!(db.quarantine_records(false, 10).expect("active").len(), 1);
    assert!(db.mark_quarantine_restored("q-001").expect("mark restored"));
    assert!(db
        .quarantine_records(false, 10)
        .expect("active after restore")
        .is_empty());
    assert_eq!(db.quarantine_records(true, 10).expect("all").len(), 1);
    assert!(db.delete_quarantine_record("q-001").expect("delete"));
    assert!(db.quarantine_record("q-001").expect("gone").is_none());

    // Policy runs CRUD
    let started = Utc::now() - ChronoDuration::seconds(10);
    let run = PolicyRunRecord {
        id: 0,
        started_at: started,
        finished_at: Utc::now(),
        policy_name: "nightly-server-maintenance".into(),
        profile: "enterprise_server".into(),
        dry_run: true,
        status: "ok".into(),
        summary_json: r#"{"freed_bytes":1048576}"#.into(),
    };
    let run_id = db.record_policy_run(&run).expect("record policy run");
    assert!(run_id > 0);
    let runs = db
        .policy_runs_by_name("nightly-server-maintenance", 10)
        .expect("runs by name");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].profile, "enterprise_server");
    assert_eq!(db.policy_runs(10).expect("all runs").len(), 1);

    // Extended monitor_samples round-trip
    let snap = MonitorSnapshot {
        sampled_at: Utc::now(),
        cpu_percent: 33.5,
        memory_percent: 61.2,
        disk_percent: 40.0,
        net_rx_bytes: 5000,
        net_tx_bytes: 2500,
        health_level: 78,
        payload_json: "{}".into(),
        swap_percent: 12.5,
        load_1m: 1.45,
        cpu_temp_c: Some(54.0),
        disk_temp_c: Some(39.5),
        top_processes_json: r#"[{"pid":1,"name":"systemd"}]"#.into(),
    };
    db.record_monitor_sample(&snap).expect("record sample");
    let loaded = db.monitor_history(1).expect("read sample");
    assert_eq!(loaded.len(), 1);
    assert!((loaded[0].swap_percent - 12.5).abs() < 0.001);
    assert!((loaded[0].load_1m - 1.45).abs() < 0.001);
    assert_eq!(loaded[0].cpu_temp_c, Some(54.0));
    assert_eq!(loaded[0].disk_temp_c, Some(39.5));
    assert_eq!(
        loaded[0].top_processes_json,
        r#"[{"pid":1,"name":"systemd"}]"#
    );
}
