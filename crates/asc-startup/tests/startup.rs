use std::fs;
use std::path::{Path, PathBuf};

use asc_core::model::{FixAction, ScanModule};
use asc_core::{AppConfig, AppPaths, Edition, FixContext, ScanContext};
use asc_startup::{
    list_backups, parse_boot_log, parse_boot_report, parse_schtasks_output,
    publisher_from_filename, restore_from_backup, BootReport, StartupAction, StartupDatabase,
    StartupImpact, StartupItem, StartupKnownRules, StartupLocation, StartupManager,
    StartupRecommendation, StartupScanner, StartupSource,
};
use serde_json::json;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn test_paths(root: &Path) -> AppPaths {
    AppPaths {
        install_dir: root.join("install"),
        data_dir: root
            .join("appdata")
            .join("IObit")
            .join("Advanced SystemCare"),
        local_low_dir: root
            .join("locallow")
            .join("IObit")
            .join("Advanced SystemCare"),
        common_app_data: root.join("programdata"),
        program_files: root.join("program-files"),
        program_files_x86: root.join("program-files-x86"),
        windows_dir: root.join("windows"),
        temp_dir: root.join("temp"),
        user_profile: root.join("home"),
    }
}

fn scan_context(paths: &AppPaths) -> ScanContext {
    ScanContext::new(paths.clone(), AppConfig::default(), Edition::Free)
}

fn fix_context(paths: &AppPaths) -> FixContext {
    let mut ctx = FixContext::new(paths.clone(), AppConfig::default(), Edition::Free);
    ctx.backup_dir = paths.install_dir.join("Backup");
    ctx
}

fn write_json(path: &Path, value: serde_json::Value) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
}

fn read_enabled(path: &Path) -> bool {
    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    value["items"][0]["enabled"].as_bool().unwrap()
}

fn write_utf16(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(path, bytes).unwrap();
}

fn create_white_db(path: &Path, rows: &[(&str, &str, &str, &str, i64)]) {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE whiteList (MD5 TEXT NOT NULL PRIMARY KEY UNIQUE, \
             StartupName TEXT NOT NULL, FileName TEXT NOT NULL, MFName TEXT, Type INTEGER NOT NULL);\
             CREATE TABLE signatureList (signature TEXT);",
        )
        .unwrap();
    for (md5, name, file, publisher, kind) in rows {
        connection
            .execute(
                "INSERT INTO whiteList (MD5, StartupName, FileName, MFName, Type) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![md5, name, file, publisher, kind],
            )
            .unwrap();
    }
}

fn create_black_db(path: &Path, rows: &[(&str, &str, &str, &str, i64)]) {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE blackList (MD5 TEXT PRIMARY KEY, StartupName TEXT, \
             FileName TEXT, MFName TEXT, Type INTEGER);",
        )
        .unwrap();
    for (md5, name, file, publisher, kind) in rows {
        connection
            .execute(
                "INSERT INTO blackList (MD5, StartupName, FileName, MFName, Type) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![md5, name, file, publisher, kind],
            )
            .unwrap();
    }
}

fn create_signature_db(path: &Path, signatures: &[&str]) {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .execute_batch("CREATE TABLE signatureList (signature TEXT);")
        .unwrap();
    for signature in signatures {
        connection
            .execute(
                "INSERT INTO signatureList (signature) VALUES (?1)",
                rusqlite::params![signature],
            )
            .unwrap();
    }
}

fn item(name: &str, command: &str, location: StartupLocation) -> StartupItem {
    let mut item = StartupItem::new(name, command, location);
    item.file_exists = true;
    item
}

// ---------------------------------------------------------------------------
// Enumeration
// ---------------------------------------------------------------------------

#[test]
fn simulation_enumeration_dedups_and_resolves_arguments() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let simulation = temp.path().join("startup.json");
    write_json(
        &simulation,
        json!({
            "items": [
                {
                    "name": "AppOne",
                    "command": "C:\\Apps\\appone.exe --minimized",
                    "location": "HkcuRun",
                    "file_exists": true
                },
                {
                    "name": "AppOne",
                    "command": "C:\\Apps\\appone.exe --minimized",
                    "location": "HklmRun",
                    "enabled": false,
                    "file_exists": true
                },
                {
                    "name": "TaskA",
                    "command": "C:\\Apps\\task.exe /run",
                    "location": "scheduled_task",
                    "file_exists": true
                }
            ]
        }),
    );

    let scanner = StartupScanner::with_simulation(&simulation);
    let items = scanner.enumerate(&scan_context(&paths)).unwrap();
    assert_eq!(items.len(), 2);
    let app = items.iter().find(|entry| entry.name == "AppOne").unwrap();
    assert_eq!(app.location, StartupLocation::HkcuRun);
    assert!(app.enabled);
    assert_eq!(app.args, vec!["--minimized"]);
    assert_eq!(app.source, StartupSource::Registry);
    assert!(app.file_exists);
    assert!(!app.id.is_empty());
}

#[test]
fn missing_simulation_is_an_empty_scan() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let scanner = StartupScanner::with_simulation(temp.path().join("absent.json"));
    let result = scanner.scan(&scan_context(&paths)).unwrap();
    assert_eq!(result.module, asc_core::ModuleId::StartupOptimize);
    assert_eq!(result.problems, 0);
    assert!(result.error.is_none());
}

#[test]
fn dedup_keeps_distinct_scheduled_tasks() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let simulation = temp.path().join("startup.json");
    write_json(
        &simulation,
        json!({
            "items": [
                {"name": "\\TaskA", "command": "C:\\Apps\\shared.exe", "location": "scheduled_task", "file_exists": true},
                {"name": "\\TaskB", "command": "C:\\Apps\\shared.exe", "location": "scheduled_task", "file_exists": true}
            ]
        }),
    );
    let scanner = StartupScanner::with_simulation(&simulation);
    let items = scanner.enumerate(&scan_context(&paths)).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items
            .iter()
            .filter(|entry| entry.location == StartupLocation::ScheduledTask)
            .count(),
        2
    );
}

#[test]
fn dedup_keeps_the_same_executable_with_different_arguments() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let simulation = temp.path().join("startup.json");
    write_json(
        &simulation,
        json!({
            "items": [
                {"name": "AppMin", "command": "C:\\Apps\\app.exe --minimized", "location": "hkcu_run", "file_exists": true},
                {"name": "AppTray", "command": "C:\\Apps\\app.exe --tray", "location": "hkcu_run", "file_exists": true}
            ]
        }),
    );
    let scanner = StartupScanner::with_simulation(&simulation);
    assert_eq!(scanner.enumerate(&scan_context(&paths)).unwrap().len(), 2);
}

#[test]
fn environment_variables_and_file_existence_are_resolved() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    fs::create_dir_all(&paths.temp_dir).unwrap();
    let exe = paths.temp_dir.join("sample.exe");
    fs::write(&exe, b"fixture").unwrap();

    let mut entry = StartupItem::new(
        "Sample",
        "%TEMP%/sample.exe --background",
        StartupLocation::HkcuRun,
    );
    assert_eq!(entry.args, vec!["--background"]);
    entry.resolve(&paths);
    assert_eq!(PathBuf::from(&entry.command), exe);
    assert!(entry.file_exists);
    assert!(!entry.signed);
}

#[test]
fn publishers_come_from_the_executable_name_and_install_path() {
    assert_eq!(
        publisher_from_filename(r"C:\Program Files (x86)\IObit\Advanced SystemCare\ASCTray.exe"),
        "IObit"
    );
    assert_eq!(
        publisher_from_filename(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        "Google LLC"
    );
    assert_eq!(publisher_from_filename(r"C:\Apps\unknown.exe"), "Unknown");

    let mut item = StartupItem::new("tray", "ASCTray.exe", StartupLocation::HkcuRun);
    item.resolve(&test_paths(Path::new("/nonexistent-asc-root")));
    assert_eq!(item.publisher, "IObit");
    assert!(item.signed);
}

// ---------------------------------------------------------------------------
// Recommendation engine
// ---------------------------------------------------------------------------

#[test]
fn recommendations_use_black_white_and_signature_databases() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let dir = paths.database_dir();
    fs::create_dir_all(&dir).unwrap();
    create_black_db(
        &dir.join("startupBlack.db"),
        &[("00", "BadApp", "bad.exe", "Evil Corp", 1)],
    );
    create_white_db(
        &dir.join("startupWhite.db"),
        &[("11", "GoodApp", "good.exe", "Acme Software", 1)],
    );
    create_signature_db(&dir.join("startupSignature.db"), &["Acme Software"]);

    let database = StartupDatabase::load(&dir);
    assert!(!database.is_empty());

    let mut bad = item("BadApp", "/opt/bad.exe", StartupLocation::HkcuRun);
    bad.publisher = "Evil Corp".into();
    bad.signed = true;
    assert_eq!(database.recommend(&bad), StartupRecommendation::Blacklisted);

    let mut good = item("GoodApp", "/opt/good.exe", StartupLocation::HkcuRun);
    good.publisher = "Acme Software".into();
    good.signed = true;
    assert_eq!(database.recommend(&good), StartupRecommendation::Safe);

    let mut signed = item("OtherApp", "/opt/other.exe", StartupLocation::HklmRun);
    signed.publisher = "Acme Software".into();
    signed.signed = true;
    assert_eq!(database.recommend(&signed), StartupRecommendation::Safe);
}

#[test]
fn blacklist_matches_a_file_md5() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let dir = paths.database_dir();
    fs::create_dir_all(&dir).unwrap();
    let exe = temp.path().join("hash-app.exe");
    let bytes = b"asc-startup md5 fixture";
    fs::write(&exe, bytes).unwrap();
    let digest = format!("{:x}", md5::compute(bytes));
    create_black_db(&dir.join("startupBlack.db"), &[(&digest, "", "", "", 1)]);

    let database = StartupDatabase::load(&dir);
    let mut entry = item("HashApp", &exe.to_string_lossy(), StartupLocation::HkcuRun);
    entry.file_exists = true;
    assert_eq!(
        database.recommend(&entry),
        StartupRecommendation::Blacklisted
    );
}

#[test]
fn missing_databases_are_tolerated() {
    let temp = tempfile::tempdir().unwrap();
    let database = StartupDatabase::load(temp.path().join("no-database-here"));
    assert!(database.is_empty());
    assert!(database.loaded_sources().is_empty());

    let mut unknown = item(
        "UnknownApp",
        "/opt/mystery/app.exe",
        StartupLocation::HkcuRun,
    );
    unknown.publisher = "Mystery Labs".into();
    unknown.signed = true;
    assert_eq!(database.recommend(&unknown), StartupRecommendation::Unknown);

    let mut broken = item("Broken", "/opt/missing/app.exe", StartupLocation::HkcuRun);
    broken.file_exists = false;
    assert_eq!(database.recommend(&broken), StartupRecommendation::Risky);
}

#[test]
fn utf16_info_blacklist_is_read() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let dir = paths.database_dir();
    fs::create_dir_all(&dir).unwrap();
    write_utf16(
        &dir.join("StartupInfoBlack.db"),
        "pcalua.exe_Microsoft Corporation_3\r\n",
    );

    let database = StartupDatabase::load(&dir);
    assert!(database
        .loaded_sources()
        .iter()
        .any(|name| name == "StartupInfoBlack.db"));

    let mut entry = item("pcalua", "/usr/bin/pcalua.exe", StartupLocation::HkcuRun);
    entry.publisher = "Microsoft Corporation".into();
    entry.signed = true;
    assert_eq!(
        database.recommend(&entry),
        StartupRecommendation::Blacklisted
    );
    assert!(database.assess(&entry).reason.contains("StartupInfoBlack"));
}

fn known_rules(paths: &AppPaths) -> StartupKnownRules {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("resources")
        .join("rules");
    StartupKnownRules::load_from_dir(&dir)
        .expect("startup_known.json")
        .with_paths(paths)
}

#[test]
fn startup_known_pack_marks_a_known_microsoft_process_safe() {
    let temp = tempfile::tempdir().unwrap();
    let mut paths = test_paths(temp.path());
    paths.windows_dir = PathBuf::from("/opt/asc-windows");
    let explorer = paths.windows_dir.join("explorer.exe");

    let rules = known_rules(&paths);
    assert_eq!(rules.publisher_count(), 7);
    assert_eq!(rules.process_count(), 26);
    assert_eq!(rules.indicator_count(), 10);

    let database = StartupDatabase::load(temp.path().join("no-databases")).with_known_rules(rules);
    let mut entry = item(
        "explorer.exe",
        explorer.to_string_lossy().as_ref(),
        StartupLocation::HkcuRun,
    );
    entry.publisher = "Microsoft Corporation".into();
    entry.signed = true;

    let assessment = database.assess(&entry);
    assert_eq!(assessment.recommendation, StartupRecommendation::Safe);
    assert!(assessment.reason.contains("known process explorer.exe"));
}

#[test]
fn startup_known_pack_flags_temp_paths_and_encoded_powershell() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let database = StartupDatabase::load(temp.path().join("no-databases"))
        .with_known_rules(known_rules(&paths));

    let mut dropped = item("Dropped", "/tmp/dropper.exe", StartupLocation::HkcuRun);
    dropped.file_exists = true;
    assert_eq!(database.recommend(&dropped), StartupRecommendation::Risky);
    assert!(database.assess(&dropped).reason.contains("temp_path"));

    let mut powershell = item(
        "PowerShell payload",
        "/usr/bin/powershell",
        StartupLocation::HkcuRun,
    );
    powershell.args = vec![
        "-NoProfile".into(),
        "-EncodedCommand".into(),
        "SQBFAFgA".into(),
    ];
    powershell.file_exists = true;
    assert_eq!(
        database.recommend(&powershell),
        StartupRecommendation::Risky
    );
    assert!(database
        .assess(&powershell)
        .reason
        .contains("encoded_powershell"));
}

#[test]
fn missing_startup_pack_falls_back_to_builtin_recommendations() {
    let temp = tempfile::tempdir().unwrap();
    let database = StartupDatabase::load(temp.path().join("no-databases"));
    assert!(database.known_rules().is_empty());

    let mut microsoft = item(
        "Microsoft component",
        "/usr/bin/microsoft-component.exe",
        StartupLocation::HkcuRun,
    );
    microsoft.publisher = "Microsoft Corporation".into();
    microsoft.signed = true;
    microsoft.file_exists = true;
    assert_eq!(database.recommend(&microsoft), StartupRecommendation::Safe);

    let mut temp_dropper = item("Dropped", "/tmp/dropper.exe", StartupLocation::HkcuRun);
    temp_dropper.file_exists = true;
    assert_eq!(
        database.recommend(&temp_dropper),
        StartupRecommendation::Risky
    );

    let mut powershell = item(
        "Encoded",
        "/usr/bin/powershell -NoProfile -EncodedCommand SQBFAFgA",
        StartupLocation::HkcuRun,
    );
    powershell.file_exists = true;
    assert_eq!(
        database.recommend(&powershell),
        StartupRecommendation::Risky
    );
}

#[test]
fn service_baseline_detects_services_that_should_be_disabled() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let dir = paths.database_dir();
    fs::create_dir_all(&dir).unwrap();
    write_utf16(
        &dir.join("startupService.db"),
        "[Win10]\r\nFooSvc=4\r\nBarSvc=2\r\n[ServicesWin7]\r\nOldSvc=4\r\n",
    );

    let database = StartupDatabase::load(&dir);
    assert_eq!(database.expected_service_start("FooSvc"), Some(4));
    assert_eq!(database.expected_service_start("OldSvc"), Some(4));

    let mut risky = item("FooSvc", "/usr/bin/foo", StartupLocation::AutoService);
    risky.publisher = "Unknown".into();
    risky.enabled = true;
    assert_eq!(database.recommend(&risky), StartupRecommendation::Risky);

    let mut safe = item("BarSvc", "/usr/bin/bar", StartupLocation::AutoService);
    safe.publisher = "Unknown".into();
    safe.enabled = true;
    assert_eq!(database.recommend(&safe), StartupRecommendation::Safe);
}

// ---------------------------------------------------------------------------
// Enable / disable
// ---------------------------------------------------------------------------

fn roundtrip_fixture(temp: &Path) -> (AppPaths, PathBuf) {
    let paths = test_paths(temp);
    let simulation = temp.join("startup.json");
    write_json(
        &simulation,
        json!({
            "items": [{
                "name": "RoundTrip",
                "command": "/usr/local/bin/roundtrip",
                "location": "hkcu_run",
                "enabled": true,
                "file_exists": true,
                "publisher": "Acme",
                "signed": true
            }]
        }),
    );
    (paths, simulation)
}

#[test]
fn disable_and_enable_round_trip_with_backups() {
    let temp = tempfile::tempdir().unwrap();
    let (paths, simulation) = roundtrip_fixture(temp.path());
    let scanner = StartupScanner::with_simulation(&simulation);
    let manager = StartupManager::with_simulation(&simulation);
    let ctx = fix_context(&paths);

    let enabled_item = scanner
        .enumerate(&scan_context(&paths))
        .unwrap()
        .pop()
        .unwrap();
    assert!(enabled_item.enabled);

    let disabled = manager.disable(&enabled_item, &ctx).unwrap();
    assert!(disabled.changed);
    assert!(!disabled.dry_run);
    assert_eq!(disabled.action, StartupAction::Disable);
    assert!(disabled.backup_id.is_some());
    assert!(!read_enabled(&simulation));

    let disabled_item = scanner
        .enumerate(&scan_context(&paths))
        .unwrap()
        .pop()
        .unwrap();
    assert!(!disabled_item.enabled);

    let enabled = manager.enable(&disabled_item, &ctx).unwrap();
    assert!(enabled.changed);
    assert!(read_enabled(&simulation));
    assert_eq!(list_backups(&ctx.backup_dir).unwrap().len(), 2);
}

#[test]
fn disable_then_enable_with_the_same_item_handle() {
    let temp = tempfile::tempdir().unwrap();
    let (paths, simulation) = roundtrip_fixture(temp.path());
    let scanner = StartupScanner::with_simulation(&simulation);
    let manager = StartupManager::with_simulation(&simulation);
    let ctx = fix_context(&paths);
    let entry = scanner
        .enumerate(&scan_context(&paths))
        .unwrap()
        .pop()
        .unwrap();

    assert!(manager.disable(&entry, &ctx).unwrap().changed);
    assert!(!read_enabled(&simulation));
    // The in-memory item still says enabled=true, but the manager re-reads the
    // simulation and restores the value.
    assert!(manager.enable(&entry, &ctx).unwrap().changed);
    assert!(read_enabled(&simulation));
}

#[test]
fn dry_run_never_mutates_and_backup_flag_is_honoured() {
    let temp = tempfile::tempdir().unwrap();
    let (paths, simulation) = roundtrip_fixture(temp.path());
    let scanner = StartupScanner::with_simulation(&simulation);
    let manager = StartupManager::with_simulation(&simulation);
    let original = fs::read_to_string(&simulation).unwrap();
    let enabled_item = scanner
        .enumerate(&scan_context(&paths))
        .unwrap()
        .pop()
        .unwrap();

    let mut ctx = fix_context(&paths);
    ctx.dry_run = true;
    let change = manager.disable(&enabled_item, &ctx).unwrap();
    assert!(change.changed);
    assert!(change.dry_run);
    assert!(change.backup_id.is_none());
    assert_eq!(fs::read_to_string(&simulation).unwrap(), original);
    assert!(!ctx.backup_dir.exists());

    let mut no_backup = fix_context(&paths);
    no_backup.backup = false;
    let change = manager.disable(&enabled_item, &no_backup).unwrap();
    assert!(change.changed);
    assert!(change.backup_id.is_none());
    assert!(!read_enabled(&simulation));
    assert!(!no_backup.backup_dir.exists());
}

#[test]
fn disabling_a_missing_simulation_file_reports_not_found() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let manager = StartupManager::with_simulation(temp.path().join("missing.json"));
    let entry = item("Gone", "/usr/bin/gone", StartupLocation::HkcuRun);
    let error = manager.disable(&entry, &fix_context(&paths)).unwrap_err();
    assert!(error.to_string().contains("missing.json"));
}

#[test]
fn backup_manifest_records_the_previous_state_and_restores() {
    let temp = tempfile::tempdir().unwrap();
    let (paths, simulation) = roundtrip_fixture(temp.path());
    let scanner = StartupScanner::with_simulation(&simulation);
    let manager = StartupManager::with_simulation(&simulation);
    let ctx = fix_context(&paths);
    let entry = scanner
        .enumerate(&scan_context(&paths))
        .unwrap()
        .pop()
        .unwrap();

    let change = manager.disable(&entry, &ctx).unwrap();
    let backups = list_backups(&ctx.backup_dir).unwrap();
    assert_eq!(backups.len(), 1);
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&backups[0]).unwrap()).unwrap();
    assert_eq!(manifest["action"], "disable");
    assert_eq!(manifest["previous_enabled"], true);
    assert_eq!(manifest["item"]["name"], "RoundTrip");
    assert!(!read_enabled(&simulation));

    let restored = restore_from_backup(&backups[0], &ctx).unwrap();
    assert!(restored.changed);
    assert!(read_enabled(&simulation));
    assert_eq!(
        change.backup_id.as_deref(),
        Some(backups[0].file_stem().unwrap().to_str().unwrap())
    );
}

// ---------------------------------------------------------------------------
// Scanner <-> fixer bridge
// ---------------------------------------------------------------------------

#[test]
fn scan_produces_problem_items_and_fix_disables_selected_entries() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let simulation = temp.path().join("startup.json");
    write_json(
        &simulation,
        json!({
            "items": [
                {"name": "Active", "command": "/usr/bin/active", "location": "hkcu_run", "enabled": true, "file_exists": true},
                {"name": "AlreadyOff", "command": "/usr/bin/off", "location": "hkcu_run", "enabled": false, "file_exists": true}
            ]
        }),
    );
    let scanner = StartupScanner::with_simulation(&simulation);
    let scan = scanner.scan(&scan_context(&paths)).unwrap();
    assert_eq!(scan.problems, 2);

    let active = scan
        .items
        .iter()
        .find(|entry| entry.title == "Active")
        .unwrap();
    assert_eq!(active.action, FixAction::DisableStartupItem);
    assert!(active.fixable);
    assert!(matches!(
        active.metadata["startup.recommendation"].as_str(),
        "safe" | "unknown" | "risky" | "blacklisted"
    ));
    let reconstructed = StartupItem::from_problem(active).unwrap();
    assert_eq!(reconstructed.location, StartupLocation::HkcuRun);

    let already_off = scan
        .items
        .iter()
        .find(|entry| entry.title == "AlreadyOff")
        .unwrap();
    assert_eq!(already_off.action, FixAction::EnableStartupItem);
    assert!(!already_off.fixable);

    let mut ctx = fix_context(&paths);
    ctx.selected = Some(vec![active.id.clone()]);
    let result = scanner.fix(&scan.items, &ctx).unwrap();
    assert_eq!(result.fixed, 1);
    assert_eq!(result.failed, 0);
    assert!(result.backup_id.is_some());

    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&simulation).unwrap()).unwrap();
    assert_eq!(value["items"][0]["enabled"], false);
    assert_eq!(value["items"][1]["enabled"], false);
}

#[test]
fn fixing_all_items_never_reenables_disabled_startup_entries() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let simulation = temp.path().join("startup.json");
    write_json(
        &simulation,
        json!({
            "items": [
                {"name": "Active", "command": "/usr/bin/active", "location": "hkcu_run", "enabled": true, "file_exists": true},
                {"name": "Off", "command": "/usr/bin/off", "location": "hkcu_run", "enabled": false, "file_exists": true}
            ]
        }),
    );
    let scanner = StartupScanner::with_simulation(&simulation);
    let scan = scanner.scan(&scan_context(&paths)).unwrap();
    let result = scanner.fix(&scan.items, &fix_context(&paths)).unwrap();
    assert_eq!(result.fixed, 1);
    assert_eq!(result.failed, 0);

    let value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&simulation).unwrap()).unwrap();
    assert_eq!(value["items"][0]["enabled"], false);
    assert_eq!(value["items"][1]["enabled"], false);
}

#[test]
fn ignored_startup_items_are_not_reported() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let simulation = temp.path().join("startup.json");
    write_json(
        &simulation,
        json!({
            "items": [
                {"name": "Keep", "command": "/usr/bin/keep", "location": "hkcu_run", "file_exists": true}
            ]
        }),
    );
    let scanner = StartupScanner::with_simulation(&simulation);
    let mut ctx = scan_context(&paths);
    let enumerated = scanner.enumerate(&ctx).unwrap();
    ctx.config.ignored_ids = vec![enumerated[0].id.clone()];
    let result = scanner.scan(&ctx).unwrap();
    assert_eq!(result.problems, 0);
}

// ---------------------------------------------------------------------------
// Scheduled-task CSV
// ---------------------------------------------------------------------------

#[test]
fn scheduled_task_csv_is_parsed_and_disabled_state_is_kept() {
    let temp = tempfile::tempdir().unwrap();
    let paths = test_paths(temp.path());
    let csv = concat!(
        "\"HostName\",\"TaskName\",\"Status\",\"Scheduled Task State\",\"Task To Run\",\"Author\"\r\n",
        "\"PC\",\"\\AcmeUpdate\",\"Ready\",\"Enabled\",\"\"\"C:\\Program Files\\Acme\\update.exe\"\" /quiet\",\"Acme\"\r\n",
        "\"PC\",\"\\AcmeOld\",\"Disabled\",\"Disabled\",\"C:\\Program Files\\Acme\\old.exe\",\"Acme\"\r\n",
    );
    let tasks = parse_schtasks_output(csv, &paths);
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].name, "\\AcmeUpdate");
    assert!(tasks[0].enabled);
    assert_eq!(tasks[0].args, vec!["/quiet"]);
    assert_eq!(tasks[1].name, "\\AcmeOld");
    assert!(!tasks[1].enabled);
}

// ---------------------------------------------------------------------------
// Boot report
// ---------------------------------------------------------------------------

#[test]
fn boot_report_parses_multiple_sessions() {
    let log = "2026-01-01 10:00:00.000  TMainCtl.GetAllData 1\n\
               2026-01-01 10:00:00.100  TMainCtl.GetStartupData 1\n\
               2026-01-01 10:00:00.200  TMainCtl.GetStartupData 2\n\
               2026-01-01 10:00:01.000  TMainCtl.GetAllData 8\n\
               2026-01-02 11:00:00.000  TMainCtl.GetAllData 1\n\
               2026-01-02 11:00:00.100  TMainCtl.GetStartupData 1\n\
               2026-01-02 11:00:02.000  TMainCtl.GetAllData 8\n";
    let samples = parse_boot_report(log);
    assert_eq!(samples.len(), 2);
    assert_eq!(samples[0].boot_ms, 1000);
    assert_eq!(samples[0].startup_count, 2);
    assert_eq!(samples[1].boot_ms, 2000);
    assert_eq!(samples[1].startup_count, 1);
    assert_eq!(
        samples[1].timestamp.format("%Y-%m-%d %H:%M:%S").to_string(),
        "2026-01-02 11:00:00"
    );
}

#[test]
fn boot_report_reads_utf16_files_and_total_time() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("smBootTime.log");
    write_utf16(
        &path,
        "2026-01-01 10:00:00.000  TMainCtl.GetAllData 1\r\n\
         2026-01-01 10:00:00.100  TMainCtl.GetStartupData 1\r\n\
         2026-01-01 10:00:06.000  TManagerData totalTime: 39733\r\n\
         2026-01-01 10:00:06.500  TMainCtl.GetAllData 8\r\n",
    );
    let samples = parse_boot_log(&path).unwrap();
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].boot_ms, 39_733);
    assert_eq!(samples[0].startup_count, 1);
}

// ---------------------------------------------------------------------------
// Serialisation
// ---------------------------------------------------------------------------

#[test]
fn startup_items_serialise_with_stable_enum_keys() {
    let mut entry = StartupItem::new(
        "Serialised",
        "C:\\Apps\\serialised.exe --one",
        StartupLocation::HklmRunOnce,
    )
    .with_publisher("Acme")
    .with_impact(StartupImpact::High);
    entry.resolve(&test_paths(Path::new("/nonexistent-asc-root")));

    let value = serde_json::to_value(&entry).unwrap();
    assert_eq!(value["location"], "hklm_run_once");
    assert_eq!(value["impact"], "high");
    assert_eq!(value["source"], "registry");
    assert_eq!(value["args"], json!(["--one"]));

    let parsed: StartupItem = serde_json::from_value(value).unwrap();
    assert_eq!(parsed.name, entry.name);
    assert_eq!(parsed.location, StartupLocation::HklmRunOnce);
    assert_eq!(parsed.impact, StartupImpact::High);
    assert_eq!(parsed.source, StartupSource::Registry);
}

#[test]
fn boot_report_average_and_latest_helpers() {
    let log = "2026-01-01 10:00:00.000  TMainCtl.GetAllData 1\n\
               2026-01-01 10:00:01.000  TMainCtl.GetAllData 8\n\
               2026-01-02 10:00:00.000  TMainCtl.GetAllData 1\n\
               2026-01-02 10:00:03.000  TMainCtl.GetAllData 8\n";
    let report = BootReport::parse(log);
    assert_eq!(report.average_ms(), Some(2000));
    assert_eq!(report.latest().unwrap().boot_ms, 3000);
}
