mod common;

use std::fs;
use std::path::{Path, PathBuf};

use asc_core::model::{FixAction, ProblemItem, ScanModule};
use asc_core::{Edition, FixContext, ScanContext};
use asc_privacy::{BrowserKind, PrivacyCleaner, PrivacyOptions, PrivacyScanner, SqliteCleanSpec};

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn create_sqlite(path: &Path, sql: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let connection = rusqlite::Connection::open(path).unwrap();
    connection.execute_batch(sql).unwrap();
}

fn query_i64(path: &Path, sql: &str) -> i64 {
    let connection = rusqlite::Connection::open(path).expect("open fixture sqlite database");
    connection
        .query_row(sql, [], |row| row.get(0))
        .expect("scalar query")
}

fn query_i64_list(path: &Path, sql: &str) -> Vec<i64> {
    let connection = rusqlite::Connection::open(path).expect("open fixture sqlite database");
    let mut statement = connection.prepare(sql).expect("prepare query");
    statement
        .query_map([], |row| row.get(0))
        .expect("run query")
        .collect::<Result<Vec<i64>, _>>()
        .expect("collect query")
}

fn trace_item<'a>(items: &'a [ProblemItem], browser: &str, kind: &str) -> &'a ProblemItem {
    items
        .iter()
        .find(|item| {
            item.metadata.get("browser").map(String::as_str) == Some(browser)
                && item.metadata.get("trace_kind").map(String::as_str) == Some(kind)
        })
        .unwrap_or_else(|| panic!("no {kind} trace for {browser}"))
}

fn assert_history_spec(item: &ProblemItem) {
    assert!(
        matches!(item.action, FixAction::Custom { ref handler } if handler == "privacy.sqlite_delete"),
        "history item should use targeted SQLite deletion: {:?}",
        item.action
    );
    let spec: SqliteCleanSpec =
        serde_json::from_str(item.metadata.get("sqlite_spec").expect("sqlite spec"))
            .expect("parse sqlite spec");
    assert!(!spec.deletes.is_empty());
}

/// Build a Chrome and a Firefox profile with deterministic rows. The test owns
/// these files, so it can assert exact row counts without depending on mutable
/// fixture state.
fn build_profiles(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let chrome_profile = root.join("AppData/Local/Google/Chrome/User Data/Default");
    fs::create_dir_all(&chrome_profile).unwrap();
    let chrome_history = chrome_profile.join("History");
    create_sqlite(
        &chrome_history,
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);
         CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER);
         CREATE TABLE keyword_search_terms (
             keyword_id INTEGER, url_id INTEGER, term TEXT, normalized_term TEXT);
         INSERT INTO urls (id, url) VALUES
             (1, 'https://one.example.invalid/'),
             (2, 'https://two.example.invalid/');
         INSERT INTO visits (id, url) VALUES (1, 1), (2, 2);
         INSERT INTO keyword_search_terms VALUES (1, 1, 'fixture', 'fixture');",
    );
    let chrome_cookies = chrome_profile.join("Cookies");
    create_sqlite(
        &chrome_cookies,
        "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT);
         INSERT INTO cookies VALUES
             ('.example.invalid', 'session', 'one'),
             ('.example.invalid', 'theme', 'dark');",
    );
    write_file(&chrome_profile.join("Bookmarks"), b"{\"roots\":{}}\n");
    write_file(&chrome_profile.join("Preferences"), b"{\"profile\":{}}\n");
    write_file(
        &chrome_profile.join("Cache/Cache_Data/data_0"),
        b"chrome cache",
    );
    write_file(
        &chrome_profile.join("Local Storage/leveldb/000003.log"),
        b"site data",
    );

    let firefox_base = root.join("AppData/Roaming/Mozilla/Firefox");
    let firefox_profile = firefox_base.join("Profiles/test.default");
    fs::create_dir_all(&firefox_profile).unwrap();
    write_file(
        &firefox_base.join("profiles.ini"),
        b"[Profile0]\nName=test.default\nIsRelative=1\nPath=Profiles/test.default\nDefault=1\n",
    );
    let firefox_places = firefox_profile.join("places.sqlite");
    create_sqlite(
        &firefox_places,
        "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT);
         CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER);
         CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER);
         INSERT INTO moz_places (id, url) VALUES
             (1, 'https://bookmark-one.example.invalid/'),
             (2, 'https://bookmark-two.example.invalid/'),
             (3, 'https://history-only.example.invalid/');
         INSERT INTO moz_historyvisits (id, place_id) VALUES (1, 1), (2, 2), (3, 3);
         INSERT INTO moz_bookmarks (id, type, fk) VALUES
             (1, 2, NULL),
             (2, 2, NULL),
             (3, 1, 1),
             (4, 1, 2);",
    );
    write_file(&firefox_profile.join("prefs.js"), b"// Firefox prefs\n");
    write_file(
        &firefox_profile.join("cache2/entries/ABCD1234"),
        b"firefox cache",
    );

    (
        chrome_profile,
        chrome_history,
        firefox_profile,
        firefox_places,
    )
}

#[test]
fn chrome_and_firefox_profiles_are_detected_and_history_is_cleaned_row_wise() {
    let fixture = common::Fixture::new();
    let simulated_root = fixture.temp.path().join("privacy-sim");
    let (chrome_profile, chrome_history_path, firefox_profile, firefox_places) =
        build_profiles(&simulated_root);
    let chrome_cookies = chrome_profile.join("Cookies");

    let options = PrivacyOptions {
        simulated_root: Some(simulated_root),
        scan_real_browsers: false,
        include_windows_traces: true,
        include_bookmarks: false,
        include_passwords: true,
        max_profiles: 64,
    };
    let scanner = PrivacyScanner::with_options(options);
    let ctx = ScanContext::new(fixture.paths.clone(), fixture.config(), Edition::Free);

    // Profile detection from the synthetic Chrome/Firefox trees.
    let profiles = scanner.detect_profiles(&ctx);
    let kinds: Vec<BrowserKind> = profiles.iter().map(|profile| profile.browser).collect();
    assert!(kinds.contains(&BrowserKind::Chrome), "profiles: {kinds:?}");
    assert!(kinds.contains(&BrowserKind::Firefox), "profiles: {kinds:?}");
    let chrome_profile_detected = profiles
        .iter()
        .find(|profile| profile.browser == BrowserKind::Chrome)
        .unwrap();
    assert_eq!(chrome_profile_detected.profile_name, "Default");
    assert_eq!(chrome_profile_detected.profile_path, chrome_profile);
    let firefox_profile_detected = profiles
        .iter()
        .find(|profile| profile.browser == BrowserKind::Firefox)
        .unwrap();
    assert_eq!(firefox_profile_detected.profile_name, "test.default");
    assert_eq!(firefox_profile_detected.profile_path, firefox_profile);

    let scan = scanner.scan(&ctx).expect("privacy scan");
    assert_eq!(
        scan.problems,
        scan.items
            .iter()
            .map(|item| item.weight.max(1))
            .sum::<u64>()
    );
    assert!(scan.bytes > 0);

    let chrome_history = trace_item(&scan.items, "Google Chrome", "history");
    let firefox_history = trace_item(&scan.items, "Mozilla Firefox", "history");
    assert_history_spec(chrome_history);
    assert_history_spec(firefox_history);
    assert_eq!(
        chrome_history.path.as_deref(),
        Some(chrome_history_path.as_path())
    );
    assert_eq!(
        firefox_history.path.as_deref(),
        Some(firefox_places.as_path())
    );

    // Baseline rows created by build_profiles().
    assert_eq!(
        query_i64(&chrome_history_path, "SELECT COUNT(*) FROM urls"),
        2
    );
    assert_eq!(
        query_i64(&chrome_history_path, "SELECT COUNT(*) FROM visits"),
        2
    );
    assert_eq!(
        query_i64(&chrome_cookies, "SELECT COUNT(*) FROM cookies"),
        2
    );
    assert_eq!(
        query_i64(&firefox_places, "SELECT COUNT(*) FROM moz_bookmarks"),
        4
    );
    assert_eq!(
        query_i64(&firefox_places, "SELECT COUNT(*) FROM moz_historyvisits"),
        3
    );

    let selected = vec![chrome_history.id.clone(), firefox_history.id.clone()];
    let selected_traces = chrome_history.weight.max(1) + firefox_history.weight.max(1);

    // Dry run: no rows, files or backups change.
    let mut dry_ctx = FixContext::new(fixture.paths.clone(), fixture.config(), Edition::Free);
    dry_ctx.dry_run = true;
    dry_ctx.backup = true;
    dry_ctx.selected = Some(selected.clone());
    let dry = PrivacyCleaner::clean(&scan.items, &dry_ctx).expect("dry-run privacy clean");
    assert_eq!(dry.fixed, selected_traces, "{:?}", dry.errors);
    assert_eq!(dry.failed, 0, "{:?}", dry.errors);
    assert!(dry.backup_id.is_none());
    assert_eq!(
        query_i64(&chrome_history_path, "SELECT COUNT(*) FROM urls"),
        2
    );
    assert_eq!(
        query_i64(&firefox_places, "SELECT COUNT(*) FROM moz_historyvisits"),
        3
    );

    // Real targeted clean: History files stay, history rows disappear and
    // bookmarks (plus cookies, which were not selected) survive.
    let mut clean_ctx = FixContext::new(fixture.paths.clone(), fixture.config(), Edition::Free);
    clean_ctx.backup = false;
    clean_ctx.selected = Some(selected);
    let fixed = PrivacyCleaner::clean(&scan.items, &clean_ctx).expect("privacy clean");
    assert_eq!(fixed.fixed, selected_traces, "{:?}", fixed.errors);
    assert_eq!(fixed.failed, 0, "{:?}", fixed.errors);
    assert!(fixed.bytes_freed > 0);

    assert!(
        chrome_history_path.is_file(),
        "History database was deleted"
    );
    assert!(firefox_places.is_file(), "places.sqlite was deleted");
    assert!(chrome_profile.join("Bookmarks").is_file());
    assert_eq!(
        query_i64(&chrome_history_path, "SELECT COUNT(*) FROM urls"),
        0
    );
    assert_eq!(
        query_i64(&chrome_history_path, "SELECT COUNT(*) FROM visits"),
        0
    );
    // Cookies were not selected: their rows must be untouched.
    assert_eq!(
        query_i64(&chrome_cookies, "SELECT COUNT(*) FROM cookies"),
        2
    );

    assert_eq!(
        query_i64(&firefox_places, "SELECT COUNT(*) FROM moz_historyvisits"),
        0
    );
    assert_eq!(
        query_i64(&firefox_places, "SELECT COUNT(*) FROM moz_bookmarks"),
        4,
        "bookmark rows must be preserved"
    );
    let remaining_places = query_i64_list(&firefox_places, "SELECT id FROM moz_places ORDER BY id");
    assert_eq!(
        remaining_places,
        vec![1, 2],
        "only bookmarked places may remain"
    );
    let bookmarked_places = query_i64_list(
        &firefox_places,
        "SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL ORDER BY fk",
    );
    assert_eq!(bookmarked_places, vec![1, 2]);
    for place in bookmarked_places {
        assert!(remaining_places.contains(&place));
    }
}
