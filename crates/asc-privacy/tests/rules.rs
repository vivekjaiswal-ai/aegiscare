use std::fs;
use std::path::{Path, PathBuf};

use asc_core::model::ScanModule;
use asc_core::{AppConfig, AppPaths, Edition, ScanContext};
use asc_privacy::{
    BrowserKind, BrowserProfile, BrowserProfileDetector, PrivacyOptions, PrivacyRulePack,
    PrivacyScanner, TraceSelection,
};

fn pack_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("resources")
        .join("rules")
        .join("privacy.json")
}

fn paths(root: &Path) -> AppPaths {
    let mut paths = AppPaths::discover();
    paths.install_dir = root.join("install");
    paths.user_profile = root.join("home");
    paths
}

fn write(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, b"trace").unwrap();
}

#[test]
fn real_pack_drives_profile_and_trace_discovery_for_a_custom_root() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("sim");
    let profile = root.join("sim/browsers/chrome/User Data/Default");
    write(&profile.join("History"));
    write(&profile.join("Network/Cookies"));
    write(&profile.join("Web Data"));
    fs::create_dir_all(profile.join("Cache")).unwrap();

    let options = PrivacyOptions {
        simulated_root: Some(root),
        scan_real_browsers: false,
        include_windows_traces: false,
        include_bookmarks: false,
        include_passwords: false,
        max_profiles: 16,
    };
    let scanner = PrivacyScanner::with_options(options)
        .with_rules(PrivacyRulePack::load_file(pack_path()).unwrap());
    let ctx = ScanContext::new(paths(temp.path()), AppConfig::default(), Edition::Free);
    let profiles = scanner.detect_profiles(&ctx);
    let chrome = profiles
        .iter()
        .find(|profile| profile.browser == BrowserKind::Chrome)
        .expect("privacy.json chromium root was discovered");
    assert_eq!(chrome.profile_name, "Default");
    assert_eq!(chrome.profile_path, profile);

    let result = scanner.scan(&ctx).unwrap();
    let kinds: Vec<&str> = result
        .items
        .iter()
        .filter_map(|item| item.metadata.get("trace_kind").map(String::as_str))
        .collect();
    assert!(kinds.contains(&"history"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"cookies"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"form_data"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"cache"), "kinds: {kinds:?}");
}

#[test]
fn real_pack_roots_cover_chromium_opera_and_firefox() {
    let pack = PrivacyRulePack::load_file(pack_path()).unwrap();
    let roots = pack.simulated_roots(Path::new("/sandbox/datapath"), false);
    assert_eq!(roots.len(), 7);
    assert!(roots
        .iter()
        .any(|root| root.browser == BrowserKind::Chromium));
    let opera = roots
        .iter()
        .find(|root| root.browser == BrowserKind::Opera)
        .expect("opera root");
    assert!(opera.root_is_profile);
    assert!(opera.path.ends_with("Opera Stable"));
    let firefox = roots
        .iter()
        .find(|root| root.browser == BrowserKind::Firefox)
        .expect("firefox root");
    assert!(firefox
        .profile_globs
        .iter()
        .any(|glob| glob.contains("default-release")));
}

#[test]
fn exclusions_protect_bookmarks_passwords_extensions_and_preferences() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("Default");
    write(&root.join("History"));
    write(&root.join("Network/Cookies"));
    write(&root.join("Bookmarks"));
    write(&root.join("Login Data"));
    write(&root.join("Preferences"));
    write(&root.join("Extensions/abc/1.0/manifest.json"));
    fs::create_dir_all(root.join("Cache")).unwrap();

    let profile = BrowserProfile::new(
        BrowserKind::Chrome,
        Some("120.0".into()),
        "Default",
        &root,
        Some(temp.path().to_path_buf()),
        false,
    );
    let pack = PrivacyRulePack::load_file(pack_path()).unwrap();

    let default_traces = pack.profile_traces(&profile, TraceSelection::default());
    assert!(default_traces
        .iter()
        .any(|trace| trace.kind.key() == "history"));
    let history = default_traces
        .iter()
        .find(|trace| trace.kind == asc_privacy::TraceKind::History)
        .unwrap();
    let spec = history.sqlite.as_ref().expect("history SQLite plan");
    assert!(spec.deletes.iter().any(|delete| delete.table == "urls"));
    assert!(spec.deletes.iter().any(|delete| delete.table == "visits"));
    assert!(default_traces
        .iter()
        .any(|trace| trace.kind == asc_privacy::TraceKind::Cache && trace.is_dir));
    for trace in &default_traces {
        let relative = trace
            .path
            .strip_prefix(&root)
            .unwrap_or(&trace.path)
            .to_string_lossy()
            .replace('\\', "/");
        assert_ne!(relative, "Bookmarks");
        assert_ne!(relative, "Login Data");
        assert_ne!(relative, "Preferences");
        assert!(!relative.starts_with("Extensions/"));
    }
    assert!(pack.is_path_excluded(
        &profile,
        &root.join("Bookmarks"),
        asc_privacy::TraceKind::History,
        TraceSelection::default()
    ));

    let passwords = pack.profile_traces(
        &profile,
        TraceSelection {
            include_passwords: true,
            include_bookmarks: false,
        },
    );
    assert!(passwords
        .iter()
        .any(|trace| trace.kind == asc_privacy::TraceKind::PasswordStore));
    assert!(!passwords
        .iter()
        .any(|trace| trace.path.ends_with("Bookmarks")));

    let bookmarks = pack.profile_traces(
        &profile,
        TraceSelection {
            include_passwords: false,
            include_bookmarks: true,
        },
    );
    assert!(bookmarks
        .iter()
        .any(|trace| trace.kind == asc_privacy::TraceKind::Bookmarks));
    assert!(!bookmarks
        .iter()
        .any(|trace| trace.kind == asc_privacy::TraceKind::PasswordStore));
    assert!(!pack.is_path_excluded(
        &profile,
        &root.join("Bookmarks"),
        asc_privacy::TraceKind::Bookmarks,
        TraceSelection {
            include_passwords: false,
            include_bookmarks: true,
        }
    ));
}

#[test]
fn detector_uses_pack_profile_globs() {
    let temp = tempfile::tempdir().unwrap();
    let user_data = temp.path().join("User Data");
    write(&user_data.join("Default/History"));
    write(&user_data.join("Work Profile/History"));

    let pack = PrivacyRulePack::load_file(pack_path()).unwrap();
    let roots = pack.simulated_roots(Path::new("/nonexistent"), false);
    let mut detector = BrowserProfileDetector::new();
    // Build a root by hand so the fixture path is the one under test while
    // keeping the pack's profile globs.
    let chromium = roots
        .iter()
        .find(|root| root.browser == BrowserKind::Chrome)
        .unwrap();
    detector.add_root(asc_privacy::BrowserRoot {
        path: user_data.clone(),
        browser: BrowserKind::Chrome,
        report_only: false,
        profile_globs: chromium.profile_globs.clone(),
        root_is_profile: false,
    });
    let profiles = detector.detect();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].profile_name, "Default");
}
