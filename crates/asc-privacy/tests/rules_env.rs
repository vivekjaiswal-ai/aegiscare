use std::fs;
use std::path::Path;

use asc_core::model::ScanModule;
use asc_core::{AppConfig, AppPaths, Edition, ScanContext};
use asc_privacy::{rules_dir, PrivacyOptions, PrivacyRulePack, PrivacyScanner};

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
fn asc_rules_dir_override_is_used_and_missing_pack_falls_back() {
    let temp = tempfile::tempdir().unwrap();
    let rules = temp.path().join("rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(
        rules.join("privacy.json"),
        br#"{
            "schema_version": 1,
            "pack": "privacy-override",
            "profiles": [],
            "trace_kinds": [],
            "exclusions": [],
            "default_exclusions": []
        }"#,
    )
    .unwrap();

    std::env::set_var("ASC_RULES_DIR", &rules);
    let app_paths = paths(temp.path());
    assert_eq!(rules_dir(&app_paths), rules);
    let loaded = PrivacyRulePack::load(&app_paths).expect("override pack");
    assert_eq!(loaded.pack, "privacy-override");

    // A missing override pack must not disable the built-in fallback.
    let empty = temp.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    std::env::set_var("ASC_RULES_DIR", &empty);
    assert!(PrivacyRulePack::load(&app_paths).is_none());

    let root = temp.path().join("sim");
    write(&root.join("AppData/Local/Google/Chrome/User Data/Default/History"));
    let options = PrivacyOptions {
        simulated_root: Some(root),
        scan_real_browsers: false,
        include_windows_traces: false,
        include_bookmarks: false,
        include_passwords: false,
        max_profiles: 16,
    };
    let ctx = ScanContext::new(app_paths, AppConfig::default(), Edition::Free);
    let scanner = PrivacyScanner::with_options(options);
    let result = scanner.scan(&ctx).unwrap();
    assert!(result
        .items
        .iter()
        .any(|item| item.metadata.get("trace_kind").map(String::as_str) == Some("history")));

    std::env::remove_var("ASC_RULES_DIR");
    assert_ne!(rules_dir(&paths(temp.path())), rules);
}
