//! End-to-end tests exercising the real `asc-app::AegisApp` production
//! composition root, path exclusions, and unified `RescueManager` against a
//! private copy of `fixtures/windows-root`.

mod common;

use std::collections::BTreeSet;
use std::fs;

use asc_app::{AegisApp, BackupKind, SafetyPolicy, ALL_MODULES};
use asc_clean::Cleaner;
use asc_core::model::{FixContext, ModuleId, ScanContext, ScanResult, ScanSummary};
use asc_core::Edition;

fn module_result(summary: &ScanSummary, module: ModuleId) -> &ScanResult {
    summary
        .results
        .iter()
        .find(|result| result.module == module)
        .unwrap_or_else(|| panic!("module {} missing from scan summary", module.key()))
}

#[test]
fn aegis_app_production_wiring_scans_excludes_cleans_and_rescues() {
    let fixture = common::Fixture::new();

    // Plant junk files: one normal file to clean+restore and one inside an excluded folder.
    let excluded_dir = fixture.local_temp().join("user-excluded-folder");
    fs::create_dir_all(&excluded_dir).expect("create excluded dir");
    let excluded_file = excluded_dir.join("do-not-touch.tmp");
    fs::write(&excluded_file, b"protected-user-data").expect("write excluded file");

    let cleanable_junk = fixture.write(
        "Users/Test/AppData/Local/Temp/wiring-cleanable.tmp",
        b"cleanable-junk-bytes-42",
    );

    // Plant deterministic malware file (screen-saver executable in startup
    // folder matches on all platforms) and a hosts hijack.
    let startup_dir = fixture.paths.data_dir.join("startup");
    fs::create_dir_all(&startup_dir).expect("create startup dir");
    let startup_dir = fs::canonicalize(&startup_dir).expect("canonicalize startup dir");
    let malware_file = startup_dir.join("evil-dropper.scr");
    fs::write(&malware_file, b"fake-suspicious-dropper-payload").expect("write malware file");
    let original_hosts =
        "# wiring hosts fixture\n127.0.0.1 localhost\n203.0.113.66 update.microsoft.com\n";
    let hosts_file = fixture.write(
        "Windows/System32/drivers/etc/hosts",
        original_hosts.as_bytes(),
    );

    // Plant deterministic SoftwareHealth catalog + installed inventory so
    // `SoftwareHealth::default()` finds an outdated application automatically.
    let update_dir = fixture.paths.update_dir();
    fs::create_dir_all(&update_dir).expect("create Update dir");
    let mut soft_updater = asc_core::ini::Ini::load_or_default(update_dir.join("SoftUpdater.ini"));
    soft_updater.set("AppList", "AegisFixtureApp", "1");
    soft_updater
        .save(update_dir.join("SoftUpdater.ini"))
        .expect("save SoftUpdater.ini");

    let mut appver = asc_core::ini::Ini::load_or_default(update_dir.join("appver-ac.ini"));
    appver.set("appversion", "AegisFixtureApp", "2.5.0");
    appver
        .save(update_dir.join("appver-ac.ini"))
        .expect("save appver-ac.ini");

    fs::create_dir_all(&fixture.paths.data_dir).expect("create data dir");
    fs::write(
        fixture.paths.data_dir.join("installed-apps.json"),
        r#"{"AegisFixtureApp": "1.0.0"}"#,
    )
    .expect("write installed-apps.json");

    // Build AegisApp directly with user exclusions.
    let config = fixture.config();
    let policy = SafetyPolicy::from_config(&config)
        .with_dry_run(false)
        .with_backup_before_fix(true)
        .with_exclusions(vec![excluded_dir.clone()]);
    let app = AegisApp::new(fixture.paths.clone(), config.clone(), policy);

    let mut scan_ctx = ScanContext::new(fixture.paths.clone(), config.clone(), Edition::Pro);
    scan_ctx.deep = true;
    let mut engine = app.build_scan_engine(scan_ctx, false);

    // 1. All 22 modules must be registered uniquely.
    let registered: BTreeSet<ModuleId> = engine.module_ids().into_iter().collect();
    assert_eq!(registered.len(), 22, "expected all 22 modules registered");
    for &expected in ALL_MODULES {
        assert!(
            registered.contains(&expected),
            "missing module {}",
            expected.key()
        );
    }

    // 2. Run the full scan via AegisApp and apply exclusions.
    let mut summary = engine.scan_all();
    assert_eq!(summary.results.len(), 22);

    // Before exclusion filtering, both junk files are visible; afterwards, only
    // the non-excluded file remains.
    let raw_junk = module_result(&summary, ModuleId::JunkFilesClean);
    assert!(
        raw_junk
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(excluded_file.as_path())),
        "sanity check: excluded file should be discovered before filtering"
    );
    app.filter_excluded(&mut summary);

    let junk = module_result(&summary, ModuleId::JunkFilesClean);
    assert!(junk.problems > 0, "wmJunkFilesClean must find junk");
    assert!(
        !junk
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(excluded_file.as_path())),
        "excluded path must be removed from scan summary"
    );
    assert!(
        junk.items
            .iter()
            .any(|item| item.path.as_deref() == Some(cleanable_junk.as_path())),
        "cleanable junk file must remain in scan summary"
    );

    // 3. RegistryFix must find issues including WOW64 32-bit and 64-bit views.
    let registry = module_result(&summary, ModuleId::RegistryFix);
    assert!(
        registry.problems > 0,
        "wmRegistryFix must find broken registry entries"
    );
    let views: BTreeSet<&str> = registry
        .items
        .iter()
        .filter_map(|item| {
            item.metadata
                .get("view")
                .or_else(|| item.metadata.get("registry_view"))
                .map(String::as_str)
        })
        .collect();
    assert!(
        views.contains("32") && views.contains("64"),
        "wmRegistryFix should scan both WOW64 32-bit and 64-bit views; got views={views:?}"
    );

    // 4. PrivacySweep, SoftwareHealth, and MalwareRemoval must all produce non-zero findings.
    let privacy = module_result(&summary, ModuleId::PrivacySweep);
    assert!(
        privacy.problems > 0,
        "wmPrivacySweep must find browser/profile traces via production wiring"
    );

    let software = module_result(&summary, ModuleId::SoftwareHealth);
    assert!(
        software.problems > 0,
        "wmSoftwareHealth must find outdated apps via automatic inventory fallback"
    );
    assert!(
        software
            .items
            .iter()
            .any(|item| item.title.contains("AegisFixtureApp")),
        "wmSoftwareHealth missing planted outdated app: {:?}",
        software.items
    );

    let malware = module_result(&summary, ModuleId::MalwareRemoval);
    assert!(
        malware.problems >= 2,
        "wmMalwareRemoval must find both planted evil-dropper.scr and hosts hijack; got {}",
        malware.problems
    );

    // 5. Exclusions protect files during cleaning AND Cleaner creates a restorable bundle.
    let mut fix_ctx = FixContext::new(fixture.paths.clone(), config.clone(), Edition::Pro);
    fix_ctx.dry_run = false;
    fix_ctx.backup = true;
    fix_ctx.backup_dir = fixture.paths.backup_dir();

    // Even if a stale unfiltered list containing `excluded_file` is passed through
    // `filter_excluded_items`, the excluded file is never deleted.
    let clean_candidates = app.filter_excluded_items(&junk.items);
    let clean_res = Cleaner::clean(&clean_candidates, &fix_ctx).expect("clean junk");
    assert!(
        clean_res.fixed >= 1,
        "expected at least 1 cleaned junk file"
    );
    assert!(excluded_file.exists(), "excluded file must NOT be deleted");
    assert!(
        !cleanable_junk.exists(),
        "cleanable junk file should be deleted"
    );
    let bundle_id = clean_res
        .backup_id
        .clone()
        .expect("Cleaner must record a backup_id");

    // 6. Fix malware items (file quarantine + hosts hijack) through the composed engine.
    let malware_item = malware
        .items
        .iter()
        .find(|item| {
            item.path
                .as_deref()
                .and_then(|p| fs::canonicalize(p).ok())
                .as_deref()
                == Some(malware_file.as_path())
        })
        .cloned()
        .expect("planted malware file finding");
    let hosts_item = malware
        .items
        .iter()
        .find(|item| item.title.contains("update.microsoft.com"))
        .cloned()
        .expect("planted hosts redirect finding");
    let malware_targets = vec![malware_item, hosts_item];
    let malware_fixes = engine.fix(&malware_targets, &fix_ctx);
    assert_eq!(malware_fixes.len(), 1);
    let malware_fix = &malware_fixes[0];
    assert_eq!(
        malware_fix.fixed, 2,
        "both malware findings should fix cleanly: {:?}",
        malware_fix.errors
    );
    assert!(
        !malware_file.exists(),
        "quarantined malware should be removed"
    );
    assert!(
        !fs::read_to_string(&hosts_file)
            .expect("read cleaned hosts")
            .contains("update.microsoft.com"),
        "hosts hijack line should be removed"
    );

    // 7. Unified RescueManager must discover and restore FileBundle, Quarantine, and HostsBackup.
    let rescue = app.rescue();
    let backups = rescue.list_backups();
    let kinds: BTreeSet<BackupKind> = backups.iter().map(|entry| entry.kind).collect();
    assert!(
        kinds.contains(&BackupKind::FileBundle),
        "RescueManager missing FileBundle: {backups:?}"
    );
    assert!(
        kinds.contains(&BackupKind::Quarantine),
        "RescueManager missing Quarantine: {backups:?}"
    );
    assert!(
        kinds.contains(&BackupKind::HostsBackup),
        "RescueManager missing HostsBackup: {backups:?}"
    );

    // Restore FileBundle -> cleanable_junk returns with original bytes.
    let bundle_report = rescue
        .restore_backup(&bundle_id)
        .expect("restore file bundle");
    assert!(bundle_report.restored >= 1);
    assert_eq!(
        fs::read(&cleanable_junk).expect("read restored junk"),
        b"cleanable-junk-bytes-42"
    );

    // Restore Quarantine -> malware_file returns with original bytes.
    let quarantine_entry = backups
        .iter()
        .find(|entry| entry.kind == BackupKind::Quarantine)
        .expect("quarantine entry");
    let quarantine_report = rescue
        .restore_backup(&quarantine_entry.id)
        .expect("restore quarantine");
    assert_eq!(quarantine_report.restored, 1);
    assert_eq!(quarantine_report.failed, 0);
    assert_eq!(
        fs::read(&malware_file).expect("read restored malware file"),
        b"fake-suspicious-dropper-payload"
    );

    // Restore hosts.bak -> original hosts file returns.
    let hosts_report = rescue
        .restore_backup("hosts.bak")
        .expect("restore hosts.bak");
    assert_eq!(hosts_report.restored, 1);
    assert_eq!(
        fs::read_to_string(&hosts_file).expect("read restored hosts"),
        original_hosts
    );
}
