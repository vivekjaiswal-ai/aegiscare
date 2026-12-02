mod common;

use std::fs;
use std::path::Path;
use std::sync::Arc;

use asc_core::model::{FixAction, ProblemItem, ScanModule};
use asc_core::{Edition, ScanContext};
use asc_registry::{
    parse_reg_file, RegistryBackend, RegistryCategory, RegistryKey, RegistryScanner, RegistryView,
    SimRegistry,
};
use asc_startup::{list_backups, StartupItem, StartupManager, StartupScanner};

fn startup_enabled(path: &Path, name: &str) -> bool {
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(path).expect("read startup simulation"))
            .expect("parse startup simulation");
    value["items"]
        .as_array()
        .expect("items array")
        .iter()
        .find(|entry| entry["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("startup item {name} missing"))
        .get("enabled")
        .and_then(serde_json::Value::as_bool)
        .expect("enabled boolean")
}

fn startup_recommendation(item: &ProblemItem) -> &str {
    item.metadata
        .get(asc_startup::META_RECOMMENDATION)
        .map(String::as_str)
        .expect("startup recommendation metadata")
}

#[test]
fn materialized_fixture_uses_json_not_git_symlink_placeholder() {
    let source = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let parent = source.path().join("windows-root");
    fs::create_dir_all(&parent).unwrap();
    let data = br#"{"items":[]}"#;
    fs::write(source.path().join("startup.json"), data).unwrap();
    fs::write(parent.join("startup.json"), "../startup.json").unwrap();

    common::copy_fixture_tree(source.path(), destination.path(), true).unwrap();

    assert_eq!(
        fs::read(destination.path().join("windows-root/startup.json")).unwrap(),
        data
    );
    assert_eq!(
        fs::read(parent.join("startup.json")).unwrap(),
        b"../startup.json",
        "copy must not modify the original fixture checkout"
    );
}

#[test]
fn registry_scan_fix_is_selected_backed_up_and_view_isolated() {
    let fixture = common::Fixture::new();
    let registry_source = common::fixtures_dir().join("registry.json");
    let startup_source = common::fixtures_dir().join("startup.json");
    let source_registry_bytes = fs::read(&registry_source).unwrap();
    let source_startup_bytes = fs::read(&startup_source).unwrap();
    let copied_startup_bytes = fs::read(fixture.root.join("startup.json")).unwrap();

    let simulated = Arc::new(SimRegistry::open(fixture.root.join("registry.json")).unwrap());
    let scanner = RegistryScanner::with_backend(simulated.clone()).with_views(vec![
        RegistryView::Default,
        RegistryView::Bit32,
        RegistryView::Bit64,
    ]);
    let scan = scanner
        .scan(&fixture.scan_context(false))
        .expect("registry scan");
    assert!(
        scan.problems >= 30,
        "registry scan only found {} problems",
        scan.problems
    );
    let found: std::collections::BTreeSet<&str> = scan
        .items
        .iter()
        .filter_map(|item| item.metadata.get("category").map(String::as_str))
        .collect();
    for category in RegistryCategory::ALL {
        assert!(
            found.contains(category.key()),
            "registry category {} missing; found {found:?}",
            category.key()
        );
    }

    let target = scan
        .items
        .iter()
        .find(|item| {
            item.metadata.get("category").map(String::as_str) == Some("startup_entry")
                && item.metadata.get("registry_value").map(String::as_str) == Some("GoneUpdater")
                && item.metadata.get("view").map(String::as_str) == Some("64")
        })
        .or_else(|| {
            scan.items.iter().find(|item| {
                item.metadata.get("category").map(String::as_str) == Some("startup_entry")
                    && !item
                        .metadata
                        .get("registry_value")
                        .map(String::is_empty)
                        .unwrap_or(true)
            })
        })
        .expect("a startup finding with a registry value")
        .clone();
    assert_eq!(target.action, FixAction::DeleteRegistryValue);
    assert!(target.fixable);

    let target_key = RegistryKey::parse(
        target
            .metadata
            .get("registry_key")
            .expect("registry key metadata"),
    )
    .expect("parse target registry key")
    .with_view(
        RegistryView::parse(target.metadata.get("view").expect("view metadata"))
            .expect("parse registry view"),
    );
    let target_value = target
        .metadata
        .get("registry_value")
        .expect("registry value metadata")
        .clone();
    let default_view_key = target_key.clone().with_view(RegistryView::Default);
    let default_values_before = simulated.enum_values(&default_view_key).unwrap();
    assert!(
        simulated
            .read_value(&target_key, &target_value)
            .unwrap()
            .is_some(),
        "selected registry value must exist before the fix"
    );

    let mut fix_ctx = fixture.fix_context();
    fix_ctx.backup = true;
    fix_ctx.backup_dir = fixture.temp.path().join("e2e-backups/registry");
    fix_ctx.selected = Some(vec![target.id.clone()]);
    let fixed = scanner.fix(&scan.items, &fix_ctx).expect("registry fix");
    assert_eq!(fixed.fixed, 1, "{:?}", fixed.errors);
    assert_eq!(fixed.failed, 0, "{:?}", fixed.errors);
    let backup_id = fixed.backup_id.clone().expect("registry backup id");

    // Only the selected value disappeared from its view.
    assert!(simulated
        .read_value(&target_key, &target_value)
        .unwrap()
        .is_none());
    // Values in the default view are a separate namespace and must not change.
    assert_eq!(
        simulated.enum_values(&default_view_key).unwrap(),
        default_values_before
    );

    let reg_backup = fs::read_dir(&fix_ctx.backup_dir)
        .expect("backup dir")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.extension().and_then(|ext| ext.to_str()) == Some("reg")
                && path
                    .file_name()
                    .map(|name| name.to_string_lossy().contains(&backup_id))
                    .unwrap_or(false)
        })
        .expect("registry .reg backup for the selected fix");
    let parsed = parse_reg_file(&reg_backup).expect("parse .reg backup");
    assert!(parsed.key_count() >= 1);
    assert!(reg_backup
        .file_name()
        .unwrap()
        .to_string_lossy()
        .contains(&backup_id));

    let rescan = scanner
        .scan(&fixture.scan_context(false))
        .expect("registry rescan");
    assert!(
        !rescan.items.iter().any(|item| item.id == target.id),
        "fixed registry item was reported again"
    );
    assert!(
        rescan.problems < scan.problems,
        "rescan {} vs original {}",
        rescan.problems,
        scan.problems
    );

    // No cross-module mutation: the startup simulation and the pristine
    // fixtures are untouched by the registry fix.
    assert_eq!(
        fs::read(fixture.root.join("startup.json")).unwrap(),
        copied_startup_bytes
    );
    assert_eq!(fs::read(&registry_source).unwrap(), source_registry_bytes);
    assert_eq!(fs::read(&startup_source).unwrap(), source_startup_bytes);
}

#[test]
fn registry_fix_dry_run_is_a_no_op() {
    let fixture = common::Fixture::new();
    let simulated = Arc::new(SimRegistry::open(fixture.root.join("registry.json")).unwrap());
    let scanner = RegistryScanner::with_backend(simulated.clone()).with_views(vec![
        RegistryView::Default,
        RegistryView::Bit32,
        RegistryView::Bit64,
    ]);
    let scan = scanner
        .scan(&fixture.scan_context(false))
        .expect("registry scan");
    let target = scan
        .items
        .iter()
        .find(|item| {
            item.metadata.get("category").map(String::as_str) == Some("startup_entry")
                && !item
                    .metadata
                    .get("registry_value")
                    .map(String::is_empty)
                    .unwrap_or(true)
        })
        .expect("a startup finding with a registry value")
        .clone();
    let target_key = RegistryKey::parse(
        target
            .metadata
            .get("registry_key")
            .expect("registry key metadata"),
    )
    .expect("parse target key")
    .with_view(
        RegistryView::parse(target.metadata.get("view").expect("view metadata"))
            .expect("parse registry view"),
    );
    let target_value = target
        .metadata
        .get("registry_value")
        .expect("registry value metadata")
        .clone();
    assert!(
        simulated
            .read_value(&target_key, &target_value)
            .unwrap()
            .is_some(),
        "dry-run target must exist before the fix"
    );

    let mut fix_ctx = fixture.fix_context();
    fix_ctx.dry_run = true;
    fix_ctx.backup = true;
    fix_ctx.backup_dir = fixture.temp.path().join("e2e-backups/registry-dry");
    fix_ctx.selected = Some(vec![target.id.clone()]);
    let fixed = scanner
        .fix(&scan.items, &fix_ctx)
        .expect("dry-run registry fix");
    assert_eq!(fixed.fixed, 0, "dry run must not report changes");
    assert!(fixed.backup_id.is_none());

    assert!(simulated
        .read_value(&target_key, &target_value)
        .unwrap()
        .is_some());
    assert!(
        !fix_ctx.backup_dir.exists(),
        "dry run created the backup directory"
    );
}

#[test]
fn startup_scan_disable_enable_round_trip_and_no_cross_mutation() {
    let fixture = common::Fixture::new();
    let simulation = fixture.root.join("startup.json");
    let source_startup = common::fixtures_dir().join("startup.json");
    let source_registry = common::fixtures_dir().join("registry.json");
    let source_registry_bytes = fs::read(&source_registry).unwrap();
    let registry_copy_bytes = fs::read(fixture.root.join("registry.json")).unwrap();
    let source_startup_bytes = fs::read(&source_startup).unwrap();

    let scanner = StartupScanner::with_simulation(&simulation);
    let scan_ctx = ScanContext::new(fixture.paths.clone(), fixture.config(), Edition::Free);
    let scan = scanner.scan(&scan_ctx).expect("startup scan");
    assert_eq!(scan.problems, 12);
    assert_eq!(scan.items.len(), 12);

    let safe = scan
        .items
        .iter()
        .filter(|item| startup_recommendation(item) == "safe")
        .count();
    let blacklisted = scan
        .items
        .iter()
        .filter(|item| startup_recommendation(item) == "blacklisted")
        .count();
    let risky = scan
        .items
        .iter()
        .filter(|item| startup_recommendation(item) == "risky")
        .count();
    if safe == 0 {
        for item in &scan.items {
            eprintln!(
                "startup {} -> {} ({})",
                item.title,
                startup_recommendation(item),
                item.description
            );
        }
        eprintln!(
            "startup DB sources: {:?}",
            asc_startup::StartupDatabase::open(&fixture.paths).loaded_sources()
        );
    }
    assert!(safe >= 4, "safe startup recommendations: {safe}");
    assert_eq!(blacklisted, 2, "blacklisted startup recommendations");
    assert!(risky >= 2, "risky startup recommendations: {risky}");

    let target = scan
        .items
        .iter()
        .find(|item| item.title == "DisplayOptimizer")
        .expect("DisplayOptimizer item")
        .clone();
    assert_eq!(target.action, FixAction::DisableStartupItem);
    assert_eq!(
        target
            .metadata
            .get(asc_startup::META_ENABLED)
            .map(String::as_str),
        Some("1")
    );
    assert!(target.fixable);
    assert!(startup_enabled(&simulation, "DisplayOptimizer"));

    let mut disable_ctx = fixture.fix_context();
    disable_ctx.backup = true;
    disable_ctx.backup_dir = fixture.temp.path().join("e2e-backups/startup");
    disable_ctx.selected = Some(vec![target.id.clone()]);
    let disabled = scanner
        .fix(&scan.items, &disable_ctx)
        .expect("disable startup item");
    assert_eq!(disabled.fixed, 1, "{:?}", disabled.errors);
    assert_eq!(disabled.failed, 0, "{:?}", disabled.errors);
    assert!(disabled.backup_id.is_some());

    assert!(!startup_enabled(&simulation, "DisplayOptimizer"));
    // Only the selected item changed.
    assert!(startup_enabled(&simulation, "SecurityHealth"));
    assert!(startup_enabled(&simulation, "TempUpdater"));
    assert!(!startup_enabled(&simulation, "SystemBooster"));
    assert!(!startup_enabled(&simulation, "WinZip Quick Pick"));

    // The registry simulation was not touched by the startup module.
    assert_eq!(
        fs::read(fixture.root.join("registry.json")).unwrap(),
        registry_copy_bytes
    );

    // Rescan sees the disabled state and the fix bridge enables it again.
    let scan_again = scanner.scan(&scan_ctx).expect("startup rescan");
    let disabled_item = scan_again
        .items
        .iter()
        .find(|item| item.title == "DisplayOptimizer")
        .expect("DisplayOptimizer after disable")
        .clone();
    assert_eq!(disabled_item.action, FixAction::EnableStartupItem);
    assert_eq!(
        disabled_item
            .metadata
            .get(asc_startup::META_ENABLED)
            .map(String::as_str),
        Some("0")
    );

    let mut enable_ctx = fixture.fix_context();
    enable_ctx.backup = true;
    enable_ctx.backup_dir = fixture.temp.path().join("e2e-backups/startup");
    enable_ctx.selected = Some(vec![disabled_item.id.clone()]);
    // `StartupScanner::fix` intentionally skips `fixable == false` problems
    // (enable is user-driven), so the enable half of the round-trip goes
    // through StartupManager directly.
    let manager = StartupManager::with_simulation(&simulation);
    let startup_item = StartupItem::from_problem(&disabled_item).expect("reconstruct startup item");
    let enabled = manager
        .enable(&startup_item, &enable_ctx)
        .expect("enable startup item");
    assert!(enabled.changed, "{}", enabled.message);
    assert!(enabled.backup_id.is_some());
    assert!(startup_enabled(&simulation, "DisplayOptimizer"));

    let backups = list_backups(&enable_ctx.backup_dir).expect("startup backups");
    assert_eq!(backups.len(), 2, "one backup per toggle");

    // Reference fixtures are intact and the registry copy is still identical.
    assert_eq!(fs::read(&source_startup).unwrap(), source_startup_bytes);
    assert_eq!(fs::read(&source_registry).unwrap(), source_registry_bytes);
    assert_eq!(
        fs::read(fixture.root.join("registry.json")).unwrap(),
        registry_copy_bytes
    );
}
