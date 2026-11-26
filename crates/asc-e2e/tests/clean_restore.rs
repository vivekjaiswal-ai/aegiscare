mod common;

use std::fs;

use asc_clean::{Cleaner, JunkScanner};
use asc_core::model::{FixAction, ProblemItem, ScanModule};
use asc_core::ScanContext;

fn item_at<'a>(items: &'a [ProblemItem], path: &std::path::Path) -> &'a ProblemItem {
    items
        .iter()
        .find(|item| item.path.as_deref() == Some(path))
        .unwrap_or_else(|| panic!("no scan item for {}", path.display()))
}

#[test]
fn junk_scan_dry_run_clean_and_restore_round_trip() {
    let fixture = common::Fixture::new();
    // Plant our own files so the test does not depend on mutable fixture state.
    let old_cache = fixture.write(
        "Users/Test/AppData/Local/Temp/e2e-clean-a.tmp",
        b"end-to-end junk payload A",
    );
    let setup = fixture.write("Users/Test/AppData/Local/Temp/e2e-clean-b.tmp", b"junk B");
    let untouched = fixture.write(
        "Users/Test/AppData/Local/Temp/e2e-keep.tmp",
        b"do not remove",
    );
    let deep_log = fixture.write(
        "Users/Test/AppData/Local/Temp/nested/e2e-deep.log",
        b"deep log",
    );

    let config = fixture.config();
    let scan_ctx = ScanContext::new(
        fixture.paths.clone(),
        config.clone(),
        asc_core::Edition::Free,
    );
    let scanner = JunkScanner::new(fixture.paths.clone(), config.clone());
    let scan = scanner.scan(&scan_ctx).expect("junk scan");

    assert_eq!(
        scan.problems,
        scan.items
            .iter()
            .map(|item| item.weight.max(1))
            .sum::<u64>()
    );
    assert!(scan.bytes > 0);

    let old_item = item_at(&scan.items, &old_cache).clone();
    let setup_item = item_at(&scan.items, &setup).clone();
    assert!(item_at(&scan.items, &untouched).action == FixAction::DeleteFile);
    assert!(item_at(&scan.items, &deep_log).action == FixAction::DeleteFile);
    assert_eq!(old_item.action, FixAction::DeleteFile);
    assert_eq!(setup_item.action, FixAction::DeleteFile);
    assert_eq!(old_item.size, fs::metadata(&old_cache).unwrap().len());
    assert_eq!(setup_item.size, fs::metadata(&setup).unwrap().len());
    assert!(!old_item.id.is_empty() && !setup_item.id.is_empty());

    let old_bytes = fs::read(&old_cache).unwrap();
    let setup_bytes = fs::read(&setup).unwrap();
    let untouched_bytes = fs::read(&untouched).unwrap();

    // Dry run reports the work but changes nothing and writes no manifest.
    let backup_dir = fixture.temp.path().join("e2e-backups/clean");
    let mut dry_ctx = fixture.fix_context();
    dry_ctx.dry_run = true;
    dry_ctx.backup = true;
    dry_ctx.backup_dir = backup_dir.clone();
    let dry = Cleaner::clean(&scan.items, &dry_ctx).expect("dry-run clean");
    assert!(dry.fixed >= 2, "dry run fixed={}", dry.fixed);
    assert_eq!(dry.failed, 0, "{:?}", dry.errors);
    assert!(
        dry.bytes_freed >= old_item.size + setup_item.size,
        "dry-run bytes_freed={}",
        dry.bytes_freed
    );
    assert!(dry.backup_id.is_none());
    for path in [&old_cache, &setup, &untouched, &deep_log] {
        assert!(path.is_file(), "dry run removed {}", path.display());
    }
    assert!(
        Cleaner::list_backups(&dry_ctx.backup_dir)
            .expect("list backups")
            .is_empty(),
        "dry run wrote a backup manifest"
    );

    // A real clean honours the selection: only the two selected files go away.
    let mut clean_ctx = fixture.fix_context();
    clean_ctx.backup = true;
    clean_ctx.backup_dir = backup_dir;
    clean_ctx.selected = Some(vec![old_item.id.clone(), setup_item.id.clone()]);
    let fixed = Cleaner::clean(&scan.items, &clean_ctx).expect("real clean");
    assert_eq!(fixed.fixed, 2, "{:?}", fixed.errors);
    assert_eq!(fixed.failed, 0, "{:?}", fixed.errors);
    assert!(
        fixed.bytes_freed >= old_item.size + setup_item.size,
        "bytes_freed={}",
        fixed.bytes_freed
    );
    let backup_id = fixed.backup_id.clone().expect("backup id");
    assert!(!old_cache.exists(), "selected temp file survived");
    assert!(!setup.exists(), "selected setup file survived");
    assert!(untouched.is_file(), "unselected file was deleted");
    assert!(deep_log.is_file(), "unselected nested file was deleted");

    let backups = Cleaner::list_backups(&clean_ctx.backup_dir).expect("list backups");
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].id, backup_id);
    assert_eq!(backups[0].items.len(), 2);
    assert_eq!(backups[0].total_bytes, old_item.size + setup_item.size);
    let manifest_paths: Vec<_> = backups[0]
        .items
        .iter()
        .map(|item| item.original_path.clone())
        .collect();
    assert!(manifest_paths.contains(&old_cache));
    assert!(manifest_paths.contains(&setup));

    // Restore recreates both files with their original content and hash.
    let restored = Cleaner::restore(&clean_ctx.backup_dir, &backup_id).expect("restore");
    assert_eq!(restored.restored, 2);
    assert_eq!(restored.failed, 0, "{:?}", restored.errors);
    assert_eq!(restored.bytes_restored, old_item.size + setup_item.size);
    assert_eq!(fs::read(&old_cache).unwrap(), old_bytes);
    assert_eq!(fs::read(&setup).unwrap(), setup_bytes);
    assert_eq!(fs::read(&untouched).unwrap(), untouched_bytes);
    assert!(deep_log.is_file());
}
