use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use asc_clean::{
    category_summaries, empty_recycle_bin, query_size, Cleaner, JunkCategory, JunkScanOptions,
    JunkScanner,
};
use asc_core::model::{
    FixAction, FixContext, ModuleId, ProblemItem, ScanContext, ScanModule, ScanResult,
};
use asc_core::{AppConfig, AppPaths, Edition};
use tempfile::TempDir;

struct Fixture {
    dir: TempDir,
    paths: AppPaths,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let paths = AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata"),
            local_low_dir: root.join("locallow"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("profile"),
        };
        for directory in [
            &paths.install_dir,
            &paths.data_dir,
            &paths.local_low_dir,
            &paths.common_app_data,
            &paths.program_files,
            &paths.program_files_x86,
            &paths.windows_dir,
            &paths.temp_dir,
            &paths.user_profile,
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        Self { dir, paths }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root().join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn scan(&self, cfg: &AppConfig) -> ScanResult {
        self.scan_with(cfg, JunkScanOptions::default())
    }

    fn scan_with(&self, cfg: &AppConfig, options: JunkScanOptions) -> ScanResult {
        let scanner = JunkScanner::new(self.paths.clone(), cfg.clone()).with_options(options);
        let ctx = ScanContext::new(self.paths.clone(), cfg.clone(), Edition::Free);
        scanner.scan(&ctx).expect("scan succeeds")
    }

    fn clean_ctx(&self, cfg: &AppConfig, dry_run: bool, backup: bool) -> FixContext {
        let mut ctx = FixContext::new(self.paths.clone(), cfg.clone(), Edition::Free);
        ctx.dry_run = dry_run;
        ctx.backup = backup;
        ctx.backup_dir = self.paths.install_dir.join("Backup");
        ctx
    }
}

fn categories(result: &ScanResult) -> HashSet<JunkCategory> {
    result
        .items
        .iter()
        .filter_map(|item| item.metadata.get("category"))
        .filter_map(|key| JunkCategory::from_key(key))
        .collect()
}

fn item_for<'a>(result: &'a ScanResult, path: &Path) -> Option<&'a ProblemItem> {
    result
        .items
        .iter()
        .find(|item| item.path.as_deref() == Some(path))
}

#[test]
fn scan_finds_planted_temp_files_and_sizes_them() {
    let fixture = Fixture::new();
    let a = fixture.write("temp/a.tmp", b"abc");
    let b = fixture.write("temp/nested/b.tmp", b"defgh");
    let c = fixture.write("windows/Temp/c.log", b"xy");
    let config = AppConfig::default();

    let result = fixture.scan(&config);

    assert!(item_for(&result, &a).is_some(), "root temp file missing");
    assert!(item_for(&result, &b).is_some(), "nested temp file missing");
    assert!(item_for(&result, &c).is_some(), "windows temp file missing");
    assert_eq!(item_for(&result, &a).unwrap().action, FixAction::DeleteFile);
    assert!(result.bytes >= 10);
    assert!(result.problems >= 3);
}

#[test]
fn scan_reports_categories_with_estimated_sizes() {
    let fixture = Fixture::new();
    fixture.write("windows/Prefetch/app.pf", b"pfpf");
    fixture.write(
        "profile/AppData/Local/Microsoft/Windows/Explorer/thumbcache_1.db",
        b"123456",
    );
    fixture.write(
        "profile/AppData/Roaming/Microsoft/Windows/Recent/doc.lnk",
        b"lnk",
    );
    fixture.write("profile/AppData/Local/FontCache/font.dat", b"12345");
    fixture.write("windows/Logs/cbs.log", b"lo");
    fixture.write(
        "windows/SoftwareDistribution/Download/update.cab",
        b"update!",
    );
    fixture.write(
        "profile/AppData/Local/Packages/App/LocalCache/cache.dat",
        b"12345678",
    );
    let config = AppConfig::default();

    let result = fixture.scan(&config);
    let found = categories(&result);
    for expected in [
        JunkCategory::Prefetch,
        JunkCategory::Thumbnails,
        JunkCategory::Recent,
        JunkCategory::FontCache,
        JunkCategory::Logs,
        JunkCategory::WindowsUpdate,
        JunkCategory::StoreCache,
    ] {
        assert!(found.contains(&expected), "missing {expected:?}");
    }

    let summary = category_summaries(&result.items);
    let bytes = |category: JunkCategory| {
        summary
            .iter()
            .find(|entry| entry.category == category)
            .map(|entry| entry.bytes)
            .unwrap_or(0)
    };
    assert_eq!(bytes(JunkCategory::Prefetch), 4);
    assert_eq!(bytes(JunkCategory::Thumbnails), 6);
    assert_eq!(bytes(JunkCategory::Recent), 3);
    assert_eq!(bytes(JunkCategory::FontCache), 5);
    assert_eq!(bytes(JunkCategory::Logs), 2);
    assert_eq!(bytes(JunkCategory::WindowsUpdate), 7);
    assert_eq!(bytes(JunkCategory::StoreCache), 8);

    let store = result
        .items
        .iter()
        .find(|item| item.metadata.get("category").map(String::as_str) == Some("store_cache"))
        .unwrap();
    assert_eq!(store.action, FixAction::DeleteDirectory);
}

#[test]
fn ignore_id_skips_only_the_matching_item() {
    let fixture = Fixture::new();
    let a = fixture.write("temp/a.tmp", b"aaaa");
    let b = fixture.write("temp/b.tmp", b"bbbb");
    let mut config = AppConfig::default();

    let first = fixture.scan(&config);
    let ignored = item_for(&first, &a).unwrap().id.clone();
    config.ignored_ids = vec![ignored.clone()];

    let second = fixture.scan(&config);
    assert!(
        item_for(&second, &a).is_none(),
        "ignored item still present"
    );
    assert!(
        item_for(&second, &b).is_some(),
        "unrelated item disappeared"
    );
    assert!(second.items.iter().all(|item| item.id != ignored));
}

#[test]
fn ignore_ini_file_is_honoured() {
    let fixture = Fixture::new();
    let ignored_path = fixture.write("temp/ignored.tmp", b"ignore me");
    let kept_path = fixture.write("temp/kept.tmp", b"keep me");
    let config = AppConfig::default();

    let first = fixture.scan(&config);
    let ignored_id = item_for(&first, &ignored_path).unwrap().id.clone();
    let ignore_ini = fixture.paths.ignore_ini();
    std::fs::create_dir_all(ignore_ini.parent().unwrap()).unwrap();
    std::fs::write(&ignore_ini, format!("[Ignore]\nIDs={ignored_id}\n")).unwrap();

    // The context config is deliberately stale: the scanner must read
    // Ignore.ini itself.
    let second = fixture.scan(&config);
    assert!(item_for(&second, &ignored_path).is_none());
    assert!(item_for(&second, &kept_path).is_some());
}

#[test]
fn ignore_category_skips_every_temp_rule() {
    let fixture = Fixture::new();
    fixture.write("temp/a.tmp", b"a");
    fixture.write("windows/Temp/b.tmp", b"b");
    fixture.write("windows/Prefetch/app.pf", b"pf");
    let config = AppConfig {
        ignored_ids: vec![JunkCategory::Temp.ignore_id()],
        ..AppConfig::default()
    };

    let result = fixture.scan(&config);
    assert!(!categories(&result).contains(&JunkCategory::Temp));
    assert!(categories(&result).contains(&JunkCategory::Prefetch));
}

#[test]
fn age_filter_skips_fresh_files() {
    let fixture = Fixture::new();
    fixture.write("temp/fresh.tmp", b"fresh");
    let config = AppConfig::default();

    let default = fixture.scan(&config);
    assert!(default
        .items
        .iter()
        .any(|item| item.metadata.get("category").map(String::as_str) == Some("temp")));

    let filtered = fixture.scan_with(
        &config,
        JunkScanOptions::default().with_min_age(Duration::from_secs(86_400)),
    );
    assert!(!filtered
        .items
        .iter()
        .any(|item| item.metadata.get("category").map(String::as_str) == Some("temp")));
}

#[test]
fn depth_limit_bounds_recursive_scans() {
    let fixture = Fixture::new();
    let deep = fixture.write("temp/one/two/three/deep.tmp", b"deep");
    let config = AppConfig::default();

    let limited = fixture.scan_with(&config, JunkScanOptions::default().with_max_depth(1));
    assert!(
        !limited
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(&deep)),
        "depth limit was ignored"
    );

    let full = fixture.scan(&config);
    assert!(item_for(&full, &deep).is_some());
}

#[test]
fn file_count_cap_bounds_the_result() {
    let fixture = Fixture::new();
    for index in 0..8 {
        fixture.write(&format!("temp/file-{index}.tmp"), b"x");
    }
    let config = AppConfig::default();

    let limited = fixture.scan_with(&config, JunkScanOptions::default().with_max_files(3));
    assert!(limited.items.len() <= 3, "file cap was ignored");

    let full = fixture.scan(&config);
    assert!(full.items.len() >= 8);
}

#[test]
fn dry_run_reports_bytes_without_deleting() {
    let fixture = Fixture::new();
    let file = fixture.write("temp/keep.tmp", b"0123456789");
    let config = AppConfig::default();
    let result = fixture.scan(&config);
    let ctx = fixture.clean_ctx(&config, true, true);

    let fix = Cleaner::clean(&result.items, &ctx).unwrap();

    assert!(file.exists(), "dry run deleted a file");
    assert!(fix.fixed >= 1);
    assert!(fix.bytes_freed >= 10);
    assert!(fix.backup_id.is_none());
    assert!(!ctx.backup_dir.exists(), "dry run created a backup");
    assert!(fix.errors.is_empty(), "{:?}", fix.errors);
}

#[test]
fn clean_deletes_files_and_cache_directories() {
    let fixture = Fixture::new();
    let file = fixture.write("temp/delete-me.tmp", b"abc");
    let cache_dir = fixture
        .root()
        .join("profile/AppData/Local/Packages/App/LocalCache");
    fixture.write(
        "profile/AppData/Local/Packages/App/LocalCache/cache.bin",
        b"0123456789",
    );
    let config = AppConfig::default();
    let result = fixture.scan(&config);
    let ctx = fixture.clean_ctx(&config, false, false);

    let fix = Cleaner::clean(&result.items, &ctx).unwrap();

    assert!(!file.exists());
    assert!(!cache_dir.exists());
    assert_eq!(fix.module, ModuleId::JunkFilesClean);
    assert!(fix.fixed >= 2);
    assert_eq!(fix.failed, 0, "{:?}", fix.errors);
    assert!(fix.bytes_freed >= 13);
}

#[test]
fn backup_and_restore_round_trip() {
    let fixture = Fixture::new();
    let file = fixture.write("temp/precious.txt", b"hello backup");
    let config = AppConfig::default();
    let result = fixture.scan(&config);
    let ctx = fixture.clean_ctx(&config, false, true);

    let fix = Cleaner::clean(&result.items, &ctx).unwrap();
    let backup_id = fix.backup_id.clone().expect("backup id");
    assert!(fix.fixed >= 1);
    assert!(!file.exists());

    let manifest_path = ctx.backup_dir.join(&backup_id).join("manifest.json");
    assert!(manifest_path.is_file(), "manifest missing");
    let backups = Cleaner::list_backups(&ctx.backup_dir).unwrap();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0].id, backup_id);
    assert_eq!(backups[0].total_bytes, 12);
    assert_eq!(backups[0].items.len(), 1);
    assert!(backups[0].items[0].sha256.is_some());

    let report = Cleaner::restore(&ctx.backup_dir, &backup_id).unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(report.failed, 0, "{:?}", report.errors);
    assert_eq!(report.bytes_restored, 12);
    assert_eq!(std::fs::read(&file).unwrap(), b"hello backup");
}

#[test]
fn directory_backup_and_restore_round_trip() {
    let fixture = Fixture::new();
    let cache_dir = fixture
        .root()
        .join("profile/AppData/Local/Packages/App/LocalCache");
    let cached = fixture.write(
        "profile/AppData/Local/Packages/App/LocalCache/sub/cache.bin",
        b"cached payload",
    );
    let config = AppConfig::default();
    let result = fixture.scan(&config);
    let directory = item_for(&result, &cache_dir).expect("cache directory item");
    assert_eq!(directory.action, FixAction::DeleteDirectory);

    let ctx = fixture.clean_ctx(&config, false, true);
    let fix = Cleaner::clean(&result.items, &ctx).unwrap();
    let backup_id = fix.backup_id.clone().expect("backup id");
    assert!(!cache_dir.exists());

    let report = Cleaner::restore(&ctx.backup_dir, &backup_id).unwrap();
    assert_eq!(report.failed, 0, "{:?}", report.errors);
    assert_eq!(report.restored, 1);
    assert_eq!(std::fs::read(&cached).unwrap(), b"cached payload");
}

#[test]
fn list_backups_is_newest_first() {
    let fixture = Fixture::new();
    let config = AppConfig::default();
    let ctx = fixture.clean_ctx(&config, false, true);

    let first = fixture.write("temp/first.tmp", b"first");
    let result = fixture.scan(&config);
    let fix = Cleaner::clean(&result.items, &ctx).unwrap();
    let first_id = fix.backup_id.clone().unwrap();
    assert!(!first.exists());
    std::thread::sleep(std::time::Duration::from_millis(10));

    let second = fixture.write("temp/second.tmp", b"second");
    let result = fixture.scan(&config);
    let fix = Cleaner::clean(&result.items, &ctx).unwrap();
    let second_id = fix.backup_id.clone().unwrap();
    assert!(!second.exists());

    let backups = Cleaner::list_backups(&ctx.backup_dir).unwrap();
    assert_eq!(backups.len(), 2);
    assert_eq!(backups[0].id, second_id);
    assert_eq!(backups[1].id, first_id);
    assert!(backups[0].created_at >= backups[1].created_at);
}

#[test]
fn installation_directory_is_never_scanned() {
    let fixture = Fixture::new();
    let install_file = fixture.write("install/leak.tmp", b"do not touch");
    let root_file = fixture.write("root-junk.tmp", b"junk");
    let mut paths = fixture.paths.clone();
    // Widen the temp root to the simulated layout root so the scanner would
    // walk into `install/` if protection were missing.
    paths.temp_dir = fixture.root().to_path_buf();
    let config = AppConfig::default();
    let scanner = JunkScanner::new(paths.clone(), config.clone());
    let ctx = ScanContext::new(paths, config, Edition::Free);

    let result = scanner.scan(&ctx).unwrap();

    assert!(result
        .items
        .iter()
        .any(|item| item.path.as_deref() == Some(root_file.as_path())));
    assert!(
        !result.items.iter().any(|item| item
            .path
            .as_ref()
            .map(|path| path.starts_with(&fixture.paths.install_dir))
            .unwrap_or(false)),
        "scanner entered the installation directory"
    );
    assert!(install_file.exists());
}

#[test]
fn cleaner_refuses_install_and_traversal_targets() {
    let fixture = Fixture::new();
    let install_file = fixture.write("install/keep.txt", b"install");
    let outside = fixture.write("outside.txt", b"outside");
    let config = AppConfig::default();
    let ctx = fixture.clean_ctx(&config, false, false);

    let mut install_item = ProblemItem::new(ModuleId::JunkFilesClean, "fake junk")
        .with_path(install_file.clone())
        .with_size(7)
        .with_action(FixAction::DeleteFile);
    install_item.ensure_id();

    let traversal = fixture.paths.temp_dir.join("..").join("outside.txt");
    let mut traversal_item = ProblemItem::new(ModuleId::JunkFilesClean, "traversal")
        .with_path(traversal)
        .with_size(7)
        .with_action(FixAction::DeleteFile);
    traversal_item.ensure_id();

    let fix = Cleaner::clean(&[install_item, traversal_item], &ctx).unwrap();

    assert_eq!(fix.failed, 2);
    assert!(install_file.exists(), "install file was deleted");
    assert!(outside.exists(), "traversal target was deleted");
    assert!(fix.errors.iter().any(|e| e.contains("protected")));
    assert!(fix
        .errors
        .iter()
        .any(|e| e.contains("outside junk roots") || e.contains("..")));
}

#[cfg(unix)]
#[test]
fn symlinks_are_skipped_by_scan_and_clean() {
    let fixture = Fixture::new();
    let outside = fixture.write("outside/secret.txt", b"secret");
    let link = fixture.paths.temp_dir.join("secret-link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let link_dir = fixture.paths.temp_dir.join("dir-link");
    std::os::unix::fs::symlink(outside.parent().unwrap(), &link_dir).unwrap();
    let config = AppConfig::default();

    let result = fixture.scan(&config);
    assert!(!result
        .items
        .iter()
        .any(|item| item.path.as_deref() == Some(&link)));
    assert!(!result
        .items
        .iter()
        .any(|item| item.path.as_deref() == Some(&link_dir)));

    let ctx = fixture.clean_ctx(&config, false, false);
    Cleaner::clean(&result.items, &ctx).unwrap();
    assert!(outside.exists(), "clean followed a symlink");
}

#[test]
fn simulated_recycle_bin_is_scanned_and_emptied() {
    let fixture = Fixture::new();
    let bin = fixture.root().join("recycle-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let deleted = bin.join("old.dat");
    std::fs::write(&deleted, b"12345").unwrap();
    let config = AppConfig::default();

    let result = fixture.scan(&config);
    let recycle = result
        .items
        .iter()
        .find(|item| item.action == FixAction::EmptyRecycleBin)
        .expect("recycle bin item");
    assert_eq!(recycle.size, 5);
    assert!(categories(&result).contains(&JunkCategory::RecycleBin));

    let ctx = fixture.clean_ctx(&config, false, false);
    let fix = Cleaner::clean(&result.items, &ctx).unwrap();
    assert_eq!(fix.failed, 0, "{:?}", fix.errors);
    assert!(fix.bytes_freed >= 5);
    assert!(!deleted.exists());
    assert!(bin.is_dir(), "simulated bin should remain available");
    assert_eq!(query_size(&fixture.paths), 0);
}

#[test]
fn restore_rejects_tampered_manifest_paths() {
    let fixture = Fixture::new();
    let backup_dir = fixture.paths.install_dir.join("Backup");
    let id = "20260101-000000-000";
    let backup_root = backup_dir.join(id);
    std::fs::create_dir_all(backup_root.join("mirror")).unwrap();
    let target = fixture.paths.temp_dir.join("restored.txt");
    let manifest = serde_json::json!({
        "id": id,
        "created_at": "2026-01-01T00:00:00Z",
        "total_bytes": 4,
        "items": [{
            "id": "tampered",
            "original_path": target.to_string_lossy(),
            "stored_path": "../../escape.txt",
            "kind": "file",
            "size": 4,
            "sha256": null,
            "category": "temp"
        }]
    });
    std::fs::write(
        backup_root.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let report = Cleaner::restore(&backup_dir, id).unwrap();
    assert_eq!(report.failed, 1);
    assert_eq!(report.restored, 0);
    assert!(report
        .errors
        .iter()
        .any(|e| e.contains("unsafe stored path")));
    assert!(!target.exists());

    assert!(Cleaner::restore(&backup_dir, "../escape").is_err());
}

#[test]
fn cleaner_honours_selected_ids() {
    let fixture = Fixture::new();
    let a = fixture.write("temp/a.tmp", b"a");
    let b = fixture.write("temp/b.tmp", b"b");
    let config = AppConfig::default();
    let result = fixture.scan(&config);
    let selected = item_for(&result, &a).unwrap().id.clone();
    let mut ctx = fixture.clean_ctx(&config, false, false);
    ctx.selected = Some(vec![selected]);

    let fix = Cleaner::clean(&result.items, &ctx).unwrap();

    assert!(!a.exists());
    assert!(b.exists(), "unselected item was deleted");
    assert_eq!(fix.fixed, 1);
}

#[test]
fn simulated_bin_helper_reports_and_empties() {
    let fixture = Fixture::new();
    let bin = fixture.root().join("recycle-bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("a.bin"), b"1234").unwrap();
    std::fs::create_dir_all(bin.join("nested")).unwrap();
    std::fs::write(bin.join("nested/b.bin"), b"12").unwrap();

    assert_eq!(query_size(&fixture.paths), 6);
    assert_eq!(empty_recycle_bin(&fixture.paths).unwrap(), 6);
    assert_eq!(query_size(&fixture.paths), 0);
}
