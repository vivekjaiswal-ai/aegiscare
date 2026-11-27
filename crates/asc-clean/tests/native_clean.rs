//! Native Linux/macOS layout: scanning and cleaning a real junk root.
//!
//! The process environment is redirected into a tempdir so the test never
//! touches the developer's home or caches. Only tests in this integration
//! binary share the environment, and they are serialized by `ENV_LOCK`.

#![cfg(unix)]

use std::ffi::OsString;
use std::fs::{self, FileTimes, OpenOptions};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use asc_clean::{Cleaner, JunkCategory, JunkScanner};
use asc_core::model::{FixContext, ScanContext, ScanModule};
use asc_core::{AppConfig, AppPaths, Edition};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn capture(names: &[&'static str]) -> Self {
        Self {
            saved: names
                .iter()
                .map(|name| (*name, std::env::var_os(name)))
                .collect(),
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (name, value) in &self.saved {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

fn set_old_mtime(path: &std::path::Path) {
    let file = OpenOptions::new().write(true).open(path).unwrap();
    file.set_times(
        FileTimes::new().set_modified(SystemTime::now() - Duration::from_secs(30 * 86_400)),
    )
    .unwrap();
}

#[test]
fn native_leftovers_are_found_and_can_be_cleaned() {
    let _lock = ENV_LOCK.lock().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let config = temp.path().join("config");
    let data = temp.path().join("data");
    let cache = temp.path().join("cache");
    let tmp = temp.path().join("tmp");
    for dir in [&home, &config, &data, &cache, &tmp] {
        fs::create_dir_all(dir).unwrap();
    }

    let _env = EnvGuard::capture(&[
        "ASC_ROOT",
        "ASC_INSTALL_DIR",
        "AEGIS_INSTALL_DIR",
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "TMPDIR",
    ]);
    // Force the shipped pack to load so this test proves the native rules are
    // merged even when `resources/rules/junk.json` is present (the CLI case).
    let resources = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("resources");
    std::env::remove_var("ASC_ROOT");
    std::env::set_var("ASC_INSTALL_DIR", &resources);
    std::env::remove_var("AEGIS_INSTALL_DIR");
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", &config);
    std::env::set_var("XDG_DATA_HOME", &data);
    std::env::set_var("XDG_CACHE_HOME", &cache);
    std::env::set_var("TMPDIR", &tmp);

    let paths = AppPaths::native();
    assert!(paths.is_native());
    assert_ne!(paths.windows_dir, PathBuf::from("/"));

    let leftovers_root = if cfg!(target_os = "macos") {
        paths.user_data_root()
    } else {
        paths.user_config_root()
    };
    let leftover = leftovers_root.join("sample-app").join("settings.conf.bak");
    fs::create_dir_all(leftover.parent().unwrap()).unwrap();
    fs::write(&leftover, b"stale backup").unwrap();
    set_old_mtime(&leftover);

    let cached = paths
        .user_cache_root()
        .join("sample-app")
        .join("blob.cache");
    fs::create_dir_all(cached.parent().unwrap()).unwrap();
    fs::write(&cached, b"cache").unwrap();
    set_old_mtime(&cached);

    #[cfg(not(target_os = "macos"))]
    let temp_file = {
        let path = tmp.join("aegis-native-scan.tmp");
        fs::write(&path, b"tmp").unwrap();
        set_old_mtime(&path);
        path
    };

    let scanner = JunkScanner::new(paths.clone(), AppConfig::default());
    let scan_ctx = ScanContext::new(paths.clone(), AppConfig::default(), Edition::Free);
    let result = scanner.scan(&scan_ctx).unwrap();
    let item = result
        .items
        .iter()
        .find(|item| item.path.as_deref() == Some(leftover.as_path()))
        .expect("native leftovers rule reported the stale backup");
    assert_eq!(
        item.metadata.get("category").map(String::as_str),
        Some(JunkCategory::Leftovers.key())
    );
    assert!(
        result
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(cached.as_path())),
        "native cache rule missing despite the shipped pack: {:?}",
        result
            .items
            .iter()
            .map(|item| item.path.clone())
            .collect::<Vec<_>>()
    );
    #[cfg(not(target_os = "macos"))]
    assert!(
        result
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(temp_file.as_path())),
        "native TMPDIR rule missing despite the shipped pack"
    );

    let mut fix_ctx = FixContext::new(paths, AppConfig::default(), Edition::Free);
    fix_ctx.backup = false;
    fix_ctx.backup_dir = temp.path().join("backup");
    let fixed = Cleaner::clean(std::slice::from_ref(item), &fix_ctx).unwrap();
    assert_eq!(fixed.fixed, 1, "errors: {:?}", fixed.errors);
    assert_eq!(fixed.failed, 0, "errors: {:?}", fixed.errors);
    assert!(!leftover.exists(), "native leftover should be deleted");
}
