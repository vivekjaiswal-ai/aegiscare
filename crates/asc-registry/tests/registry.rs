//! Integration tests for the simulated backend, scanner, fixer, backup and
//! defrag modules. All tests are platform-neutral: they run on Linux CI with
//! `SimRegistry`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use asc_core::model::{FixAction, FixContext, ModuleId, ProblemItem, ScanModule, ScanResult};
use asc_core::{AppConfig, AppPaths, Edition, Risk, ScanContext};
use asc_registry::{
    export_reg_file, parse_reg_file, restore_reg, scan_summary, RegistryBackend, RegistryCategory,
    RegistryDefrag, RegistryHive, RegistryKey, RegistryRules, RegistryScanner, RegistryValue,
    RegistryView, SimRegistry,
};
use tempfile::TempDir;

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
        user_profile: root.join("user"),
    }
}

fn scan_ctx(root: &Path) -> ScanContext {
    ScanContext::new(test_paths(root), AppConfig::default(), Edition::Free)
}

fn fix_ctx(root: &Path) -> FixContext {
    let mut ctx = FixContext::new(test_paths(root), AppConfig::default(), Edition::Free);
    ctx.backup_dir = root.join("backups");
    ctx
}

fn make_file(path: &Path) -> String {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, b"test").unwrap();
    path.to_string_lossy().into_owned()
}

fn make_dir(path: &Path) -> String {
    std::fs::create_dir_all(path).unwrap();
    path.to_string_lossy().into_owned()
}

fn string(value: &str) -> RegistryValue {
    RegistryValue::String(value.to_string())
}

fn put(
    sim: &SimRegistry,
    hive: RegistryHive,
    path: &str,
    name: &str,
    value: RegistryValue,
) -> RegistryKey {
    let key = RegistryKey::new(hive, path);
    sim.write_value(&key, name, &value).unwrap();
    key
}

fn put_view(
    sim: &SimRegistry,
    hive: RegistryHive,
    path: &str,
    view: RegistryView,
    name: &str,
    value: RegistryValue,
) -> RegistryKey {
    let key = RegistryKey::new(hive, path).with_view(view);
    sim.write_value(&key, name, &value).unwrap();
    key
}

#[test]
fn sim_registry_read_write_and_delete() {
    let sim = SimRegistry::new();
    let root_value = RegistryKey::root(RegistryHive::Hkcr);
    sim.write_value(&root_value, "RootValue", &string("root"))
        .unwrap();
    assert_eq!(
        sim.read_value(&root_value, "RootValue").unwrap(),
        Some(string("root"))
    );
    sim.delete_value(&root_value, "RootValue").unwrap();

    let key = RegistryKey::new(RegistryHive::Hkcu, r"Software\AscTest");
    sim.create_key(&key).unwrap();
    sim.write_value(&key, "", &string("default")).unwrap();
    sim.write_value(&key, "Text", &string(r"C:\Tools\app.exe"))
        .unwrap();
    sim.write_value(
        &key,
        "Expand",
        &RegistryValue::ExpandString("%TEMP%".into()),
    )
    .unwrap();
    sim.write_value(&key, "Number", &RegistryValue::Dword(42))
        .unwrap();
    sim.write_value(&key, "Wide", &RegistryValue::Qword(u64::MAX))
        .unwrap();
    sim.write_value(&key, "Blob", &RegistryValue::Binary(vec![0, 1, 255]))
        .unwrap();
    sim.write_value(
        &key,
        "List",
        &RegistryValue::MultiString(vec!["a".into(), "b".into()]),
    )
    .unwrap();

    assert_eq!(sim.read_value(&key, "").unwrap(), Some(string("default")));
    assert_eq!(
        sim.read_value(&key, "Number").unwrap(),
        Some(RegistryValue::Dword(42))
    );
    assert_eq!(
        sim.read_value(&key, "Wide").unwrap(),
        Some(RegistryValue::Qword(u64::MAX))
    );
    assert_eq!(
        sim.read_value(&key, "Blob").unwrap(),
        Some(RegistryValue::Binary(vec![0, 1, 255]))
    );
    assert_eq!(
        sim.read_value(&key, "List").unwrap(),
        Some(RegistryValue::MultiString(vec!["a".into(), "b".into()]))
    );
    assert_eq!(
        sim.enum_values(&key).unwrap(),
        vec!["", "Blob", "Expand", "List", "Number", "Text", "Wide"]
    );

    let child = key.child("Child");
    sim.write_value(&child, "Name", &string("child")).unwrap();
    assert_eq!(
        sim.enum_keys(&key).unwrap(),
        vec!["Child"],
        "only immediate children are enumerated"
    );
    assert!(sim.key_exists(&child).unwrap());
    assert!(sim.delete_key(&key, false).is_err());
    assert!(sim.delete_key(&key, true).is_ok());
    assert!(!sim.key_exists(&key).unwrap());
    assert!(!sim.key_exists(&child).unwrap());
    assert!(sim.read_value(&key, "Text").unwrap().is_none());
}

#[test]
fn sim_registry_is_file_backed_json() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("registry.json");
    let key = RegistryKey::new(RegistryHive::Hklm, r"SOFTWARE\Persisted");
    {
        let sim = SimRegistry::open(&path).unwrap();
        sim.write_value(&key, "Value", &string("hello")).unwrap();
        assert!(path.exists());
    }
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(raw.contains("Persisted"));
    assert!(raw.contains("hello"));

    let reopened = SimRegistry::open(&path).unwrap();
    assert_eq!(
        reopened.read_value(&key, "Value").unwrap(),
        Some(string("hello"))
    );
    assert_eq!(reopened.path(), Some(path.as_path()));
}

#[test]
fn sim_registry_separates_hives_and_views() {
    let sim = SimRegistry::in_memory();
    let path = r"Software\ViewTest";
    let key_default = put(&sim, RegistryHive::Hkcu, path, "Value", string("default"));
    let key_32 = put_view(
        &sim,
        RegistryHive::Hkcu,
        path,
        RegistryView::Bit32,
        "Value",
        string("32"),
    );
    let key_64 = put_view(
        &sim,
        RegistryHive::Hkcu,
        path,
        RegistryView::Bit64,
        "Value",
        string("64"),
    );
    assert_eq!(
        sim.read_value(&key_default, "Value").unwrap(),
        Some(string("default"))
    );
    assert_eq!(
        sim.read_value(&key_32, "Value").unwrap(),
        Some(string("32"))
    );
    assert_eq!(
        sim.read_value(&key_64, "Value").unwrap(),
        Some(string("64"))
    );

    let hklm = put(&sim, RegistryHive::Hklm, path, "Value", string("machine"));
    let hkcr = put(&sim, RegistryHive::Hkcr, path, "Value", string("classes"));
    let hku = put(&sim, RegistryHive::Hku, path, "Value", string("users"));
    assert_eq!(
        sim.read_value(&hklm, "Value").unwrap(),
        Some(string("machine"))
    );
    assert_eq!(
        sim.read_value(&hkcr, "Value").unwrap(),
        Some(string("classes"))
    );
    assert_eq!(
        sim.read_value(&hku, "Value").unwrap(),
        Some(string("users"))
    );

    sim.delete_key(&key_32, true).unwrap();
    assert!(sim.read_value(&key_32, "Value").unwrap().is_none());
    assert_eq!(
        sim.read_value(&key_64, "Value").unwrap(),
        Some(string("64"))
    );
}

fn plant_broken_registry(root: &Path, sim: &SimRegistry) -> Vec<String> {
    let missing_exe = root
        .join("missing")
        .join("app.exe")
        .to_string_lossy()
        .into_owned();
    let missing_dll = root
        .join("missing")
        .join("shared.dll")
        .to_string_lossy()
        .into_owned();
    let missing_dir = root
        .join("missing")
        .join("folder")
        .to_string_lossy()
        .into_owned();
    let missing_help = root
        .join("missing")
        .join("help")
        .to_string_lossy()
        .into_owned();

    put(
        sim,
        RegistryHive::Hkcr,
        r".ascdemo",
        "",
        string("AscDemo.Document"),
    );

    put(
        sim,
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
        &missing_dll,
        RegistryValue::Dword(1),
    );

    put(
        sim,
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "BrokenStartup",
        string(&format!("\"{missing_exe}\" --start")),
    );

    put(
        sim,
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\BrokenApp",
        "DisplayName",
        string("Broken App"),
    );
    put(
        sim,
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\BrokenApp",
        "UninstallString",
        string(&format!("\"{missing_exe}\" /uninstall")),
    );

    put(
        sim,
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\broken.exe",
        "",
        string(&missing_exe),
    );

    put(
        sim,
        RegistryHive::Hkcr,
        r"CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32",
        "",
        string(&missing_dll),
    );

    let installer = RegistryKey::new(
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders",
    );
    sim.write_value(&installer, &missing_dir, &RegistryValue::Dword(0))
        .unwrap();

    let mui = RegistryKey::new(
        RegistryHive::Hkcu,
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    );
    sim.write_value(
        &mui,
        &format!("{missing_exe}.FriendlyAppName"),
        &string("Broken App"),
    )
    .unwrap();

    let help = RegistryKey::new(RegistryHive::Hklm, r"SOFTWARE\Microsoft\Windows\Help");
    sim.write_value(&help, "broken.hlp", &string(&missing_help))
        .unwrap();

    put(
        sim,
        RegistryHive::Hkcu,
        r"Software\BrokenVendor\BrokenProduct",
        "InstallPath",
        string(&missing_dir),
    );

    vec![
        "file_association".into(),
        "shared_dll".into(),
        "startup_entry".into(),
        "uninstall_entry".into(),
        "app_path".into(),
        "com_component".into(),
        "installer_folder".into(),
        "mui_cache".into(),
        "help_file".into(),
        "obsolete_software".into(),
    ]
}

#[test]
fn scanner_finds_all_planted_categories() {
    let dir = TempDir::new().unwrap();
    let sim = SimRegistry::in_memory();
    let expected = plant_broken_registry(dir.path(), &sim);
    let scanner = RegistryScanner::with_backend(Arc::new(sim));
    let result = scanner.scan(&scan_ctx(dir.path())).unwrap();

    assert_eq!(result.module, ModuleId::RegistryFix);
    assert!(
        result.problems >= expected.len() as u64,
        "expected at least {} findings, got {}: {:#?}",
        expected.len(),
        result.problems,
        result
            .items
            .iter()
            .map(|item| (&item.title, item.metadata.get("category")))
            .collect::<Vec<_>>()
    );
    let found: HashSet<String> = result
        .items
        .iter()
        .filter_map(|item| item.metadata.get("category").cloned())
        .collect();
    for category in RegistryCategory::ALL {
        assert!(
            found.contains(category.key()),
            "missing category {} in {found:?}",
            category.key()
        );
    }
    assert!(result
        .items
        .iter()
        .any(|item| item.action == FixAction::DeleteRegistryKey));
    assert!(result
        .items
        .iter()
        .any(|item| item.action == FixAction::DeleteRegistryValue));
}

#[test]
fn scanner_ignores_valid_entries() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = SimRegistry::in_memory();
    let exe = make_file(&root.join("valid").join("app.exe"));
    let dll = make_file(&root.join("valid").join("component.dll"));
    let folder = make_dir(&root.join("valid").join("folder"));

    let extension = put(
        &sim,
        RegistryHive::Hkcr,
        r".validdemo",
        "",
        string("Valid.Document"),
    );
    put(
        &sim,
        RegistryHive::Hkcr,
        r"Valid.Document\shell\open\command",
        "",
        string(&format!("\"{exe}\" \"%1\"")),
    );
    let _ = extension;

    let shared = RegistryKey::new(
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
    );
    sim.write_value(&shared, &dll, &RegistryValue::Dword(1))
        .unwrap();

    put(
        &sim,
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "ValidStartup",
        string(&format!("\"{exe}\" --start")),
    );

    let uninstall = RegistryKey::new(
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ValidApp",
    );
    sim.write_value(&uninstall, "DisplayName", &string("Valid App"))
        .unwrap();
    sim.write_value(
        &uninstall,
        "UninstallString",
        &string(&format!("\"{exe}\" /uninstall")),
    )
    .unwrap();
    sim.write_value(&uninstall, "InstallLocation", &string(&folder))
        .unwrap();

    put(
        &sim,
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\valid.exe",
        "",
        string(&exe),
    );
    put(
        &sim,
        RegistryHive::Hkcr,
        r"CLSID\{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\InprocServer32",
        "",
        string(&dll),
    );

    let installer = RegistryKey::new(
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders",
    );
    sim.write_value(
        &installer,
        &format!("{}\\", folder.trim_end_matches('\\')),
        &RegistryValue::Dword(0),
    )
    .unwrap();

    let mui = RegistryKey::new(
        RegistryHive::Hkcu,
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    );
    sim.write_value(
        &mui,
        &format!("{exe}.FriendlyAppName"),
        &string("Valid App"),
    )
    .unwrap();

    let help = RegistryKey::new(RegistryHive::Hklm, r"SOFTWARE\Microsoft\Windows\Help");
    sim.write_value(&help, "valid.hlp", &string(&folder))
        .unwrap();

    put(
        &sim,
        RegistryHive::Hkcu,
        r"Software\ValidVendor\ValidProduct",
        "InstallPath",
        string(&folder),
    );

    let scanner = RegistryScanner::with_backend(Arc::new(sim));
    let result = scanner.scan(&scan_ctx(root)).unwrap();
    assert_eq!(
        result.problems,
        0,
        "valid registry produced findings: {:#?}",
        result
            .items
            .iter()
            .map(|item| (&item.title, &item.description))
            .collect::<Vec<_>>()
    );
}

#[test]
fn fix_removes_only_selected_values() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = Arc::new(SimRegistry::in_memory());
    let exe = root
        .join("missing")
        .join("startup.exe")
        .to_string_lossy()
        .into_owned();
    let run = RegistryKey::new(
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    );
    sim.write_value(&run, "BrokenA", &string(&format!("\"{exe}\" /a")))
        .unwrap();
    sim.write_value(&run, "BrokenB", &string(&format!("\"{exe}\" /b")))
        .unwrap();

    let scanner = RegistryScanner::with_backend(sim.clone())
        .with_categories(vec![RegistryCategory::StartupEntry]);
    let result = scanner.scan(&scan_ctx(root)).unwrap();
    assert_eq!(result.problems, 2);
    let selected = result
        .items
        .iter()
        .find(|item| item.metadata.get("registry_value") == Some(&"BrokenA".to_string()))
        .unwrap()
        .id
        .clone();

    let mut ctx = fix_ctx(root);
    ctx.backup = false;
    ctx.selected = Some(vec![selected.clone()]);
    let fixed = scanner.fix(&result.items, &ctx).unwrap();
    assert_eq!(fixed.fixed, 1);
    assert_eq!(fixed.failed, 0);
    assert_eq!(fixed.fixed_items, vec![selected]);
    assert!(sim.read_value(&run, "BrokenA").unwrap().is_none());
    assert!(sim.read_value(&run, "BrokenB").unwrap().is_some());
}

#[test]
fn fix_dry_run_does_not_write_or_backup() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = Arc::new(SimRegistry::in_memory());
    let exe = root
        .join("missing")
        .join("startup.exe")
        .to_string_lossy()
        .into_owned();
    let run = RegistryKey::new(
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    );
    sim.write_value(&run, "Broken", &string(&format!("\"{exe}\" /a")))
        .unwrap();

    let scanner = RegistryScanner::with_backend(sim.clone())
        .with_categories(vec![RegistryCategory::StartupEntry]);
    let result = scanner.scan(&scan_ctx(root)).unwrap();
    assert_eq!(result.problems, 1);

    let mut ctx = fix_ctx(root);
    ctx.dry_run = true;
    ctx.backup = true;
    let fixed = scanner.fix(&result.items, &ctx).unwrap();
    assert_eq!(fixed.fixed, 0);
    assert!(fixed.backup_id.is_none());
    assert!(sim.read_value(&run, "Broken").unwrap().is_some());
    assert!(
        !ctx.backup_dir.exists(),
        "dry run must not create the backup directory"
    );
}

#[test]
fn reg_export_import_round_trip() {
    let dir = TempDir::new().unwrap();
    let sim = SimRegistry::in_memory();
    let key = RegistryKey::new(RegistryHive::Hkcu, r"Software\RoundTrip");
    sim.write_value(&key, "", &string("default")).unwrap();
    sim.write_value(&key, "Path", &string(r#"C:\Tools\"quoted"\app.exe"#))
        .unwrap();
    sim.write_value(&key, "Newline", &string("line1\nline2"))
        .unwrap();
    sim.write_value(
        &key,
        "Expand",
        &RegistryValue::ExpandString(r"%USERPROFILE%\AppData".into()),
    )
    .unwrap();
    sim.write_value(&key, "Dword", &RegistryValue::Dword(0xdead_beef))
        .unwrap();
    sim.write_value(&key, "Qword", &RegistryValue::Qword(0x0123_4567_89ab_cdef))
        .unwrap();
    sim.write_value(
        &key,
        "Binary",
        &RegistryValue::Binary(vec![0, 1, 0x7f, 0xff]),
    )
    .unwrap();
    sim.write_value(
        &key,
        "Multi",
        &RegistryValue::MultiString(vec!["one".into(), "two".into()]),
    )
    .unwrap();
    sim.write_value(&key, "Empty", &RegistryValue::None)
        .unwrap();
    sim.create_key(&key.child("EmptyChild")).unwrap();

    let key32 = RegistryKey::new(RegistryHive::Hkcu, r"Software\RoundTrip32")
        .with_view(RegistryView::Bit32);
    sim.write_value(&key32, "Value", &string("32-bit")).unwrap();

    let file = dir.path().join("backup.reg");
    let written = export_reg_file(&sim, &[key.clone(), key32.clone()], &file).unwrap();
    assert!(written >= 3);

    let raw = std::fs::read(&file).unwrap();
    assert_eq!(&raw[..2], &[0xFF, 0xFE], "UTF-16LE BOM expected");
    let units: Vec<u16> = raw[2..]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16(&units).unwrap();
    assert!(text.starts_with("Windows Registry Editor Version 5.00\r\n"));
    assert!(text.contains("asc-view=32"));

    let restored = SimRegistry::in_memory();
    let report = restore_reg(&file, &restored, false).unwrap();
    assert!(report.is_ok(), "restore errors: {:?}", report.errors);
    assert_eq!(report.keys_created, 3);
    for name in [
        "", "Path", "Newline", "Expand", "Dword", "Qword", "Binary", "Multi", "Empty",
    ] {
        assert_eq!(
            restored.read_value(&key, name).unwrap(),
            sim.read_value(&key, name).unwrap(),
            "value {name} did not round-trip"
        );
    }
    assert!(restored.key_exists(&key.child("EmptyChild")).unwrap());
    assert_eq!(
        restored.read_value(&key32, "Value").unwrap(),
        Some(string("32-bit"))
    );
    assert!(restored.read_value(&key, "Value").unwrap().is_none());
}

#[test]
fn restore_parses_regedit_format_and_deletions() {
    let dir = TempDir::new().unwrap();
    let sim = SimRegistry::in_memory();
    let hand = RegistryKey::new(RegistryHive::Hkcu, r"Software\Hand");
    sim.write_value(&hand, "Del", &string("delete me")).unwrap();
    let gone = RegistryKey::new(RegistryHive::Hkcu, r"Software\Gone");
    sim.write_value(&gone.child("Child"), "Value", &string("gone"))
        .unwrap();

    let text = concat!(
        "Windows Registry Editor Version 5.00\r\n",
        "\r\n",
        "; a comment\r\n",
        "[HKEY_CURRENT_USER\\Software\\Hand]\r\n",
        "@=\"default\"\r\n",
        "\"Number\"=dword:0000002a\r\n",
        "\"Expand\"=hex(2):25,00,50,00,41,00,54,00,48,00,25,00,00,00\r\n",
        "\"Multi\"=hex(7):61,00,00,00,62,00,00,00,00,00\r\n",
        "\"Qword\"=hex(b):01,00,00,00,00,00,00,00\r\n",
        "\"Binary\"=hex:00,ff\r\n",
        "\"Del\"=-\r\n",
        "\r\n",
        "[-HKEY_CURRENT_USER\\Software\\Gone]\r\n"
    );
    let file = dir.path().join("hand.reg");
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&file, bytes).unwrap();

    let report = restore_reg(&file, &sim, false).unwrap();
    assert!(report.is_ok(), "restore errors: {:?}", report.errors);
    assert_eq!(sim.read_value(&hand, "").unwrap(), Some(string("default")));
    assert_eq!(
        sim.read_value(&hand, "Number").unwrap(),
        Some(RegistryValue::Dword(42))
    );
    assert_eq!(
        sim.read_value(&hand, "Expand").unwrap(),
        Some(RegistryValue::ExpandString("%PATH%".into()))
    );
    assert_eq!(
        sim.read_value(&hand, "Multi").unwrap(),
        Some(RegistryValue::MultiString(vec!["a".into(), "b".into()]))
    );
    assert_eq!(
        sim.read_value(&hand, "Qword").unwrap(),
        Some(RegistryValue::Qword(1))
    );
    assert_eq!(
        sim.read_value(&hand, "Binary").unwrap(),
        Some(RegistryValue::Binary(vec![0, 0xff]))
    );
    assert!(sim.read_value(&hand, "Del").unwrap().is_none());
    assert!(!sim.key_exists(&gone).unwrap());
    assert!(!sim.key_exists(&gone.child("Child")).unwrap());
}

#[test]
fn fix_creates_restorable_reg_backup() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = Arc::new(SimRegistry::in_memory());
    let exe = root
        .join("missing")
        .join("startup.exe")
        .to_string_lossy()
        .into_owned();
    let run = RegistryKey::new(
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    );
    sim.write_value(&run, "Broken", &string(&format!("\"{exe}\" /a")))
        .unwrap();

    let scanner = RegistryScanner::with_backend(sim.clone())
        .with_categories(vec![RegistryCategory::StartupEntry]);
    let result = scanner.scan(&scan_ctx(root)).unwrap();
    let mut ctx = fix_ctx(root);
    ctx.backup = true;
    let fixed = scanner.fix(&result.items, &ctx).unwrap();
    assert_eq!(fixed.fixed, 1);
    assert!(fixed.backup_id.is_some());
    assert!(sim.read_value(&run, "Broken").unwrap().is_none());

    let backup = std::fs::read_dir(&ctx.backup_dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("reg"))
        .expect("a .reg backup was written");
    assert_eq!(
        parse_reg_file(&backup).unwrap().key_count(),
        1,
        "backup should contain the Run key"
    );
    let report = restore_reg(&backup, sim.as_ref(), false).unwrap();
    assert!(report.is_ok(), "restore errors: {:?}", report.errors);
    assert_eq!(
        sim.read_value(&run, "Broken").unwrap(),
        Some(string(&format!("\"{exe}\" /a")))
    );
}

#[test]
fn defrag_estimates_simulated_hives_and_fix_is_a_safe_noop() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = Arc::new(SimRegistry::in_memory());
    for index in 0..25 {
        put(
            &sim,
            RegistryHive::Hkcu,
            &format!(r"Software\DefragTest\Key{index}"),
            "Value",
            string(&"x".repeat(100)),
        );
    }
    let defrag = RegistryDefrag::with_backend(sim.clone()).with_min_slack(0);
    let ctx = scan_ctx(root);
    let estimate = defrag.estimate(&ctx).unwrap();
    assert!(estimate.simulated);
    assert!(!estimate.hives.is_empty());
    assert!(estimate.keys > 0);
    assert!(estimate.values >= 25);
    assert!(estimate.estimated_slack > 0);
    assert!(estimate.total_size >= estimate.estimated_slack);

    let scanned = defrag.scan(&ctx).unwrap();
    assert!(scanned.problems > 0);
    assert!(scanned.bytes >= estimate.estimated_slack);

    let before = sim
        .read_value(
            &RegistryKey::new(RegistryHive::Hkcu, r"Software\DefragTest\Key0"),
            "Value",
        )
        .unwrap();
    let mut fix = fix_ctx(root);
    fix.backup = false;
    let result = defrag.fix(&scanned.items, &fix).unwrap();
    assert_eq!(result.fixed, 0, "defrag is a safe no-op");
    assert!(result.errors.is_empty());
    assert!(defrag.log_path(&fix.backup_dir).exists());
    assert_eq!(
        sim.read_value(
            &RegistryKey::new(RegistryHive::Hkcu, r"Software\DefragTest\Key0"),
            "Value"
        )
        .unwrap(),
        before
    );

    let dry_dir = root.join("dry-backups");
    let mut dry = fix_ctx(root);
    dry.backup_dir = dry_dir.clone();
    dry.dry_run = true;
    let dry_result = defrag.fix(&scanned.items, &dry).unwrap();
    assert_eq!(dry_result.fixed, 0);
    assert!(!defrag.log_path(&dry_dir).exists());
}

#[test]
fn scan_summary_helper_totals_registry_results() {
    let mut fix = ScanResult::empty(ModuleId::RegistryFix);
    fix.push(
        ProblemItem::new(ModuleId::RegistryFix, "problem one")
            .with_size(10)
            .with_risk(Risk::Low),
    );
    fix.push(
        ProblemItem::new(ModuleId::RegistryFix, "problem two")
            .with_size(20)
            .with_risk(Risk::Medium),
    );
    let mut defrag = ScanResult::empty(ModuleId::RegistryDefrag);
    defrag.push(
        ProblemItem::new(ModuleId::RegistryDefrag, "defrag slack")
            .with_size(30)
            .with_risk(Risk::Info),
    );

    let summary = scan_summary(vec![fix, defrag], true);
    assert_eq!(summary.total_problems, 3);
    assert_eq!(summary.total_bytes, 60);
    assert!(summary.deep);
    assert_eq!(summary.results.len(), 2);
    assert!(summary.finished_at >= summary.started_at);
    assert!(summary.log_line().contains("CleanedCount("));
}

#[test]
fn sim_registry_missing_keys_and_case_insensitive_values() {
    let sim = SimRegistry::in_memory();
    let key = RegistryKey::new(RegistryHive::Hklm, r"SOFTWARE\CaseTest");
    sim.write_value(&key, "MixedCase", &string("value"))
        .unwrap();

    assert_eq!(
        sim.read_value(&key, "mixedcase").unwrap(),
        Some(string("value"))
    );
    assert_eq!(sim.enum_values(&key).unwrap(), vec!["MixedCase"]);
    assert!(sim.read_value(&key, "missing").unwrap().is_none());

    let missing = RegistryKey::new(RegistryHive::Hklm, r"SOFTWARE\NoSuchKey");
    assert!(!sim.key_exists(&missing).unwrap());
    assert!(sim.open_key(&missing).is_err());
    assert!(sim.enum_values(&missing).is_err());
    assert!(sim.delete_key(&missing, true).is_err());
    assert!(sim.read_value(&missing, "x").unwrap().is_none());
}

#[test]
fn sim_registry_reset_and_bootstrap() {
    let dir = TempDir::new().unwrap();
    let mut paths = test_paths(dir.path());
    paths.data_dir = dir
        .path()
        .join("appdata")
        .join("IObit")
        .join("Advanced SystemCare");
    let path = SimRegistry::path_for(&paths);
    assert_eq!(path, dir.path().join("registry.json"));

    let sim = SimRegistry::bootstrap(&paths).unwrap();
    assert!(sim
        .key_exists(&RegistryKey::new(
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        ))
        .unwrap());
    assert!(path.exists());
    let sim2 = SimRegistry::bootstrap(&paths).unwrap();
    assert!(sim2
        .key_exists(&RegistryKey::new(RegistryHive::Hkcr, ".txt"))
        .unwrap());
    let seeded_scan = RegistryScanner::with_backend(Arc::new(sim2))
        .scan(&scan_ctx(dir.path()))
        .unwrap();
    assert_eq!(
        seeded_scan.problems,
        0,
        "the healthy seed must not contain scan findings: {:#?}",
        seeded_scan
            .items
            .iter()
            .map(|item| (&item.title, item.metadata.get("category")))
            .collect::<Vec<_>>()
    );

    sim.reset().unwrap();
    assert!(!sim
        .key_exists(&RegistryKey::new(
            RegistryHive::Hklm,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        ))
        .unwrap());
}

#[test]
fn scanner_repairs_app_path_search_directory() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = Arc::new(SimRegistry::in_memory());
    let exe = make_file(&root.join("valid").join("tool.exe"));
    let missing_dir = root
        .join("missing")
        .join("search")
        .to_string_lossy()
        .into_owned();
    let key = RegistryKey::new(
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\tool.exe",
    );
    sim.write_value(&key, "", &string(&exe)).unwrap();
    sim.write_value(&key, "Path", &string(&missing_dir))
        .unwrap();

    let scanner =
        RegistryScanner::with_backend(sim.clone()).with_categories(vec![RegistryCategory::AppPath]);
    let result = scanner.scan(&scan_ctx(root)).unwrap();
    assert_eq!(result.problems, 1);
    assert!(matches!(
        result.items[0].action,
        FixAction::SetRegistryValue { .. }
    ));
    let mut ctx = fix_ctx(root);
    ctx.backup = false;
    let fixed = scanner.fix(&result.items, &ctx).unwrap();
    assert_eq!(fixed.fixed, 1);
    let repaired = sim
        .read_value(&key, "Path")
        .unwrap()
        .and_then(|value| value.as_string().map(str::to_string))
        .unwrap();
    assert_eq!(Path::new(&repaired), Path::new(&exe).parent().unwrap());
}

#[test]
fn unquoted_startup_repair_only_in_deep_scan() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = Arc::new(SimRegistry::in_memory());
    let with_spaces = make_file(&root.join("Program Files").join("App").join("app.exe"));
    let run = RegistryKey::new(
        RegistryHive::Hkcu,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    );
    let command = format!("{with_spaces} --start");
    sim.write_value(&run, "Unquoted", &string(&command))
        .unwrap();

    let scanner = RegistryScanner::with_backend(sim.clone())
        .with_categories(vec![RegistryCategory::StartupEntry]);
    let mut ctx = scan_ctx(root);
    ctx.deep = false;
    assert_eq!(scanner.scan(&ctx).unwrap().problems, 0);

    ctx.deep = true;
    let result = scanner.scan(&ctx).unwrap();
    assert_eq!(result.problems, 1);
    assert!(matches!(
        result.items[0].action,
        FixAction::SetRegistryValue { .. }
    ));
    let fix = fix_ctx(root);
    let fixed = scanner.fix(&result.items, &fix).unwrap();
    assert_eq!(fixed.fixed, 1);
    assert_eq!(
        sim.read_value(&run, "Unquoted").unwrap(),
        Some(string(&format!("\"{with_spaces}\" --start")))
    );
}

#[test]
fn backup_file_uses_private_name_and_unique_ids() {
    let dir = TempDir::new().unwrap();
    let sim = SimRegistry::in_memory();
    let key = RegistryKey::new(RegistryHive::Hkcu, r"Software\BackupName");
    sim.write_value(&key, "Value", &string("x")).unwrap();
    let backup = asc_registry::RegistryBackup::new(Arc::new(sim));
    let first = backup
        .export_keys(std::slice::from_ref(&key), dir.path(), "RegistryFix")
        .unwrap();
    let second = backup
        .export_keys(&[key], dir.path(), "RegistryFix")
        .unwrap();
    assert_ne!(first.path, second.path);
    assert_ne!(first.id, second.id);
    assert!(first.path.exists());
    assert!(second.path.exists());
    assert!(first
        .path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("RegistryFix_"));
}

fn repo_registry_pack() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("resources")
        .join("rules")
        .join("registry.json")
}

#[test]
fn real_registry_pack_finds_missing_shared_dll() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = SimRegistry::in_memory();
    let missing = root
        .join("missing")
        .join("shared.dll")
        .to_string_lossy()
        .into_owned();
    let key = RegistryKey::new(
        RegistryHive::Hklm,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
    );
    sim.write_value(&key, &missing, &RegistryValue::Dword(1))
        .unwrap();

    let rules = RegistryRules::load(repo_registry_pack()).unwrap();
    assert!(!rules.is_builtin());
    assert_eq!(rules.category_count(), 9);
    assert_eq!(rules.rule_count(), 25);

    let scanner = RegistryScanner::with_backend(Arc::new(sim)).with_rules(rules);
    let result = scanner.scan(&scan_ctx(root)).unwrap();
    let item = result
        .items
        .iter()
        .find(|item| item.metadata.get("rule").map(String::as_str) == Some("shared_dll.64.missing"))
        .unwrap_or_else(|| {
            panic!(
                "missing shared DLL rule did not fire: {:#?}",
                result
                    .items
                    .iter()
                    .map(|item| (&item.title, item.metadata.get("rule")))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(
        item.metadata.get("category").map(String::as_str),
        Some("shared_dll")
    );
    assert_eq!(item.action, FixAction::DeleteRegistryValue);
}

#[test]
fn custom_registry_pack_filters_apply_to_the_simulator() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    let sim = SimRegistry::in_memory();
    let missing = root
        .join("missing")
        .join("custom.dll")
        .to_string_lossy()
        .into_owned();
    let pack = serde_json::json!({
        "schema_version": 1,
        "pack": "registry",
        "categories": [
            {
                "key": "missing_shared_dll",
                "title": "Missing Shared DLLs",
                "description": "custom missing-file check",
                "rules": [{
                    "id": "custom.shared-missing",
                    "key_template": "HKLM/SOFTWARE/CustomSharedDLLs",
                    "enumerate": null,
                    "value_name": "*",
                    "value_filter": "missing_file",
                    "path_source": "value_name",
                    "fix_action": "DeleteRegistryValue"
                }]
            },
            {
                "key": "invalid_startup",
                "title": "Invalid Startup Entries",
                "description": "custom empty and invalid-path checks",
                "rules": [
                    {
                        "id": "custom.startup-empty",
                        "key_template": "HKCU/Software/Microsoft/Windows/CurrentVersion/Run",
                        "enumerate": null,
                        "value_name": "MissingCommand",
                        "value_filter": "empty",
                        "path_source": "value",
                        "fix_action": "DeleteRegistryValue"
                    },
                    {
                        "id": "custom.startup-relative",
                        "key_template": "HKCU/Software/Microsoft/Windows/CurrentVersion/Run",
                        "enumerate": null,
                        "value_name": "RelativeCommand",
                        "value_filter": "invalid_path",
                        "path_source": "value",
                        "fix_action": "DeleteRegistryValue"
                    }
                ]
            }
        ]
    });
    let pack_path = dir.path().join("custom-registry.json");
    std::fs::write(&pack_path, serde_json::to_vec_pretty(&pack).unwrap()).unwrap();

    sim.write_value(
        &RegistryKey::new(RegistryHive::Hklm, r"SOFTWARE\CustomSharedDLLs"),
        &missing,
        &RegistryValue::Dword(1),
    )
    .unwrap();
    sim.write_value(
        &RegistryKey::new(
            RegistryHive::Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        "RelativeCommand",
        &string(r"relative\folder\app.exe"),
    )
    .unwrap();

    let rules = RegistryRules::load(&pack_path).unwrap();
    assert_eq!(rules.rule_count(), 3);
    let scanner = RegistryScanner::with_backend(Arc::new(sim)).with_rules(rules);
    let result = scanner.scan(&scan_ctx(root)).unwrap();
    let found: HashSet<&str> = result
        .items
        .iter()
        .filter_map(|item| item.metadata.get("rule").map(String::as_str))
        .collect();
    for expected in [
        "custom.shared-missing",
        "custom.startup-empty",
        "custom.startup-relative",
    ] {
        assert!(
            found.contains(expected),
            "missing rule {expected}: {found:?} in {:#?}",
            result
                .items
                .iter()
                .map(|item| (&item.title, item.metadata.get("rule")))
                .collect::<Vec<_>>()
        );
    }
    assert!(result
        .items
        .iter()
        .filter(|item| item.metadata.contains_key("rule"))
        .all(|item| item.action == FixAction::DeleteRegistryValue));
}

#[test]
fn registry_rules_resolve_from_install_and_fall_back() {
    let dir = TempDir::new().unwrap();
    let paths = test_paths(dir.path());
    std::fs::create_dir_all(&paths.install_dir).unwrap();
    assert!(RegistryRules::resolve_path(&paths).is_none());
    assert!(RegistryRules::for_paths(&paths).is_builtin());
    assert!(RegistryRules::load_or_builtin(dir.path().join("missing.json")).is_builtin());

    let pack = serde_json::json!({
        "schema_version": 1,
        "pack": "registry",
        "categories": [{
            "key": "app_paths",
            "description": "fixture",
            "rules": [{
                "id": "fixture.app-path",
                "key_template": "HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/App Paths/tool.exe",
                "value_name": "(Default)",
                "value_filter": "missing_file",
                "path_source": "value",
                "fix_action": "DeleteRegistryKey"
            }]
        }]
    });
    let pack_path = paths.install_dir.join("rules").join("registry.json");
    std::fs::create_dir_all(pack_path.parent().unwrap()).unwrap();
    std::fs::write(&pack_path, serde_json::to_vec_pretty(&pack).unwrap()).unwrap();
    assert_eq!(RegistryRules::resolve_path(&paths), Some(pack_path.clone()));
    let rules = RegistryRules::load(&pack_path).unwrap();
    assert_eq!(rules.category_count(), 1);
    assert_eq!(rules.rule_count(), 1);
}

fn _assert_pathbuf(_: PathBuf) {}
