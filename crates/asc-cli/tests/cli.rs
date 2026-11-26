//! End-to-end CLI tests through the same `execute` entry point as `main`.
//!
//! Every mutating test uses an isolated `--root` tree, so the real home
//! directory and the read-only `reference/` evidence are never touched.

use std::fs;
use std::path::PathBuf;

use asc_cli::{execute, ExecuteOutcome};
use serde_json::Value;
use tempfile::TempDir;

fn run(args: &[&str]) -> ExecuteOutcome {
    execute(args.iter().copied())
}

fn value(outcome: &ExecuteOutcome) -> Value {
    serde_json::from_str(&outcome.stdout).unwrap_or_else(|error| {
        panic!(
            "expected JSON (exit {}): {error}\nstdout:\n{}\nstderr:\n{}",
            outcome.code, outcome.stdout, outcome.stderr
        )
    })
}

fn root() -> TempDir {
    let dir = tempfile::tempdir().expect("temporary root");
    for sub in ["install", "temp", "windows", "locallow", "user/Desktop"] {
        fs::create_dir_all(dir.path().join(sub)).expect("fixture directory");
    }
    dir
}

fn root_arg(dir: &TempDir) -> &str {
    dir.path().to_str().expect("utf-8 temporary path")
}

fn write_junk(dir: &TempDir, name: &str, bytes: usize) -> PathBuf {
    let path = dir.path().join("temp").join(name);
    fs::write(&path, vec![b'x'; bytes]).expect("write junk file");
    path
}

fn module<'a>(payload: &'a Value, id: &str) -> &'a Value {
    payload["modules"]
        .as_array()
        .expect("modules array")
        .iter()
        .find(|module| module["id"] == id)
        .unwrap_or_else(|| panic!("module {id} missing from {}", payload["modules"]))
}

#[test]
fn scan_json_has_stable_shape_and_counts() {
    let dir = root();
    write_junk(&dir, "junk-one.tmp", 128);
    let outcome = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "scan",
        "--modules",
        "junk",
    ]);
    assert_eq!(
        outcome.code, 0,
        "stderr={} stdout={}",
        outcome.stderr, outcome.stdout
    );
    let payload = value(&outcome);
    assert_eq!(payload["summary"]["command"], "scan");
    assert_eq!(payload["summary"]["dry_run"], false);
    assert!(payload["summary"]["module_count"].as_u64().unwrap() >= 1);
    assert_eq!(payload["modules"][0]["id"], "wmJunkFilesClean");
    assert_eq!(payload["modules"][0]["available"], true);
    assert!(payload["summary"]["problems"].as_u64().unwrap() >= 1);
    assert_eq!(payload["problems"], payload["summary"]["problems"]);
    assert_eq!(payload["bytes"], payload["summary"]["bytes"]);
    assert!(payload["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["size"] == 128));
}

#[test]
fn clean_is_dry_run_by_default_and_keeps_files() {
    let dir = root();
    let junk = write_junk(&dir, "dry-run.tmp", 64);
    let outcome = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "clean",
        "--modules",
        "junk",
    ]);
    assert_eq!(
        outcome.code, 0,
        "stderr={} stdout={}",
        outcome.stderr, outcome.stdout
    );
    let payload = value(&outcome);
    assert_eq!(payload["summary"]["dry_run"], true);
    assert!(payload["summary"]["fixed"].as_u64().unwrap() >= 1);
    assert!(junk.exists(), "dry run must not delete the file");
}

#[test]
fn clean_yes_deletes_files_without_backup() {
    let dir = root();
    let junk = write_junk(&dir, "delete.tmp", 64);
    let outcome = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "--yes",
        "clean",
        "--modules",
        "junk",
        "--no-backup",
    ]);
    assert_eq!(
        outcome.code, 0,
        "stderr={} stdout={}",
        outcome.stderr, outcome.stdout
    );
    let payload = value(&outcome);
    assert_eq!(payload["summary"]["dry_run"], false);
    assert!(payload["summary"]["fixed"].as_u64().unwrap() >= 1);
    assert!(!junk.exists(), "applied clean should delete the file");
    assert!(payload["summary"]["backup_ids"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn clean_yes_creates_a_restorable_backup() {
    let dir = root();
    let junk = write_junk(&dir, "backed-up.tmp", 32);
    let outcome = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "--yes",
        "clean",
        "--modules",
        "junk",
    ]);
    assert_eq!(
        outcome.code, 0,
        "stderr={} stdout={}",
        outcome.stderr, outcome.stdout
    );
    let payload = value(&outcome);
    let ids = payload["summary"]["backup_ids"].as_array().unwrap();
    assert_eq!(ids.len(), 1);
    assert!(!junk.exists());
    let manifest = dir
        .path()
        .join("install")
        .join("Backup")
        .join(ids[0].as_str().unwrap())
        .join("manifest.json");
    assert!(
        manifest.is_file(),
        "backup manifest missing at {}",
        manifest.display()
    );
}

#[test]
fn dry_run_flag_wins_over_yes() {
    let dir = root();
    let junk = write_junk(&dir, "both-flags.tmp", 16);
    let outcome = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "--yes",
        "clean",
        "--modules",
        "junk",
        "--dry-run",
    ]);
    assert_eq!(outcome.code, 0);
    assert_eq!(value(&outcome)["summary"]["dry_run"], true);
    assert!(junk.exists());
}

#[test]
fn doctor_reports_real_module_coverage() {
    let dir = root();
    fs::create_dir_all(dir.path().join("install/Language")).unwrap();
    fs::write(dir.path().join("install/Language/English.lng"), b"[ASC]\n").unwrap();
    fs::create_dir_all(dir.path().join("install/Backup")).unwrap();

    let outcome = run(&["aegis", "--root", root_arg(&dir), "--json", "doctor"]);
    assert_eq!(
        outcome.code, 0,
        "stderr={} stdout={}",
        outcome.stderr, outcome.stdout
    );
    let payload = value(&outcome);
    let available = payload["summary"]["available_modules"].as_u64().unwrap();
    let unavailable = payload["summary"]["unavailable_modules"].as_u64().unwrap();
    assert_eq!(available, 22);
    assert_eq!(unavailable, 0);
    for id in [
        "wmRegistryFix",
        "wmRegistryDefrag",
        "wmShortcutFix",
        "wmHardwareHealth",
        "wmStartupOptimize",
        "wmInternetBoost",
        "wmSystemOptimization",
        "wmDiskDefrag",
        "wmDiskCheck",
        "wmRamClean",
        "wmDriverUpdater",
        "wmSoftwareUpdater",
        "wmBrowserClean",
        "wmPluginClean",
    ] {
        assert_eq!(
            module(&payload, id)["available"],
            true,
            "{id} should be real"
        );
        assert!(module(&payload, id)["reason"].is_null());
    }
    assert_eq!(payload["summary"]["language_files"], 1);
    assert_eq!(payload["backup"]["writable"], true);

    let human = run(&["aegis", "--root", root_arg(&dir), "doctor"]);
    assert_eq!(human.code, 0);
    assert!(human.stdout.contains("AegisCare 1.0.0"));
    assert!(human.stdout.contains("Clean · Optimize · Protect"));
    assert!(human.stdout.contains("Open source · offline"));
    for needle in [
        "rustc",
        "install dir",
        "backup dir",
        "wmRegistryFix",
        "available",
    ] {
        assert!(
            human.stdout.contains(needle),
            "doctor output missing {needle}"
        );
    }
    for forbidden in ["Advanced SystemCare", "PRO", "Trial", "licence"] {
        assert!(
            !human.stdout.contains(forbidden),
            "doctor output still contains {forbidden:?}:\n{}",
            human.stdout
        );
    }
}

#[test]
fn report_reflects_recorded_scan_history() {
    let dir = root();
    write_junk(&dir, "history.tmp", 8);
    let scan = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "scan",
        "--modules",
        "junk",
    ]);
    assert_eq!(scan.code, 0);
    let report = run(&["aegis", "--root", root_arg(&dir), "--json", "report"]);
    assert_eq!(
        report.code, 0,
        "stderr={} stdout={}",
        report.stderr, report.stdout
    );
    let payload = value(&report);
    assert_eq!(payload["summary"]["command"], "report");
    assert!(!payload["history"].as_array().unwrap().is_empty());
    assert_eq!(payload["history"][0]["kind"], "scan");
    assert_eq!(payload["summary"]["available_modules"], 22);
    assert_eq!(payload["database"]["exists"], true);
}

#[test]
fn registry_startup_and_optimize_use_the_real_modules() {
    let dir = root();

    let registry = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "registry",
        "scan",
    ]);
    assert_eq!(
        registry.code, 0,
        "stderr={} stdout={}",
        registry.stderr, registry.stdout
    );
    let registry = value(&registry);
    assert_eq!(registry["summary"]["command"], "registry scan");
    assert_eq!(registry["modules"][0]["id"], "wmRegistryFix");
    assert_eq!(registry["modules"][0]["available"], true);

    let startup = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "startup",
        "list",
    ]);
    assert_eq!(
        startup.code, 0,
        "stderr={} stdout={}",
        startup.stderr, startup.stdout
    );
    let startup = value(&startup);
    assert_eq!(startup["summary"]["command"], "startup list");
    assert!(startup["items"].is_array());

    let optimize = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "optimize",
        "--ram",
    ]);
    assert_eq!(
        optimize.code, 0,
        "stderr={} stdout={}",
        optimize.stderr, optimize.stdout
    );
    let optimize = value(&optimize);
    assert_eq!(optimize["summary"]["command"], "optimize");
    assert_eq!(optimize["summary"]["dry_run"], true);
    assert_eq!(module(&optimize, "wmRamClean")["available"], true);
}

#[test]
fn every_module_is_available_and_aliases_document_their_providers() {
    let dir = root();
    let outcome = run(&["aegis", "--root", root_arg(&dir), "--json", "doctor"]);
    assert_eq!(
        outcome.code, 0,
        "stderr={} stdout={}",
        outcome.stderr, outcome.stdout
    );
    let payload = value(&outcome);
    let modules = payload["modules"].as_array().expect("module catalog");
    assert_eq!(modules.len(), 22);
    for entry in modules {
        let id = entry["id"].as_str().unwrap();
        assert_eq!(entry["available"], true, "{id} should be available");
        assert!(
            entry["reason"].is_null(),
            "{id} should not have a gate reason"
        );
    }
    assert_eq!(payload["summary"]["available_modules"], 22);
    assert_eq!(payload["summary"]["unavailable_modules"], 0);

    let browser = module(&payload, "wmBrowserClean");
    assert_eq!(browser["provider"], "asc-scan + asc-privacy");
    assert!(browser["notes"]
        .as_str()
        .unwrap()
        .contains("aliases asc-privacy"));
    let plugin = module(&payload, "wmPluginClean");
    assert_eq!(plugin["provider"], "asc-scan + asc-privacy");
    assert!(plugin["notes"]
        .as_str()
        .unwrap()
        .contains("aliases asc-privacy"));
    for id in ["wmDriverUpdater", "wmSoftwareUpdater"] {
        assert_eq!(module(&payload, id)["provider"], "asc-scan");
    }
}

#[test]
fn update_check_reads_the_installed_manifest() {
    let dir = root();
    let update_dir = dir.path().join("install/Update");
    fs::create_dir_all(&update_dir).unwrap();
    fs::write(
        update_dir.join("Update.ini"),
        "[Version]\nMain=1.0.1\n[FreeServer]\n0=https://example.invalid/aegis-patch.exe\n\
         [FreeUpdate]\nDisplayName=AegisCare 1.0.1\nMD5=ABCDEF\nSize=1234\n\
         Info=test\n",
    )
    .unwrap();
    let check = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "update",
        "check",
    ]);
    assert_eq!(
        check.code, 0,
        "stderr={} stdout={}",
        check.stderr, check.stdout
    );
    let payload = value(&check);
    assert_eq!(payload["summary"]["available"], true);
    assert_eq!(payload["summary"]["published"], "1.0.1");

    let download = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "--json",
        "update",
        "download",
    ]);
    assert_eq!(download.code, 0);
    let payload = value(&download);
    assert_eq!(payload["summary"]["status"], "dry_run");
    assert!(payload["summary"]["destination"]
        .as_str()
        .unwrap()
        .ends_with("aegis-patch.exe"));
}

#[test]
fn surfing_test_classifies_blocked_and_allowed_urls() {
    // Use the shipped ASC-RS rule pack. It deliberately blocks
    // ads.example.invalid, so the test stays offline and self-contained.
    let rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("resources")
        .join("Surfing Protection")
        .join("Adblock")
        .join("db");
    assert!(
        rules.is_dir(),
        "shipped adblock rule pack missing at {}",
        rules.display()
    );

    let blocked = run(&[
        "aegis",
        "--json",
        "surfing",
        "test",
        "https://ads.example.invalid/banner.js",
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(
        blocked.code, 0,
        "stderr={} stdout={}",
        blocked.stderr, blocked.stdout
    );
    let payload = value(&blocked);
    assert_eq!(payload["summary"]["blocked"], true);
    assert_eq!(payload["summary"]["reason"], "adblock");

    let allowed = run(&[
        "aegis",
        "--json",
        "surfing",
        "test",
        "https://content.example.invalid/article",
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(allowed.code, 0);
    assert_eq!(value(&allowed)["summary"]["blocked"], false);
}

#[test]
fn monitor_emits_samples_and_health() {
    let outcome = run(&[
        "aegis",
        "--json",
        "monitor",
        "--count",
        "2",
        "--interval",
        "0",
    ]);
    assert_eq!(
        outcome.code, 0,
        "stderr={} stdout={}",
        outcome.stderr, outcome.stdout
    );
    let payload = value(&outcome);
    assert_eq!(payload["summary"]["count"], 2);
    assert_eq!(payload["samples"].as_array().unwrap().len(), 2);
    for sample in payload["samples"].as_array().unwrap() {
        assert!(sample["cpu_percent"].is_number());
        assert!(sample["mem_percent"].is_number());
        assert!(sample["health"].is_number());
    }
}

#[test]
fn global_path_and_language_overrides_are_applied_without_edition_gating() {
    let dir = root();
    let install = dir.path().join("install");
    let data = dir.path().join("appdata/AegisCare");
    fs::create_dir_all(&install).unwrap();
    fs::create_dir_all(&data).unwrap();
    let outcome = run(&[
        "aegis",
        "--install-dir",
        install.to_str().unwrap(),
        "--data-dir",
        data.to_str().unwrap(),
        "--language",
        "German",
        "--json",
        "doctor",
    ]);
    assert_eq!(
        outcome.code, 0,
        "stderr={} stdout={}",
        outcome.stderr, outcome.stdout
    );
    let payload = value(&outcome);
    assert_eq!(payload["summary"]["licensing"], "Open source · offline");
    assert_eq!(payload["summary"]["open_source"], true);
    assert_eq!(payload["summary"]["language"], "German");
    assert!(payload["summary"].get("edition").is_none());
    assert!(payload["summary"].get("badge").is_none());
    assert_eq!(payload["paths"]["install_dir"], install.to_str().unwrap());
    assert_eq!(payload["paths"]["data_dir"], data.to_str().unwrap());
}

#[test]
fn reference_tree_is_read_only_and_allow_reference_is_explicit() {
    let reference = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("reference")
        .join("aegis");
    if !reference.is_dir() {
        return;
    }
    let dir = root();
    let data = dir.path().join("appdata/AegisCare");
    fs::create_dir_all(&data).unwrap();

    let doctor = run(&[
        "aegis",
        "--install-dir",
        reference.to_str().unwrap(),
        "--data-dir",
        data.to_str().unwrap(),
        "--json",
        "doctor",
    ]);
    assert_eq!(doctor.code, 0);
    let payload = value(&doctor);
    assert_eq!(payload["summary"]["reference_read_only"], true);
    assert!(payload["summary"]["reference_guard"]
        .as_str()
        .unwrap()
        .contains("read-only"));

    let scan = run(&[
        "aegis",
        "--install-dir",
        reference.to_str().unwrap(),
        "--data-dir",
        data.to_str().unwrap(),
        "--allow-reference",
        "--json",
        "scan",
        "--dry-run",
        "--modules",
        "junk",
    ]);
    assert_eq!(
        scan.code, 0,
        "stderr={} stdout={}",
        scan.stderr, scan.stdout
    );
    let payload = value(&scan);
    assert!(payload["summary"]["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|warning| warning.as_str().unwrap_or("").contains("acknowledged")));
}

#[test]
fn remaining_unavailable_commands_exit_three() {
    let dir = root();
    for args in [
        vec![
            "aegis",
            "--root",
            root_arg(&dir),
            "--json",
            "service",
            "install",
        ],
        vec!["aegis", "--root", root_arg(&dir), "--json", "gui"],
    ] {
        let outcome = run(&args);
        assert_eq!(outcome.code, 3, "{args:?}: {}", outcome.stdout);
        let payload = value(&outcome);
        assert_eq!(payload["summary"]["status"], "unavailable");
        assert!(payload["error"]
            .as_str()
            .unwrap()
            .contains("not available in this build"));
    }
}

#[test]
fn unknown_module_is_a_clear_runtime_error() {
    let dir = root();
    let outcome = run(&[
        "aegis",
        "--root",
        root_arg(&dir),
        "scan",
        "--modules",
        "does-not-exist",
    ]);
    assert_eq!(outcome.code, 1);
    assert!(outcome.stderr.contains("unknown module"));
    assert!(outcome.stderr.contains("wmJunkFilesClean"));
}
