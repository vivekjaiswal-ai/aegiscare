mod common;

use std::cmp::Ordering;
use std::fs;
use std::io::Write;

use asc_core::model::{FixResult, ModuleId, ProblemItem, ScanResult, ScanSummary};
use asc_core::{AppConfig, AppPaths, Edition};
use asc_db::{Db, HistoryKind, WhitelistKind};
use asc_updater::{
    check_for_update, compare_versions, download_with_fetcher, md5_hex, part_path,
    read_app_versions, read_update_manifest, FetchOutcome, Fetcher, UpdateManifest, UpdaterError,
};
use chrono::{Duration as ChronoDuration, Utc};

fn temp_paths(root: &std::path::Path) -> AppPaths {
    let mut paths = AppPaths::discover();
    paths.install_dir = common::reference_install();
    paths.data_dir = root.join("appdata/IObit/Advanced SystemCare");
    paths.local_low_dir = root.join("locallow/IObit/Advanced SystemCare");
    paths.common_app_data = root.join("programdata");
    paths.program_files = root.join("program-files");
    paths.program_files_x86 = root.join("program-files-x86");
    paths.windows_dir = root.join("windows");
    paths.temp_dir = root.join("temp");
    paths.user_profile = root.join("user");
    paths
}

#[test]
fn database_seeds_reference_data_and_records_scan_and_fix_history() {
    if !common::reference_available() {
        eprintln!("skipping: external reference corpus is not available");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let paths = temp_paths(temp.path());
    let reference_black = common::reference_install()
        .join("Database")
        .join("startupBlack.db");
    let black_before = fs::read(&reference_black).expect("read reference startupBlack.db");

    let db = Db::open(&paths).expect("open writable database");
    let seed = db
        .seed_from_resources(&paths)
        .expect("seed from reference Database");
    assert!(
        seed.files >= 8,
        "only {} bundled database files were parsed",
        seed.files
    );
    assert!(
        seed.rows > 15_000,
        "seed parsed only {} logical rows",
        seed.rows
    );

    // Seeding is read-only: the reference bytes did not change.
    let black_after = fs::read(&reference_black).expect("re-read reference startupBlack.db");
    assert_eq!(black_before, black_after);

    // SQLite lists, UTF-16 text lists and the INI-style tables all landed.
    assert!(
        db.count_whitelist(WhitelistKind::StartupWhite).unwrap() > 0,
        "startupWhite.db was not seeded"
    );
    assert!(
        db.count_whitelist(WhitelistKind::StartupBlack).unwrap() > 0,
        "startupBlack.db was not seeded"
    );
    assert!(
        db.count_whitelist(WhitelistKind::StartupSignature).unwrap() > 0,
        "startupSignature.db was not seeded"
    );
    assert!(db
        .lookup_whitelist(
            WhitelistKind::StartupBlack,
            "272e048c7e4f88148747bd7b9430f49e"
        )
        .unwrap());
    assert!(db
        .lookup_whitelist(
            WhitelistKind::StartupWhite,
            "b34a25a58098f4fea717d9526c6735cd"
        )
        .unwrap());
    let record = db
        .startup_record_by_md5("272e048c7e4f88148747bd7b9430f49e")
        .unwrap()
        .expect("startup cache row");
    assert!(record.is_blacklisted());
    assert_eq!(record.name.as_deref(), Some("searchsettings"));
    assert_eq!(db.startup_service_rating("dnscache").unwrap(), Some(2));
    assert!(!db
        .default_program_patterns("win11_64_22000")
        .unwrap()
        .is_empty());

    // Persist a multi-module scan summary and one module fix.
    let started = Utc::now() - ChronoDuration::seconds(90);
    let mut junk = ScanResult::empty(ModuleId::JunkFilesClean);
    junk.push(
        ProblemItem::new(ModuleId::JunkFilesClean, "Temporary payload")
            .with_path("/tmp/asc-e2e/temp.tmp")
            .with_size(10),
    );
    let junk = junk.finish(std::time::Duration::from_millis(2));
    let mut security = ScanResult::empty(ModuleId::SystemSecurity);
    security.push(
        ProblemItem::new(ModuleId::SystemSecurity, "Firewall disabled")
            .with_risk(asc_core::Risk::High),
    );
    let security = security.finish(std::time::Duration::from_millis(1));
    let mut summary = ScanSummary::from_results(vec![junk, security], started, true);
    summary.finished_at = Utc::now() - ChronoDuration::seconds(30);
    let scan_id = db.record_scan(&summary).expect("record scan");
    assert!(scan_id > 0);

    let mut fix = FixResult::new(ModuleId::JunkFilesClean);
    fix.fixed = 1;
    fix.failed = 0;
    fix.bytes_freed = 10;
    fix.backup_id = Some("20260101-000000-000".into());
    fix.fixed_items = vec!["item-1".into()];
    fix.duration_ms = 3;
    db.record_fix(&fix).expect("record fix");

    let history = db.history(10).expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].kind, HistoryKind::Fix);
    assert!(history[0].is_fix());
    assert_eq!(history[0].module, Some(ModuleId::JunkFilesClean));
    assert_eq!(history[0].fixed, 1);
    assert_eq!(history[0].bytes, 0);
    assert_eq!(history[0].backup_id.as_deref(), Some("20260101-000000-000"));
    assert!(history[1].is_scan());
    assert_eq!(history[1].problems, 2);
    assert_eq!(history[1].bytes, 10);
    assert!(history[1].deep);
    assert_eq!(
        history[1].summary(),
        "scan finished: 2 problems, 10 bytes (deep=true)"
    );
    assert_eq!(db.history(0).unwrap().len(), 0);

    // History survives a real file reopen.
    drop(db);
    let reopened = Db::open(&paths).expect("reopen database");
    let history = reopened.history(10).expect("history after reopen");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].module, Some(ModuleId::JunkFilesClean));
    assert_eq!(history[1].problems, 2);
    assert_eq!(
        AppConfig::load(&paths).edition,
        Edition::Pro,
        "AegisCare defaults to the fully open edition"
    );
}

#[test]
fn updater_parses_the_real_update_ini_and_orders_versions() {
    if !common::reference_available() {
        eprintln!("skipping: external reference corpus is not available");
        return;
    }
    let mut paths = AppPaths::discover();
    paths.install_dir = common::reference_install();

    let manifest = read_update_manifest(&paths).expect("parse reference Update.ini");
    assert_eq!(manifest.version, "20.0.1.256");
    assert_eq!(manifest.display_name, "Advanced SystemCare 20.0.1 Free");
    assert_eq!(manifest.app_name, "PatchSetup_A20");
    assert_eq!(manifest.md5, "2C81489187733EF0BCCDF0E0FA6A87DF");
    assert_eq!(manifest.size, 61_146_528);
    assert_eq!(manifest.pmt, "/skip_wlc /NoRestart");
    assert_eq!(manifest.pmt2, "/sp- /verysilent /Patch /NoRestart");
    assert_eq!(
        manifest.url_file_name().as_deref(),
        Some("asc20011029_patch.exe")
    );
    assert!(manifest.has_md5());
    assert!(manifest.md5_matches("2c81489187733ef0bccdf0e0fa6a87df"));
    assert!(!manifest.md5_matches("00000000000000000000000000000000"));

    assert_eq!(
        compare_versions("20.0.1.256", "20.0.1.255"),
        Ordering::Greater
    );
    assert_eq!(compare_versions("20.0.1.255", "20.0.1.256"), Ordering::Less);
    assert_eq!(
        compare_versions("20.0.1.256", "20.0.1.256"),
        Ordering::Equal
    );
    assert_eq!(compare_versions("20.0.1", "20.0.1.0"), Ordering::Equal);
    assert_eq!(compare_versions("20.10", "20.9"), Ordering::Greater);
    assert_eq!(
        compare_versions("v20.0.1.256-beta3", "20.0.1.256"),
        Ordering::Equal
    );

    let older = check_for_update(&paths, "20.0.1.255").expect("check older");
    assert!(older.available);
    assert!(older.reason.contains("20.0.1.256"));
    assert!(
        !check_for_update(&paths, "20.0.1.256")
            .expect("check current")
            .available
    );
    assert!(
        !check_for_update(&paths, "20.0.2.0")
            .expect("check newer")
            .available
    );

    let versions = read_app_versions(&paths).expect("component versions");
    assert_eq!(versions.get("asc").map(String::as_str), Some("20.0.1.256"));
    assert_eq!(versions.get("db").map(String::as_str), Some("14.0.1.462"));

    // Trailing zeroes, leading `v` and pre-release suffixes are equivalent.
    for (current, expected_available) in [
        ("20.0.1.256", false),
        ("20.0.1.256.0", false),
        ("v20.0.1.256-beta.1", false),
        ("20.0.1", true),
        ("20.0.0.999", true),
        ("20.0.2", false),
    ] {
        let available = compare_versions(&manifest.version, current) == Ordering::Greater;
        assert_eq!(
            available, expected_available,
            "availability for current={current}"
        );
    }
}

struct FakeFetcher {
    data: Vec<u8>,
}

impl Fetcher for FakeFetcher {
    fn fetch(
        &self,
        _url: &str,
        start_at: u64,
        sink: &mut dyn Write,
    ) -> Result<FetchOutcome, UpdaterError> {
        let start = (start_at as usize).min(self.data.len());
        let bytes = &self.data[start..];
        sink.write_all(bytes)
            .map_err(|error| UpdaterError::Download(error.to_string()))?;
        Ok(FetchOutcome {
            bytes_written: bytes.len() as u64,
            total_size: Some(self.data.len() as u64),
            resumed: start_at > 0,
        })
    }
}

#[test]
fn updater_download_verifies_md5_and_rejects_a_mismatch() {
    let temp = tempfile::tempdir().unwrap();
    let payload = b"ASC-RS synthetic update payload\n";
    let digest = md5_hex(payload);
    assert_eq!(digest, "b2c7b354c869bf6ec6189330e0de9bef");

    let manifest = UpdateManifest {
        version: "20.0.2.1".into(),
        display_name: "Advanced SystemCare 20.0.2 Free".into(),
        app_name: "PatchSetup_A20".into(),
        url: "https://example.invalid/asc/patch.exe".into(),
        md5: digest.clone(),
        size: payload.len() as u64,
        info: "Synthetic end-to-end fixture".into(),
        pmt: "/S".into(),
        pmt2: "/S /NoRestart".into(),
    };

    let dest = temp.path().join("Update").join("patch.exe");
    let report = download_with_fetcher(
        &FakeFetcher {
            data: payload.to_vec(),
        },
        &manifest,
        &dest,
        |_| {},
    )
    .expect("verified download");
    assert!(report.verified);
    assert_eq!(report.md5, digest);
    assert_eq!(report.bytes, payload.len() as u64);
    assert_eq!(report.path, dest);
    assert_eq!(fs::read(&dest).unwrap(), payload);
    assert!(!part_path(&dest).exists(), ".part file was not promoted");

    let mut wrong = manifest.clone();
    wrong.md5 = "00000000000000000000000000000000".into();
    let mismatch_dest = temp.path().join("Update").join("wrong.exe");
    let error = download_with_fetcher(
        &FakeFetcher {
            data: payload.to_vec(),
        },
        &wrong,
        &mismatch_dest,
        |_| {},
    )
    .expect_err("wrong MD5 must fail");
    match error {
        UpdaterError::Md5Mismatch { expected, actual } => {
            assert_eq!(expected, "00000000000000000000000000000000");
            assert_eq!(actual, digest);
        }
        other => panic!("expected Md5Mismatch, got {other:?}"),
    }
    assert!(!mismatch_dest.exists());
    assert!(!part_path(&mismatch_dest).exists());
}
