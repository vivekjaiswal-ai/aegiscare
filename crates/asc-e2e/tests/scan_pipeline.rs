mod common;

use std::collections::BTreeSet;

use asc_core::model::{ModuleId, ScanResult, ScanSummary};
use asc_core::Category;

fn result(summary: &ScanSummary, module: ModuleId) -> &ScanResult {
    summary
        .results
        .iter()
        .find(|result| result.module == module)
        .unwrap_or_else(|| panic!("module {} missing from scan", module.key()))
}

#[test]
fn full_pipeline_reports_specific_and_self_consistent_results() {
    let fixture = common::Fixture::new();
    let paths = &fixture.paths;

    // Environment wiring: ASC_ROOT/ASC_INSTALL_DIR/HOME/TMPDIR all resolve
    // inside the private fixture copy.
    assert!(paths.install_dir.starts_with(&fixture.root));
    assert!(paths.data_dir.starts_with(&fixture.root));
    assert!(paths.local_low_dir.starts_with(&fixture.root));
    assert!(paths.temp_dir.starts_with(&fixture.root));
    assert_eq!(
        asc_registry::SimRegistry::path_for(paths),
        fixture.root.join("registry.json")
    );
    assert_eq!(
        paths.data_dir.canonicalize().unwrap(),
        fixture
            .root
            .join("Users/Test/AppData/Roaming/IObit/Advanced SystemCare")
            .canonicalize()
            .unwrap()
    );

    // Main.ini from the fixture drives the configuration.
    let config = fixture.config();
    assert_eq!(config.language, "English");
    assert_eq!(config.auto_clean_num, 150);
    assert_eq!(config.auto_clean_size, 524_288_000);

    // Plant a file instead of relying on volatile fixture contents (fixtures
    // are regenerated and other tests may sweep them).
    let planted = fixture.write(
        "Users/Test/AppData/Local/Temp/e2e-scan-planted.tmp",
        &[0x5Au8; 128],
    );
    // The fixture hosts file is synthetic evidence; write a deterministic
    // hijack line into the copy so the malware module has a stable finding.
    fixture.write(
        "Windows/System32/drivers/etc/hosts",
        b"# e2e hosts fixture\n127.0.0.1 localhost\n0.0.0.0 ads.example.invalid\n\
          203.0.113.66 update.microsoft.com\n# 203.0.113.66 windowsupdate.microsoft.com\n",
    );

    let summary = common::full_scan(&fixture, true);

    assert!(
        summary.results.len() >= common::expected_modules().len(),
        "expected at least {} module results, got {}: {:?}",
        common::expected_modules().len(),
        summary.results.len(),
        summary
            .results
            .iter()
            .map(|result| result.module.key())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        summary
            .results
            .iter()
            .map(|result| result.module)
            .collect::<BTreeSet<_>>()
            .len(),
        summary.results.len(),
        "module ids must be unique"
    );
    for module in common::expected_modules() {
        let found = result(&summary, module);
        assert!(
            found.error.is_none(),
            "module {} failed: {:?}",
            module.key(),
            found.error
        );
    }

    // Counts and byte totals must match the item vectors exactly.
    let mut total_problems = 0u64;
    let mut total_bytes = 0u64;
    for result in &summary.results {
        assert_eq!(
            result.problems,
            result
                .items
                .iter()
                .map(|item| item.weight.max(1))
                .sum::<u64>(),
            "{} problems counter disagrees with its items",
            result.module.key()
        );
        assert_eq!(
            result.bytes,
            result.items.iter().map(|item| item.size).sum::<u64>(),
            "{} byte counter disagrees with its items",
            result.module.key()
        );
        assert_eq!(
            result
                .items
                .iter()
                .filter(|item| item.id.is_empty())
                .count(),
            0,
            "{} emitted an item without a stable id",
            result.module.key()
        );
        total_problems += result.problems;
        total_bytes += result.bytes;
    }
    assert_eq!(summary.total_problems, total_problems);
    assert_eq!(summary.total_bytes, total_bytes);
    assert!(summary.deep);

    // counts() mirrors GetCleanedCount/GetOptimizedCount/GetSecurityCount.
    let mut cleaned = 0u64;
    let mut optimized = 0u64;
    let mut security = 0u64;
    for result in &summary.results {
        match result.module.category() {
            Category::Clean => cleaned += result.problems,
            Category::Optimize => optimized += result.problems,
            Category::Security => security += result.problems,
            Category::Toolbox => {}
        }
    }
    assert_eq!(summary.counts(), (cleaned, optimized, security));
    assert!(cleaned > 0, "clean category should have findings");
    assert!(optimized > 0, "optimize category should have findings");
    assert!(security > 0, "security category should have findings");
    assert_eq!(
        summary.log_line(),
        format!("CleanedCount({cleaned}) OptimizedCount({optimized}) SecurityCount({security})")
    );

    // Spot checks across module families.
    let junk = result(&summary, ModuleId::JunkFilesClean);
    assert!(junk.problems >= 1, "junk findings: {}", junk.problems);
    assert!(
        junk.items
            .iter()
            .any(|item| item.path.as_deref() == Some(planted.as_path())),
        "planted temp file was not scanned"
    );

    let registry = result(&summary, ModuleId::RegistryFix);
    assert!(
        registry.problems >= 10,
        "registry findings: {}",
        registry.problems
    );
    let registry_categories: BTreeSet<&str> = registry
        .items
        .iter()
        .filter_map(|item| item.metadata.get("category").map(String::as_str))
        .collect();
    for expected in [
        "file_association",
        "shared_dll",
        "startup_entry",
        "uninstall_entry",
        "app_path",
        "com_component",
        "mui_cache",
        "help_file",
        "obsolete_software",
    ] {
        assert!(
            registry_categories.contains(expected),
            "registry category {expected} missing; found {registry_categories:?}"
        );
    }

    let privacy = result(&summary, ModuleId::PrivacySweep);
    let browsers: BTreeSet<&str> = privacy
        .items
        .iter()
        .filter_map(|item| item.metadata.get("browser").map(String::as_str))
        .collect();
    assert!(
        browsers.contains("Google Chrome"),
        "Chrome profile not swept: {browsers:?}"
    );
    assert!(
        browsers.contains("Mozilla Firefox"),
        "Firefox profile not swept: {browsers:?}"
    );
    assert!(
        privacy
            .items
            .iter()
            .any(|item| item.metadata.get("trace_kind").map(String::as_str) == Some("history")),
        "no browser history trace was reported"
    );

    let startup = result(&summary, ModuleId::StartupOptimize);
    assert!(
        startup.problems >= 10,
        "startup findings: {}",
        startup.problems
    );

    let malware = result(&summary, ModuleId::MalwareRemoval);
    assert!(
        malware
            .items
            .iter()
            .any(|item| item.title.contains("update.microsoft.com")),
        "hosts hijack was not reported by the malware module"
    );

    let system_security = result(&summary, ModuleId::SystemSecurity);
    assert!(system_security
        .items
        .iter()
        .any(|item| item.title == "Windows Firewall"));
    assert!(system_security
        .items
        .iter()
        .any(|item| item.title == "SMBv1 protocol"));

    let vuln = result(&summary, ModuleId::VulnerabilityFix);
    assert!(vuln
        .items
        .iter()
        .any(|item| item.title.contains("2 missing Windows update")));
}
