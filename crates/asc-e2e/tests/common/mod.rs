//! Shared end-to-end fixture helpers.
//!
//! Every test copies `fixtures/` into a private temp directory before touching
//! it. Unix preserves symlinks; Windows materializes the known fixture aliases
//! without requiring symlink privileges. `fixtures/windows-root` keeps the same
//! `ASC_ROOT` layout the simulation uses (`appdata`, `locallow`,
//! `program-files`, `windows`, `install`, ...). `fixtures/` and `reference/`
//! are never written.

#![allow(dead_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use asc_clean::JunkScanner;
use asc_core::{AppConfig, AppPaths, Edition, FixContext, ScanContext, ScanSummary};
use asc_optimize::{DiskCheck, DiskDefrag, InternetBoost, RamCleaner, SystemOptimizer};
use asc_privacy::{PrivacyOptions, PrivacyScanner};
use asc_registry::{RegistryBackend, RegistryDefrag, RegistryScanner, RegistryView, SimRegistry};
use asc_scan::ScanEngine;
use asc_startup::StartupScanner;
use tempfile::TempDir;

static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn env_mutex() -> &'static Mutex<()> {
    ENV_LOCK.get_or_init(|| Mutex::new(()))
}

/// Serialise tests that mutate process-global environment variables.
pub fn env_lock() -> MutexGuard<'static, ()> {
    env_mutex()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

pub fn fixtures_dir() -> PathBuf {
    repo_root().join("fixtures")
}

pub fn resources_dir() -> PathBuf {
    repo_root().join("resources")
}

fn reference_dir() -> PathBuf {
    if let Some(root) = std::env::var_os("AEGIS_REFERENCE_ROOT") {
        return PathBuf::from(root);
    }
    let sibling = repo_root().join("..").join("iobit-reference");
    if sibling.is_dir() {
        sibling
    } else {
        repo_root().join("reference")
    }
}

/// True when the optional external reference corpus is available.
pub fn reference_available() -> bool {
    reference_install().is_dir()
}

/// Environment guard: restores (or removes) every variable it changed.
pub struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    pub fn set(vars: &[(&'static str, OsString)]) -> Self {
        let lock = env_lock();
        let saved = vars
            .iter()
            .map(|(name, _)| (*name, std::env::var_os(name)))
            .collect();
        for (name, value) in vars {
            std::env::set_var(name, value);
        }
        Self { _lock: lock, saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (name, previous) in self.saved.drain(..) {
            match previous {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

/// A private copy of `fixtures/` plus the `AppPaths` resolved for it.
pub struct Fixture {
    // Declared first so the environment is restored before the tempdir is
    // removed.
    _env: EnvGuard,
    pub temp: TempDir,
    pub root: PathBuf,
    pub paths: AppPaths,
}

impl Fixture {
    pub fn new() -> Self {
        // Keep the fixture outside the system temp directory: the startup
        // heuristics intentionally flag commands under `/tmp`, which would
        // turn every fixture autostart entry into a false positive.
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| repo_root().join("target"));
        let work_dir = target_dir.join("asc-e2e-work");
        fs::create_dir_all(&work_dir).expect("create e2e work directory");
        let work_dir = fs::canonicalize(&work_dir).expect("canonicalise e2e work directory");
        let temp = tempfile::Builder::new()
            .prefix("run-")
            .tempdir_in(&work_dir)
            .expect("create fixture tempdir");
        let copy = temp.path().join("fixtures");
        copy_fixture_tree(&fixtures_dir(), &copy, cfg!(windows))
            .expect("copy fixtures into tempdir");
        let root = fs::canonicalize(copy.join("windows-root")).expect("canonicalise fixture root");
        #[cfg(unix)]
        for (alias, target) in [("windows", "Windows"), ("programdata", "ProgramData")] {
            let link = root.join(alias);
            if fs::symlink_metadata(&link).is_err() && root.join(target).exists() {
                std::os::unix::fs::symlink(target, &link)
                    .expect("create lowercase fixture directory alias");
            }
        }
        assert!(
            root.join("install").is_dir(),
            "fixture install alias did not copy"
        );
        assert!(
            root.join("registry.json").exists(),
            "fixture registry.json symlink did not copy"
        );

        let user = root.join("Users").join("Test");
        let local = user.join("AppData").join("Local");
        let mut vars: Vec<(&'static str, OsString)> = vec![
            ("ASC_ROOT", root.clone().into_os_string()),
            ("ASC_INSTALL_DIR", root.join("install").into_os_string()),
            ("HOME", user.clone().into_os_string()),
            ("USERPROFILE", user.into_os_string()),
            ("TMPDIR", local.clone().into_os_string()),
            ("TEMP", local.clone().into_os_string()),
            ("TMP", local.into_os_string()),
        ];
        vars.sort_by_key(|(name, _)| *name);
        let env = EnvGuard::set(&vars);

        #[cfg(unix)]
        let mut paths = AppPaths::discover();
        #[cfg(not(unix))]
        let mut paths = layout_paths(&root);

        // `std::env::temp_dir()` resolves the `asc-rs -> Temp` fixture symlink.
        // Canonicalising keeps the cleaner away from symlink target checks and
        // makes all paths point at the copied tree.
        if let Ok(canonical) = fs::canonicalize(&paths.temp_dir) {
            paths.temp_dir = canonical;
        }

        assert!(
            paths.install_dir.starts_with(&root),
            "install_dir escaped the fixture: {}",
            paths.install_dir.display()
        );
        assert!(
            paths.data_dir.starts_with(&root),
            "data_dir escaped the fixture: {}",
            paths.data_dir.display()
        );
        assert!(
            paths.local_low_dir.starts_with(&root),
            "local_low_dir escaped the fixture: {}",
            paths.local_low_dir.display()
        );
        assert!(
            paths.temp_dir.starts_with(&root),
            "temp_dir {} escaped the fixture root {}",
            paths.temp_dir.display(),
            root.display()
        );

        Self {
            _env: env,
            temp,
            root,
            paths,
        }
    }

    pub fn user_root(&self) -> PathBuf {
        self.root.join("Users").join("Test")
    }

    pub fn local_app_data(&self) -> PathBuf {
        self.user_root().join("AppData").join("Local")
    }

    pub fn local_temp(&self) -> PathBuf {
        self.local_app_data().join("Temp")
    }

    /// `AppConfig::load` reads the copied `Main.ini` and `Ignore.ini`.
    pub fn config(&self) -> AppConfig {
        AppConfig::load(&self.paths)
    }

    pub fn scan_context(&self, deep: bool) -> ScanContext {
        let mut ctx = ScanContext::new(self.paths.clone(), self.config(), Edition::Free);
        ctx.deep = deep;
        ctx
    }

    pub fn fix_context(&self) -> FixContext {
        let mut ctx = FixContext::new(self.paths.clone(), self.config(), Edition::Free);
        ctx.backup = true;
        ctx.backup_dir = self.paths.backup_dir();
        ctx
    }

    pub fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let mut path = self.root.clone();
        for segment in relative.split(['/', '\\']).filter(|s| !s.is_empty()) {
            path.push(segment);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create planted file parent");
        }
        fs::write(&path, bytes).expect("write planted file");
        path
    }
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new()
    }
}

/// Manual layout used on non-Unix builds where `AppPaths::discover` ignores
/// `ASC_ROOT`.
fn layout_paths(root: &Path) -> AppPaths {
    let user = root.join("Users").join("Test");
    let appdata = user.join("AppData");
    let program_files_x86 = root.join("Program Files (x86)");
    AppPaths {
        install_dir: program_files_x86.join("IObit").join("Advanced SystemCare"),
        data_dir: appdata
            .join("Roaming")
            .join("IObit")
            .join("Advanced SystemCare"),
        local_low_dir: appdata
            .join("LocalLow")
            .join("IObit")
            .join("Advanced SystemCare"),
        common_app_data: root.join("ProgramData"),
        program_files: root.join("Program Files"),
        program_files_x86,
        windows_dir: root.join("Windows"),
        temp_dir: appdata.join("Local").join("Temp"),
        user_profile: user,
    }
}

/// Run every end-to-end scan module against the fixture.
///
/// Built-in `asc-scan` modules plus junk, registry fix/defrag, privacy,
/// startup and all five optimize modules. The registry backend is the
/// file-backed simulation located through `ASC_ROOT`, never the host registry.
pub fn full_scan(fixture: &Fixture, deep: bool) -> ScanSummary {
    let config = fixture.config();
    let mut ctx = ScanContext::new(fixture.paths.clone(), config.clone(), Edition::Free);
    ctx.deep = deep;

    let mut engine = ScanEngine::with_builtin_modules(ctx.clone());
    engine.register(Box::new(JunkScanner::new(
        fixture.paths.clone(),
        config.clone(),
    )));

    let registry_path = SimRegistry::path_for(&fixture.paths);
    assert_eq!(
        registry_path,
        fixture.root.join("registry.json"),
        "ASC_ROOT did not locate the simulated registry"
    );
    let backend = Arc::new(SimRegistry::open(&registry_path).expect("open fixture registry"));
    let backend: Arc<dyn RegistryBackend> = backend;
    engine.register(Box::new(
        RegistryScanner::with_backend(backend.clone()).with_views(vec![
            RegistryView::Default,
            RegistryView::Bit32,
            RegistryView::Bit64,
        ]),
    ));
    engine.register(Box::new(
        RegistryDefrag::with_backend(backend).with_min_slack(0),
    ));

    engine.register(Box::new(PrivacyScanner::with_options(PrivacyOptions {
        simulated_root: Some(fixture.user_root()),
        scan_real_browsers: false,
        include_windows_traces: true,
        include_bookmarks: false,
        include_passwords: true,
        max_profiles: 64,
    })));
    engine.register(Box::new(StartupScanner::with_simulation(
        fixture.root.join("startup.json"),
    )));

    // All five optimize modules, in the order the original pipeline runs them.
    engine.register(Box::new(InternetBoost::new()));
    engine.register(Box::new(SystemOptimizer::new()));
    engine.register(Box::new(DiskDefrag::new()));
    engine.register(Box::new(DiskCheck::new()));
    engine.register(Box::new(RamCleaner::new()));

    engine.scan_all()
}

/// The modules `full_scan` registers, in registration order.
pub fn expected_modules() -> Vec<asc_core::ModuleId> {
    use asc_core::ModuleId as M;
    vec![
        M::MalwareRemoval,
        M::ShortcutFix,
        M::HardwareHealth,
        M::SoftwareHealth,
        M::VulnerabilityFix,
        M::SystemSecurity,
        M::InternetSecurity,
        M::Reinforce,
        M::JunkFilesClean,
        M::RegistryFix,
        M::RegistryDefrag,
        M::PrivacySweep,
        M::StartupOptimize,
        M::InternetBoost,
        M::SystemOptimization,
        M::DiskDefrag,
        M::DiskCheck,
        M::RamClean,
    ]
}

/// Reference installation used by the read-only DB and updater tests.
pub fn reference_install() -> PathBuf {
    reference_dir().join("asc")
}

/// Copy the fixture tree, materializing the known aliases for Windows. Git for
/// Windows can check symlinks out as files containing only the relative target.
pub fn copy_fixture_tree(
    source: &Path,
    destination: &Path,
    materialize_aliases: bool,
) -> std::io::Result<()> {
    copy_tree(source, source, destination, materialize_aliases)
}

fn copy_tree(
    fixture_root: &Path,
    source: &Path,
    destination: &Path,
    materialize_aliases: bool,
) -> std::io::Result<()> {
    if materialize_aliases {
        if let Ok(relative) = source.strip_prefix(fixture_root) {
            // Match path components: the checked-in names use "/" but Windows
            // paths provided by read_dir() use backslashes.
            let aliases = [
                ("windows-root/appdata", "windows-root/Users/Test/AppData/Roaming"),
                ("windows-root/install", "windows-root/Program Files (x86)/IObit/Advanced SystemCare"),
                ("windows-root/locallow", "windows-root/Users/Test/AppData/LocalLow"),
                ("windows-root/program-files", "windows-root/Program Files"),
                ("windows-root/program-files-x86", "windows-root/Program Files (x86)"),
                ("windows-root/startup.json", "startup.json"),
                ("windows-root/Users/Test/AppData/Local/asc-rs", "windows-root/Users/Test/AppData/Local/Temp"),
                ("windows-root/Users/Test/AppData/Roaming/IObit/Advanced SystemCare/installed-apps.json", "installed-apps.json"),
                ("windows-root/Users/Test/AppData/Roaming/IObit/Advanced SystemCare/security-probe.json", "security-probe.json"),
            ];
            for (alias, target) in aliases {
                if relative == Path::new(alias) {
                    return copy_tree(fixture_root, &fixture_root.join(target), destination, true);
                }
            }
            if relative == Path::new("windows-root/Users/Test/AppData/Local/Temp/cache-link") {
                // This Unix-only fixture exercises skipping a symlink to user
                // documents. Never emulate it by copying the documents into Temp.
                return Ok(());
            }
        }
    }

    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        #[cfg(unix)]
        if !materialize_aliases {
            use std::os::unix::fs::symlink;

            let target = fs::read_link(source)?;
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            return symlink(target, destination);
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unexpected fixture symlink: {}", source.display()),
        ));
    }
    if metadata.is_dir() {
        fs::create_dir_all(destination)?;
        let mut entries = fs::read_dir(source)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            copy_tree(
                fixture_root,
                &entry.path(),
                &destination.join(entry.file_name()),
                materialize_aliases,
            )?;
        }
        return Ok(());
    }
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, destination)?;
    Ok(())
}
