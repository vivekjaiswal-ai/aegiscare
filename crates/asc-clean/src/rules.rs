//! Junk-file locations: data-driven pack plus built-in fallback.
//!
//! The scanner prefers the original clean-room pack at
//! `resources/rules/junk.json` (or `<ASC_RULES_DIR>/junk.json`). The pack is
//! located, in order, through:
//!
//! 1. `ASC_RULES_DIR` (a rules directory, a resources directory, or the JSON
//!    file itself);
//! 2. `<AppPaths::resources_dir()>/rules/junk.json`.
//!
//! A missing or invalid pack falls back to the built-in [`RULE_SPECS`] table
//! below, so a damaged install still produces a usable scan. JSON always wins
//! over the built-in table when it loads successfully; the built-in table is
//! never merged with pack rules.
//!
//! Pack paths use `/`, may contain `*` directory segments and are expanded
//! with [`AppPaths::expand`]. Include/exclude globs are relative to each rule
//! root: a pattern without `/` matches the file name at any depth, while a
//! pattern with `/` matches the relative path (`*` within one segment, `**`
//! across segments). Loaders reject globs that escape the root, out-of-range
//! ages/depths and path templates that climb more than one level above their
//! anchor.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use asc_core::{AppPaths, AscError, Result, Risk};
use serde::Deserialize;

use crate::category::JunkCategory;
use crate::recycle;

/// What a rule matches at its root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JunkRuleKind {
    /// Every regular file below the root (optionally filtered by patterns).
    Files,
    /// The root itself, which is a single file (for example `MEMORY.DMP`).
    SingleFile,
    /// Directories below the root whose name matches a pattern. Each match is
    /// emitted as a single `DeleteDirectory` item including its subtree.
    Directories,
    /// The root itself is one directory item (for example `Windows.old`).
    WholeRoot,
    /// One aggregate item handled through the Shell recycle-bin API.
    RecycleBin,
}

/// A fully resolved junk rule.
#[derive(Debug, Clone)]
pub struct JunkRule {
    /// Stable rule identifier (not the `ProblemItem` id, which also includes
    /// the concrete path).
    pub id: String,
    pub category: JunkCategory,
    pub root: PathBuf,
    pub kind: JunkRuleKind,
    /// Relative include globs for `Files`/`Directories`; empty means every
    /// file/directory below the root. A pattern without `/` matches a file
    /// name at any depth.
    pub patterns: Vec<String>,
    /// Relative exclude globs. Applied after `patterns` and always wins.
    pub exclude: Vec<String>,
    /// Maximum number of directory levels below `root`. `0` means only the
    /// entries directly inside `root`.
    pub max_depth: usize,
    /// Minimum file age from the pack's `age_days`. `None` disables the gate.
    pub min_age: Option<Duration>,
    /// Rule-level risk. `None` keeps the category default.
    pub risk: Option<Risk>,
    /// Pack-provided user-facing explanation. `None` uses the category text.
    pub description: Option<String>,
    /// True when the rule targets user-owned directories (e.g. `~/Downloads`)
    /// and must require explicit opt-in/selection before scanning or deleting.
    pub opt_in: bool,
}

impl JunkRule {
    pub fn new(
        id: impl Into<String>,
        category: JunkCategory,
        root: impl Into<PathBuf>,
        kind: JunkRuleKind,
    ) -> Self {
        Self {
            id: id.into(),
            category,
            root: root.into(),
            kind,
            patterns: Vec::new(),
            exclude: Vec::new(),
            max_depth: 0,
            min_age: None,
            risk: None,
            description: None,
            opt_in: false,
        }
    }

    pub fn with_patterns(mut self, patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.patterns = patterns.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_exclude(mut self, patterns: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.exclude = patterns.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }

    pub fn with_min_age(mut self, age: Option<Duration>) -> Self {
        self.min_age = age;
        self
    }

    pub fn with_risk(mut self, risk: Option<Risk>) -> Self {
        self.risk = risk;
        self
    }

    pub fn with_description(mut self, description: Option<String>) -> Self {
        self.description = description;
        self
    }

    pub fn with_opt_in(mut self, opt_in: bool) -> Self {
        self.opt_in = opt_in;
        self
    }

    /// Risk used for findings, preferring the rule override.
    pub fn effective_risk(&self) -> Risk {
        self.risk.unwrap_or_else(|| self.category.risk())
    }

    /// Description used for findings, preferring the pack text.
    pub fn effective_description(&self) -> &str {
        self.description
            .as_deref()
            .unwrap_or_else(|| self.category.description())
    }

    /// Relative path below the rule root, using `/` separators.
    pub fn relative_path(&self, path: &Path) -> Option<String> {
        let relative = path.strip_prefix(&self.root).ok()?;
        let mut out = String::new();
        for component in relative.components() {
            if !out.is_empty() {
                out.push('/');
            }
            out.push_str(&component.as_os_str().to_string_lossy());
        }
        Some(out)
    }

    /// True when a file under this rule is included and not excluded.
    pub fn matches_file(&self, path: &Path) -> bool {
        let Some(relative) = self.relative_path(path) else {
            return false;
        };
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.includes(&relative, &name) && !self.is_excluded(path)
    }

    /// True when a directory under this rule matches its name patterns.
    pub fn matches_directory(&self, path: &Path) -> bool {
        let Some(relative) = self.relative_path(path) else {
            return false;
        };
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.includes(&relative, &name)
    }

    /// True when the path is excluded by a relative path or a name glob.
    pub fn is_excluded(&self, path: &Path) -> bool {
        let Some(relative) = self.relative_path(path) else {
            return false;
        };
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.exclude.iter().any(|pattern| {
            if pattern.contains('/') {
                matches_glob(pattern, &relative)
            } else {
                matches_pattern(pattern, &name)
            }
        })
    }

    fn includes(&self, relative: &str, name: &str) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        self.patterns.iter().any(|pattern| {
            if pattern.contains('/') {
                matches_glob(pattern, relative)
            } else {
                matches_pattern(pattern, name)
            }
        })
    }

    /// The stricter of the rule age and the global scan option.
    pub fn required_age(&self, global: Option<Duration>) -> Option<Duration> {
        match (self.min_age, global) {
            (Some(rule), Some(global)) => Some(rule.max(global)),
            (Some(rule), None) => Some(rule),
            (None, global) => global,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum RuleBase {
    Temp,
    Windows,
    WindowsParent,
    LocalAppData,
    RoamingAppData,
    ProgramData,
    UserProfile,
}

struct RuleSpec {
    id: &'static str,
    category: JunkCategory,
    base: RuleBase,
    rel: &'static str,
    kind: JunkRuleKind,
    patterns: &'static [&'static str],
    depth: usize,
}

/// The junk rules table. `rel` uses `/` as separator and may contain a `*`
/// component, which is expanded against the filesystem (for example every
/// Chrome profile below `User Data/`).
const RULE_SPECS: &[RuleSpec] = &[
    // ---- old installers (first so setup packages are categorised as such) --
    RuleSpec {
        id: "installers.temp",
        category: JunkCategory::Installers,
        base: RuleBase::Temp,
        rel: "",
        kind: JunkRuleKind::Files,
        patterns: &[
            "*.msi",
            "*.msp",
            "*.msu",
            "*.cab",
            "setup*.exe",
            "*installer*.exe",
        ],
        depth: 3,
    },
    // ---- temporary files -------------------------------------------------
    RuleSpec {
        id: "temp.user",
        category: JunkCategory::Temp,
        base: RuleBase::Temp,
        rel: "",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 8,
    },
    RuleSpec {
        id: "temp.windows",
        category: JunkCategory::Temp,
        base: RuleBase::Windows,
        rel: "Temp",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 6,
    },
    RuleSpec {
        id: "temp.local_app_data",
        category: JunkCategory::Temp,
        base: RuleBase::LocalAppData,
        rel: "Temp",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 6,
    },
    // ---- browser caches --------------------------------------------------
    RuleSpec {
        id: "browser.chrome.cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Google/Chrome/User Data/*/Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.chrome.code_cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Google/Chrome/User Data/*/Code Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.chrome.gpu_cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Google/Chrome/User Data/*/GPUCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.edge.cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Edge/User Data/*/Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.edge.code_cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Edge/User Data/*/Code Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.edge.gpu_cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Edge/User Data/*/GPUCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.brave.cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "BraveSoftware/Brave-Browser/User Data/*/Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.vivaldi.cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Vivaldi/User Data/*/Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.opera.cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Opera Software/Opera Stable/Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "browser.firefox.cache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Mozilla/Firefox/Profiles/*/cache2",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 3,
    },
    RuleSpec {
        id: "browser.inetcache",
        category: JunkCategory::BrowserCache,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Windows/INetCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 6,
    },
    // ---- Windows Update cache -------------------------------------------
    RuleSpec {
        id: "windows_update.download",
        category: JunkCategory::WindowsUpdate,
        base: RuleBase::Windows,
        rel: "SoftwareDistribution/Download",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 6,
    },
    RuleSpec {
        id: "windows_update.logs",
        category: JunkCategory::WindowsUpdate,
        base: RuleBase::Windows,
        rel: "SoftwareDistribution/Logs",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    // ---- log files -------------------------------------------------------
    RuleSpec {
        id: "logs.windows",
        category: JunkCategory::Logs,
        base: RuleBase::Windows,
        rel: "Logs",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "logs.system32",
        category: JunkCategory::Logs,
        base: RuleBase::Windows,
        rel: "System32/LogFiles",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 6,
    },
    RuleSpec {
        id: "logs.panther",
        category: JunkCategory::Logs,
        base: RuleBase::Windows,
        rel: "Panther",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 6,
    },
    RuleSpec {
        id: "logs.debug",
        category: JunkCategory::Logs,
        base: RuleBase::Windows,
        rel: "debug",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    // ---- crash dumps -----------------------------------------------------
    RuleSpec {
        id: "dumps.minidump",
        category: JunkCategory::Dumps,
        base: RuleBase::Windows,
        rel: "Minidump",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 2,
    },
    RuleSpec {
        id: "dumps.live_kernel_reports",
        category: JunkCategory::Dumps,
        base: RuleBase::Windows,
        rel: "LiveKernelReports",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "dumps.memory_dmp",
        category: JunkCategory::Dumps,
        base: RuleBase::Windows,
        rel: "MEMORY.DMP",
        kind: JunkRuleKind::SingleFile,
        patterns: &[],
        depth: 0,
    },
    RuleSpec {
        id: "dumps.crash_dumps",
        category: JunkCategory::Dumps,
        base: RuleBase::LocalAppData,
        rel: "CrashDumps",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 3,
    },
    RuleSpec {
        id: "dumps.wer_queue",
        category: JunkCategory::Dumps,
        base: RuleBase::ProgramData,
        rel: "Microsoft/Windows/WER/ReportQueue",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "dumps.wer_archive",
        category: JunkCategory::Dumps,
        base: RuleBase::ProgramData,
        rel: "Microsoft/Windows/WER/ReportArchive",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "dumps.wer_user_queue",
        category: JunkCategory::Dumps,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Windows/WER/ReportQueue",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "dumps.wer_user_archive",
        category: JunkCategory::Dumps,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Windows/WER/ReportArchive",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    // ---- thumbnails ------------------------------------------------------
    RuleSpec {
        id: "thumbnails.explorer",
        category: JunkCategory::Thumbnails,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Windows/Explorer",
        kind: JunkRuleKind::Files,
        patterns: &["thumbcache_*.db"],
        depth: 1,
    },
    RuleSpec {
        id: "thumbnails.local_service",
        category: JunkCategory::Thumbnails,
        base: RuleBase::Windows,
        rel: "ServiceProfiles/LocalService/AppData/Local/Microsoft/Windows/Explorer",
        kind: JunkRuleKind::Files,
        patterns: &["thumbcache_*.db"],
        depth: 2,
    },
    // ---- prefetch --------------------------------------------------------
    RuleSpec {
        id: "prefetch.pf",
        category: JunkCategory::Prefetch,
        base: RuleBase::Windows,
        rel: "Prefetch",
        kind: JunkRuleKind::Files,
        patterns: &["*.pf"],
        depth: 0,
    },
    // ---- Microsoft Store / Windows app caches ---------------------------
    RuleSpec {
        id: "store.packages",
        category: JunkCategory::StoreCache,
        base: RuleBase::LocalAppData,
        rel: "Packages",
        kind: JunkRuleKind::Directories,
        patterns: &["LocalCache", "TempState"],
        depth: 2,
    },
    RuleSpec {
        id: "store.webcache",
        category: JunkCategory::StoreCache,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Windows/WebCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 3,
    },
    RuleSpec {
        id: "store.cache",
        category: JunkCategory::StoreCache,
        base: RuleBase::LocalAppData,
        rel: "Microsoft/Windows/Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 3,
    },
    // ---- delivery optimization ------------------------------------------
    RuleSpec {
        id: "delivery.windows",
        category: JunkCategory::DeliveryOptimization,
        base: RuleBase::Windows,
        rel: "SoftwareDistribution/DeliveryOptimization",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 6,
    },
    RuleSpec {
        id: "delivery.network_service",
        category: JunkCategory::DeliveryOptimization,
        base: RuleBase::Windows,
        rel: "ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 6,
    },
    RuleSpec {
        id: "delivery.downloader",
        category: JunkCategory::DeliveryOptimization,
        base: RuleBase::ProgramData,
        rel: "Microsoft/Network/Downloader",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    // ---- recent documents ------------------------------------------------
    RuleSpec {
        id: "recent.roaming",
        category: JunkCategory::Recent,
        base: RuleBase::RoamingAppData,
        rel: "Microsoft/Windows/Recent",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 1,
    },
    // ---- font cache ------------------------------------------------------
    RuleSpec {
        id: "fonts.local_app_data",
        category: JunkCategory::FontCache,
        base: RuleBase::LocalAppData,
        rel: "FontCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 2,
    },
    RuleSpec {
        id: "fonts.local_service",
        category: JunkCategory::FontCache,
        base: RuleBase::Windows,
        rel: "ServiceProfiles/LocalService/AppData/Local/FontCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 2,
    },
    RuleSpec {
        id: "fonts.fntcache",
        category: JunkCategory::FontCache,
        base: RuleBase::Windows,
        rel: "System32/FNTCACHE.DAT",
        kind: JunkRuleKind::SingleFile,
        patterns: &[],
        depth: 0,
    },
    // ---- previous Windows installation ----------------------------------
    RuleSpec {
        id: "old_windows.root",
        category: JunkCategory::OldWindows,
        base: RuleBase::WindowsParent,
        rel: "Windows.old",
        kind: JunkRuleKind::WholeRoot,
        patterns: &[],
        depth: 0,
    },
    // ---- GPU shader caches (DirectX / NVIDIA / AMD) ----------------------
    RuleSpec {
        id: "shader.directx",
        category: JunkCategory::ShaderCache,
        base: RuleBase::LocalAppData,
        rel: "D3DSCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "shader.nvidia_dx",
        category: JunkCategory::ShaderCache,
        base: RuleBase::LocalAppData,
        rel: "NVIDIA/DXCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "shader.nvidia_gl",
        category: JunkCategory::ShaderCache,
        base: RuleBase::LocalAppData,
        rel: "NVIDIA/GLCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "shader.amd_dx",
        category: JunkCategory::ShaderCache,
        base: RuleBase::LocalAppData,
        rel: "AMD/DxCache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    // ---- developer caches ------------------------------------------------
    RuleSpec {
        id: "dev.cargo.registry_cache",
        category: JunkCategory::DeveloperCache,
        base: RuleBase::UserProfile,
        rel: ".cargo/registry/cache",
        kind: JunkRuleKind::Files,
        patterns: &["*.crate"],
        depth: 3,
    },
    RuleSpec {
        id: "dev.npm.cache",
        category: JunkCategory::DeveloperCache,
        base: RuleBase::LocalAppData,
        rel: "npm-cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 5,
    },
    RuleSpec {
        id: "dev.pip.cache",
        category: JunkCategory::DeveloperCache,
        base: RuleBase::LocalAppData,
        rel: "pip/Cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 5,
    },
    RuleSpec {
        id: "dev.uv.cache",
        category: JunkCategory::DeveloperCache,
        base: RuleBase::LocalAppData,
        rel: "uv/cache",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 5,
    },
    RuleSpec {
        id: "dev.gradle.caches",
        category: JunkCategory::DeveloperCache,
        base: RuleBase::UserProfile,
        rel: ".gradle/caches",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 5,
    },
    RuleSpec {
        id: "dev.go.build_cache",
        category: JunkCategory::DeveloperCache,
        base: RuleBase::LocalAppData,
        rel: "go-build",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    // ---- package manager, container, journal & core dump rules -----------
    RuleSpec {
        id: "pkg.cache",
        category: JunkCategory::PackageManagerCache,
        base: RuleBase::ProgramData,
        rel: "Package Cache",
        kind: JunkRuleKind::Files,
        patterns: &["*.msi", "*.cab", "*.exe", "*.deb", "*.rpm"],
        depth: 4,
    },
    RuleSpec {
        id: "container.cache",
        category: JunkCategory::ContainerCache,
        base: RuleBase::ProgramData,
        rel: "Docker/tmp",
        kind: JunkRuleKind::Files,
        patterns: &[],
        depth: 4,
    },
    RuleSpec {
        id: "journal.rotated",
        category: JunkCategory::SystemJournal,
        base: RuleBase::Windows,
        rel: "Logs/Journal",
        kind: JunkRuleKind::Files,
        patterns: &["*.journal~", "*.gz", "*.old"],
        depth: 3,
    },
    RuleSpec {
        id: "coredump.files",
        category: JunkCategory::CoreDump,
        base: RuleBase::LocalAppData,
        rel: "CoreDumps",
        kind: JunkRuleKind::Files,
        patterns: &["core.*", "*.core", "*.dmp"],
        depth: 2,
    },
];

impl RuleBase {
    fn resolve(self, paths: &AppPaths) -> Option<PathBuf> {
        match self {
            RuleBase::Temp => Some(paths.temp_dir.clone()),
            RuleBase::Windows => Some(paths.windows_dir.clone()),
            RuleBase::WindowsParent => paths.windows_dir.parent().map(Path::to_path_buf),
            RuleBase::LocalAppData => Some(local_app_data(paths)),
            RuleBase::RoamingAppData => Some(roaming_app_data(paths)),
            RuleBase::ProgramData => Some(paths.common_app_data.clone()),
            RuleBase::UserProfile => Some(paths.user_profile.clone()),
        }
    }
}

#[cfg(windows)]
fn local_app_data(paths: &AppPaths) -> PathBuf {
    if paths.is_native() {
        if let Some(dir) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(dir);
        }
    }
    paths.user_profile.join("AppData").join("Local")
}

#[cfg(not(windows))]
fn local_app_data(paths: &AppPaths) -> PathBuf {
    let host_profile = paths.user_profile.join("AppData").join("Local");
    if host_profile.exists() {
        return host_profile;
    }
    simulated_profile(paths)
        .map(|profile| profile.join("AppData").join("Local"))
        .unwrap_or(host_profile)
}

#[cfg(windows)]
fn roaming_app_data(paths: &AppPaths) -> PathBuf {
    if paths.is_native() {
        if let Some(dir) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(dir);
        }
    }
    paths.user_profile.join("AppData").join("Roaming")
}

#[cfg(not(windows))]
fn roaming_app_data(paths: &AppPaths) -> PathBuf {
    let host_profile = paths.user_profile.join("AppData").join("Roaming");
    if host_profile.exists() {
        return host_profile;
    }
    simulated_profile(paths)
        .map(|profile| profile.join("AppData").join("Roaming"))
        .unwrap_or(host_profile)
}

/// First `Users/*` directory below the simulated Windows layout root
/// (`<ASC_ROOT>/windows` -> `<ASC_ROOT>/Users/...`).
#[cfg(not(windows))]
fn simulated_profile(paths: &AppPaths) -> Option<PathBuf> {
    let root = paths.windows_dir.parent()?;
    for users_name in ["Users", "users"] {
        let users = root.join(users_name);
        let Ok(entries) = std::fs::read_dir(&users) else {
            continue;
        };
        let mut candidates: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_type()
                    .map(|t| t.is_dir() && !t.is_symlink())
                    .unwrap_or(false)
            })
            .map(|entry| entry.path())
            .collect();
        candidates.sort();
        if let Some(profile) = candidates.into_iter().next() {
            return Some(profile);
        }
    }
    None
}

/// Resolve the full rules table for a platform layout.
pub fn junk_rules(paths: &AppPaths) -> Vec<JunkRule> {
    #[cfg(not(windows))]
    if paths.is_native() {
        return dedup_rules(native_junk_rules(paths));
    }

    let mut rules = Vec::new();
    for spec in RULE_SPECS {
        let Some(base) = spec.base.resolve(paths) else {
            continue;
        };
        for root in expand_relative(&base, spec.rel) {
            rules.push(JunkRule {
                id: spec.id.to_string(),
                category: spec.category,
                root,
                kind: spec.kind,
                patterns: spec.patterns.iter().map(|s| s.to_string()).collect(),
                exclude: Vec::new(),
                max_depth: spec.depth,
                min_age: None,
                risk: None,
                description: None,
                opt_in: false,
            });
        }
    }
    // Portable builds keep a simulated Windows layout below ASC_ROOT; also
    // scan `<ASC_ROOT>/temp` when it is distinct from the host temp dir.
    #[cfg(not(windows))]
    if let Some(root) = paths.windows_dir.parent() {
        let simulated_temp = root.join("temp");
        if simulated_temp != paths.temp_dir {
            rules.push(
                JunkRule::new(
                    "temp.simulated_root",
                    JunkCategory::Temp,
                    simulated_temp,
                    JunkRuleKind::Files,
                )
                .with_max_depth(8),
            );
        }
    }

    rules.extend(recycle_rules(paths));
    dedup_rules(rules)
}

/// A wildcard expansion must not yield the same location twice.
fn dedup_rules(rules: Vec<JunkRule>) -> Vec<JunkRule> {
    let mut seen = HashSet::new();
    let mut rules = rules;
    rules.retain(|rule| {
        seen.insert((
            rule.category,
            rule.root.clone(),
            rule.kind,
            rule.patterns.join("|"),
        ))
    });
    rules
}

/// Native Linux/macOS junk locations.
///
/// These rules are intentionally conservative: caches, temporary files and
/// trash only. Application configuration is scanned for stale `.old`, `.bak`
/// and `.tmp` files, never for live configuration, keyrings or sockets.
#[cfg(not(windows))]
pub(crate) fn native_junk_rules(paths: &AppPaths) -> Vec<JunkRule> {
    let mut rules = Vec::new();
    let cache_root = paths.user_cache_root();
    let config_root = paths.user_config_root();
    let data_root = paths.user_data_root();

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut temp_roots = vec![paths.temp_dir.clone()];
        if paths.temp_dir != Path::new("/tmp") {
            temp_roots.push(PathBuf::from("/tmp"));
        }
        for (index, root) in temp_roots.into_iter().enumerate() {
            rules.push(
                JunkRule::new(
                    format!("native.temp.top.{index}"),
                    JunkCategory::Temp,
                    root,
                    JunkRuleKind::Files,
                )
                .with_max_depth(0)
                .with_min_age(Some(Duration::from_secs(3 * 86_400)))
                .with_exclude([
                    "*.sock",
                    "*.socket",
                    ".keep",
                    ".X*-lock",
                    "systemd-private-*",
                    "snap-private-tmp*",
                    "ssh-*",
                ]),
            );
        }

        rules.push(
            JunkRule::new(
                "native.cache.user",
                JunkCategory::Temp,
                cache_root.clone(),
                JunkRuleKind::Files,
            )
            .with_max_depth(4)
            .with_min_age(Some(Duration::from_secs(86_400)))
            .with_exclude([
                "keyrings", "pki", "gnupg", ".gnupg", "*.sock", "*.socket", ".keep", "*.lock",
            ]),
        );

        for (id, relative) in [
            ("native.browser.chrome.cache", "google-chrome/*/Cache"),
            (
                "native.browser.chrome.code_cache",
                "google-chrome/*/Code Cache",
            ),
            ("native.browser.chromium.cache", "chromium/*/Cache"),
            ("native.browser.edge.cache", "microsoft-edge/*/Cache"),
            ("native.browser.brave.cache", "brave-browser/*/Cache"),
            ("native.browser.vivaldi.cache", "vivaldi/*/Cache"),
            ("native.browser.opera.cache", "opera/*/Cache"),
            ("native.browser.firefox.cache", "mozilla/firefox/*/cache2"),
            ("native.browser.thunderbird.cache", "thunderbird/*/cache2"),
        ] {
            for root in expand_relative(&cache_root, relative) {
                rules.push(
                    JunkRule::new(id, JunkCategory::BrowserCache, root, JunkRuleKind::Files)
                        .with_max_depth(5)
                        .with_exclude(["*.sock", "*.socket", ".keep", "*.lock"]),
                );
            }
        }

        rules.push(
            JunkRule::new(
                "native.trash",
                JunkCategory::RecycleBin,
                data_root.join("Trash").join("files"),
                JunkRuleKind::RecycleBin,
            )
            .with_description(Some(
                "Files in the freedesktop trash waiting to be emptied".to_string(),
            )),
        );

        rules.push(
            JunkRule::new(
                "native.config.leftovers",
                JunkCategory::Leftovers,
                config_root.clone(),
                JunkRuleKind::Files,
            )
            .with_patterns(["*.old", "*.bak", "*.tmp"])
            .with_max_depth(4)
            .with_min_age(Some(Duration::from_secs(7 * 86_400)))
            .with_exclude([
                "keyrings", "pki", "gnupg", ".gnupg", "*.sock", "*.socket", ".keep", "*.lock",
            ]),
        );

        // Developer caches on Linux.
        for (id, root, patterns, depth) in [
            (
                "native.dev.cargo",
                paths.user_profile.join(".cargo/registry/cache"),
                vec!["*.crate"],
                3usize,
            ),
            (
                "native.dev.npm",
                paths.user_profile.join(".npm/_cacache"),
                vec![],
                5,
            ),
            ("native.dev.pnpm", cache_root.join("pnpm"), vec![], 5),
            ("native.dev.yarn", cache_root.join("yarn"), vec![], 5),
            ("native.dev.pip", cache_root.join("pip"), vec![], 5),
            ("native.dev.uv", cache_root.join("uv"), vec![], 5),
            (
                "native.dev.gradle",
                paths.user_profile.join(".gradle/caches"),
                vec![],
                5,
            ),
            (
                "native.dev.maven",
                paths.user_profile.join(".m2/repository"),
                vec!["*.lastUpdated", "*.tmp"],
                6,
            ),
            (
                "native.dev.go_build",
                cache_root.join("go-build"),
                vec![],
                4,
            ),
            (
                "native.dev.pycache",
                cache_root.join("pycache"),
                vec!["*.pyc", "*.pyo"],
                5,
            ),
        ] {
            rules.push(
                JunkRule::new(id, JunkCategory::DeveloperCache, root, JunkRuleKind::Files)
                    .with_patterns(patterns)
                    .with_max_depth(depth)
                    .with_exclude(["*.lock", ".keep"]),
            );
        }

        // GPU shader caches on Linux.
        for (id, root) in [
            ("native.shader.mesa", cache_root.join("mesa_shader_cache")),
            ("native.shader.nvidia", cache_root.join("nvidia/GLCache")),
            ("native.shader.amd", cache_root.join("AMD")),
        ] {
            rules.push(
                JunkRule::new(id, JunkCategory::ShaderCache, root, JunkRuleKind::Files)
                    .with_max_depth(4)
                    .with_exclude(["*.lock", ".keep"]),
            );
        }

        // Linux & B2B Server cleaners: package manager caches, rotated logs,
        // journal archives, container temp, stale `/var/tmp`, and core dumps.
        for (id, root, patterns) in [
            (
                "server.pkg.apt",
                PathBuf::from("/var/cache/apt/archives"),
                vec!["*.deb"],
            ),
            (
                "server.pkg.dnf",
                PathBuf::from("/var/cache/dnf"),
                vec!["*.rpm", "*.solv", "*.xml.gz"],
            ),
            (
                "server.pkg.pacman",
                PathBuf::from("/var/cache/pacman/pkg"),
                vec!["*.pkg.tar.*"],
            ),
            (
                "server.pkg.zypper",
                PathBuf::from("/var/cache/zypp/packages"),
                vec!["*.rpm"],
            ),
            (
                "server.pkg.apk",
                PathBuf::from("/var/cache/apk"),
                vec!["*.apk"],
            ),
        ] {
            rules.push(
                JunkRule::new(
                    id,
                    JunkCategory::PackageManagerCache,
                    root,
                    JunkRuleKind::Files,
                )
                .with_patterns(patterns)
                .with_max_depth(4)
                .with_exclude(["lock", "*.lock", "partial"]),
            );
        }

        rules.push(
            JunkRule::new(
                "server.logs.rotated",
                JunkCategory::Logs,
                PathBuf::from("/var/log"),
                JunkRuleKind::Files,
            )
            .with_patterns(["*.gz", "*.old", "*.1", "*.2", "*.3"])
            .with_max_depth(3)
            .with_min_age(Some(Duration::from_secs(7 * 86_400)))
            .with_exclude(["*.sock", "*.lock", "journal"]),
        );

        rules.push(
            JunkRule::new(
                "server.journal.archived",
                JunkCategory::SystemJournal,
                PathBuf::from("/var/log/journal"),
                JunkRuleKind::Files,
            )
            .with_patterns(["*@*.journal", "*.journal~"])
            .with_max_depth(2)
            .with_min_age(Some(Duration::from_secs(7 * 86_400))),
        );

        for (id, root) in [
            (
                "server.container.docker_tmp",
                PathBuf::from("/var/lib/docker/tmp"),
            ),
            (
                "server.container.podman_tmp",
                data_root.join("containers/storage/tmp"),
            ),
        ] {
            rules.push(
                JunkRule::new(id, JunkCategory::ContainerCache, root, JunkRuleKind::Files)
                    .with_max_depth(3)
                    .with_min_age(Some(Duration::from_secs(86_400))),
            );
        }

        rules.push(
            JunkRule::new(
                "server.temp.var_tmp",
                JunkCategory::Temp,
                PathBuf::from("/var/tmp"),
                JunkRuleKind::Files,
            )
            .with_max_depth(2)
            .with_min_age(Some(Duration::from_secs(7 * 86_400)))
            .with_exclude([
                "systemd-private-*",
                "*.sock",
                "*.socket",
                "*.lock",
                ".keep",
            ]),
        );

        for (id, root, patterns) in [
            (
                "server.coredump.systemd",
                PathBuf::from("/var/lib/systemd/coredump"),
                vec!["core.*"],
            ),
            (
                "server.coredump.var_crash",
                PathBuf::from("/var/crash"),
                vec!["*.crash", "*.core", "core.*"],
            ),
        ] {
            rules.push(
                JunkRule::new(id, JunkCategory::CoreDump, root, JunkRuleKind::Files)
                    .with_patterns(patterns)
                    .with_max_depth(2)
                    .with_min_age(Some(Duration::from_secs(3 * 86_400))),
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        rules.push(
            JunkRule::new(
                "native.cache.user",
                JunkCategory::Temp,
                cache_root.clone(),
                JunkRuleKind::Files,
            )
            .with_max_depth(5)
            .with_min_age(Some(Duration::from_secs(86_400)))
            .with_exclude([
                "keyrings", "pki", "gnupg", ".gnupg", "*.sock", "*.socket", ".keep", "*.lock",
            ]),
        );

        for (id, relative) in [
            ("native.browser.chrome.cache", "Google/Chrome/*/Cache"),
            (
                "native.browser.chrome.code_cache",
                "Google/Chrome/*/Code Cache",
            ),
            ("native.browser.edge.cache", "Microsoft Edge/*/Cache"),
            (
                "native.browser.brave.cache",
                "BraveSoftware/Brave-Browser/*/Cache",
            ),
            ("native.browser.firefox.cache", "Firefox/Profiles/*/cache2"),
        ] {
            for root in expand_relative(&cache_root, relative) {
                rules.push(
                    JunkRule::new(id, JunkCategory::BrowserCache, root, JunkRuleKind::Files)
                        .with_max_depth(5)
                        .with_exclude(["*.sock", "*.socket", ".keep", "*.lock"]),
                );
            }
        }

        for root in expand_relative(
            &paths.user_data_root(),
            // `~/Library/Application Support/*/Caches`
            "*/Caches",
        ) {
            rules.push(
                JunkRule::new(
                    "native.app.cache",
                    JunkCategory::BrowserCache,
                    root,
                    JunkRuleKind::Files,
                )
                .with_max_depth(5)
                .with_min_age(Some(Duration::from_secs(86_400)))
                .with_exclude(["*.sock", "*.socket", ".keep", "*.lock"]),
            );
        }

        rules.push(
            JunkRule::new(
                "native.logs.user",
                JunkCategory::Logs,
                paths.user_profile.join("Library").join("Logs"),
                JunkRuleKind::Files,
            )
            .with_max_depth(5)
            .with_min_age(Some(Duration::from_secs(86_400)))
            .with_exclude(["*.sock", "*.socket", ".keep"]),
        );

        rules.push(
            JunkRule::new(
                "native.trash",
                JunkCategory::RecycleBin,
                paths.user_profile.join(".Trash"),
                JunkRuleKind::RecycleBin,
            )
            .with_description(Some(
                "Files in the macOS Trash waiting to be emptied".to_string(),
            )),
        );

        rules.push(
            JunkRule::new(
                "native.config.leftovers",
                JunkCategory::Leftovers,
                paths
                    .user_profile
                    .join("Library")
                    .join("Application Support"),
                JunkRuleKind::Files,
            )
            .with_patterns(["*.old", "*.bak", "*.tmp"])
            .with_max_depth(4)
            .with_min_age(Some(Duration::from_secs(30 * 86_400)))
            .with_exclude([
                "keyrings", "pki", "gnupg", ".gnupg", "*.sock", "*.socket", ".keep", "*.lock",
            ]),
        );

        // Developer & Homebrew caches on macOS.
        for (id, root, patterns, depth) in [
            (
                "native.dev.cargo",
                paths.user_profile.join(".cargo/registry/cache"),
                vec!["*.crate"],
                3usize,
            ),
            (
                "native.dev.npm",
                paths.user_profile.join(".npm/_cacache"),
                vec![],
                5,
            ),
            ("native.dev.pip", cache_root.join("pip"), vec![], 5),
            ("native.dev.uv", cache_root.join("uv"), vec![], 5),
            (
                "native.dev.gradle",
                paths.user_profile.join(".gradle/caches"),
                vec![],
                5,
            ),
            (
                "native.dev.go_build",
                cache_root.join("go-build"),
                vec![],
                4,
            ),
            (
                "native.dev.xcode_derived_data",
                paths
                    .user_profile
                    .join("Library/Developer/Xcode/DerivedData"),
                vec![],
                6,
            ),
        ] {
            rules.push(
                JunkRule::new(id, JunkCategory::DeveloperCache, root, JunkRuleKind::Files)
                    .with_patterns(patterns)
                    .with_max_depth(depth)
                    .with_exclude(["*.lock", ".keep"]),
            );
        }

        rules.push(
            JunkRule::new(
                "native.pkg.homebrew",
                JunkCategory::PackageManagerCache,
                cache_root.join("Homebrew"),
                JunkRuleKind::Files,
            )
            .with_max_depth(4)
            .with_exclude(["*.lock", ".keep"]),
        );

        rules.push(
            JunkRule::new(
                "native.coredump.macos",
                JunkCategory::CoreDump,
                paths.user_profile.join("Library/Logs/DiagnosticReports"),
                JunkRuleKind::Files,
            )
            .with_patterns(["*.crash", "*.ips", "*.diag"])
            .with_max_depth(2)
            .with_min_age(Some(Duration::from_secs(7 * 86_400))),
        );
    }

    let _ = (cache_root, config_root, data_root);
    rules
}

fn recycle_rules(paths: &AppPaths) -> Vec<JunkRule> {
    #[cfg(windows)]
    if paths.is_native() {
        return paths
            .fixed_drives()
            .into_iter()
            .map(|drive| {
                let root = paths.drive_root(&drive).join("$Recycle.Bin");
                JunkRule::new(
                    format!("recycle_bin.{}", drive.trim_end_matches(':')),
                    JunkCategory::RecycleBin,
                    root,
                    JunkRuleKind::RecycleBin,
                )
            })
            .collect();
    }
    // Simulated / non-native builds keep a sandboxed recycle bin below ASC_ROOT.
    vec![JunkRule::new(
        "recycle_bin.simulated",
        JunkCategory::RecycleBin,
        recycle::default_bin_root(paths),
        JunkRuleKind::RecycleBin,
    )]
}

/// Expand `/`-separated relative segments, including `*` directory segments.
fn expand_relative(base: &Path, rel: &str) -> Vec<PathBuf> {
    let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return vec![base.to_path_buf()];
    }

    let mut current = vec![base.to_path_buf()];
    for segment in segments {
        let mut next = Vec::new();
        for dir in &current {
            if segment.contains('*') || segment.contains('?') {
                let Ok(entries) = std::fs::read_dir(dir) else {
                    continue;
                };
                let mut matches: Vec<PathBuf> = entries
                    .filter_map(|entry| entry.ok())
                    .filter(|entry| {
                        entry
                            .file_type()
                            .map(|t| t.is_dir() && !t.is_symlink())
                            .unwrap_or(false)
                    })
                    .filter(|entry| matches_pattern(segment, &entry.file_name().to_string_lossy()))
                    .map(|entry| entry.path())
                    .collect();
                matches.sort();
                next.extend(matches.into_iter().take(64));
            } else {
                next.push(dir.join(segment));
            }
        }
        // Bound pathological wildcard expansions (many browser profiles).
        next.truncate(256);
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current
}

/// Case-insensitive relative glob matching. `*` and `?` stay inside one
/// `/`-separated segment; a `**` segment matches zero or more segments.
pub fn matches_glob(pattern: &str, path: &str) -> bool {
    fn segments(value: &str) -> Vec<String> {
        value
            .split(['/', '\\'])
            .filter(|segment| !segment.is_empty())
            .map(|segment| segment.to_ascii_lowercase())
            .collect()
    }

    fn rec(pattern: &[String], path: &[String]) -> bool {
        match pattern.first().map(String::as_str) {
            None => path.is_empty(),
            Some("**") => {
                rec(&pattern[1..], path) || { !path.is_empty() && rec(pattern, &path[1..]) }
            }
            Some(segment) => {
                !path.is_empty()
                    && matches_pattern(segment, &path[0])
                    && rec(&pattern[1..], &path[1..])
            }
        }
    }

    rec(&segments(pattern), &segments(path))
}

/// Case-insensitive `*`/`?` glob matching used for file and directory names.
pub(crate) fn matches_pattern(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let name: Vec<char> = name.to_lowercase().chars().collect();
    let (m, n) = (pattern.len(), name.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if pattern[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
        for j in 1..=n {
            dp[i][j] = match pattern[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '?' => dp[i - 1][j - 1],
                c => dp[i - 1][j - 1] && c == name[j - 1],
            };
        }
    }
    dp[m][n]
}

/// Maximum accepted `age_days` in a pack (ten years).
pub const MAX_RULE_AGE_DAYS: u64 = 3_650;
/// Maximum accepted `max_depth` in a pack. Deeper rules would let a hostile
/// pack walk an unbounded tree.
pub const MAX_RULE_DEPTH: usize = 32;

/// Name of the junk rule pack.
pub const JUNK_PACK_FILE: &str = "junk.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackAction {
    DeleteFile,
    DeleteDirectory,
    EmptyRecycleBin,
}

#[derive(Debug, Clone)]
struct PackRule {
    id: String,
    windows: Vec<String>,
    linux: Vec<String>,
    include: Vec<String>,
    exclude: Vec<String>,
    age_days: u64,
    max_depth: usize,
    risk: Option<Risk>,
    action: PackAction,
    description: Option<String>,
    opt_in: bool,
}

#[derive(Debug, Clone)]
struct PackCategory {
    category: JunkCategory,
    risk: Option<Risk>,
    description: Option<String>,
    rules: Vec<PackRule>,
}

#[derive(Debug, Clone)]
enum JunkRuleSource {
    BuiltIn,
    Pack {
        path: PathBuf,
        categories: Vec<PackCategory>,
    },
}

/// A parsed junk rule pack, or the built-in table when no valid pack exists.
///
/// Construct one with [`JunkRules::load`] for an explicit file,
/// [`JunkRules::for_paths`] for the normal `ASC_RULES_DIR` /
/// `resources/rules` lookup, or [`JunkRules::builtin`] to force the fallback.
#[derive(Debug, Clone)]
pub struct JunkRules {
    source: JunkRuleSource,
}

impl JunkRules {
    /// Load and validate a junk pack. Missing files and invalid content are
    /// reported as errors; use [`JunkRules::load_or_builtin`] or
    /// [`JunkRules::for_paths`] when a fallback is wanted.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = fs::read(path).map_err(|err| AscError::io(path, err))?;
        let document: JunkPackDoc = serde_json::from_slice(&bytes).map_err(|err| {
            AscError::InvalidData(format!("invalid junk rule pack {}: {err}", path.display()))
        })?;
        let categories = parse_pack_document(document, path)?;
        Ok(Self {
            source: JunkRuleSource::Pack {
                path: path.to_path_buf(),
                categories,
            },
        })
    }

    /// As [`JunkRules::load`], but return the built-in table for a missing or
    /// invalid file instead of an error.
    pub fn load_or_builtin(path: impl AsRef<Path>) -> Self {
        Self::load(path).unwrap_or_else(|_| Self::builtin())
    }

    /// Load the pack resolved for an application layout. Invalid packs fall
    /// back to the built-in table.
    pub fn for_paths(paths: &AppPaths) -> Self {
        match Self::resolve_path(paths) {
            Some(path) => Self::load_or_builtin(path),
            None => Self::builtin(),
        }
    }

    /// The built-in locations from [`RULE_SPECS`].
    pub fn builtin() -> Self {
        Self {
            source: JunkRuleSource::BuiltIn,
        }
    }

    /// True when this instance uses the built-in table.
    pub fn is_builtin(&self) -> bool {
        matches!(self.source, JunkRuleSource::BuiltIn)
    }

    /// File the pack was loaded from, if any.
    pub fn source_path(&self) -> Option<&Path> {
        match &self.source {
            JunkRuleSource::BuiltIn => None,
            JunkRuleSource::Pack { path, .. } => Some(path),
        }
    }

    pub fn category_count(&self) -> usize {
        match &self.source {
            JunkRuleSource::BuiltIn => JunkCategory::ALL.len(),
            JunkRuleSource::Pack { categories, .. } => categories.len(),
        }
    }

    pub fn rule_count(&self) -> usize {
        match &self.source {
            JunkRuleSource::BuiltIn => RULE_SPECS.len(),
            JunkRuleSource::Pack { categories, .. } => {
                categories.iter().map(|category| category.rules.len()).sum()
            }
        }
    }

    /// Categories declared by the pack (all built-in categories for the
    /// fallback table).
    pub fn categories(&self) -> Vec<JunkCategory> {
        match &self.source {
            JunkRuleSource::BuiltIn => JunkCategory::ALL.to_vec(),
            JunkRuleSource::Pack { categories, .. } => categories
                .iter()
                .map(|category| category.category)
                .collect(),
        }
    }

    /// Resolve every pack rule against a platform layout.
    pub fn rules(&self, paths: &AppPaths) -> Vec<JunkRule> {
        let categories = match &self.source {
            JunkRuleSource::BuiltIn => return junk_rules(paths),
            JunkRuleSource::Pack { categories, .. } => categories,
        };
        let mut rules = Vec::new();
        for category in categories {
            for spec in &category.rules {
                let preferred = if cfg!(windows) {
                    &spec.windows
                } else {
                    &spec.linux
                };
                let fallback = if cfg!(windows) {
                    &spec.linux
                } else {
                    &spec.windows
                };
                // A single-platform pack is valid; use the other list rather
                // than silently dropping the rule.
                let templates = if preferred.is_empty() {
                    fallback
                } else {
                    preferred
                };
                for template in templates {
                    if cfg!(windows)
                        && !paths.is_native()
                        && spec.action == PackAction::EmptyRecycleBin
                    {
                        continue;
                    }
                    let Some(root) = expand_template(paths, template) else {
                        continue;
                    };
                    let kind = rule_kind(spec.action, template, &spec.include);
                    let patterns = if spec.include.is_empty() {
                        vec!["*".to_string()]
                    } else {
                        spec.include.clone()
                    };
                    let min_age = (spec.age_days > 0)
                        .then(|| Duration::from_secs(spec.age_days.saturating_mul(86_400)));
                    rules.push(JunkRule {
                        id: spec.id.clone(),
                        category: category.category,
                        root,
                        kind,
                        patterns,
                        exclude: spec.exclude.clone(),
                        max_depth: spec.max_depth,
                        min_age,
                        risk: spec.risk.or(category.risk),
                        description: spec
                            .description
                            .clone()
                            .or_else(|| category.description.clone()),
                        opt_in: spec.opt_in,
                    });
                }
                if cfg!(windows) && !paths.is_native() && spec.action == PackAction::EmptyRecycleBin
                {
                    rules.push(
                        JunkRule::new(
                            spec.id.clone(),
                            category.category,
                            recycle::default_bin_root(paths),
                            JunkRuleKind::RecycleBin,
                        )
                        .with_risk(spec.risk.or(category.risk))
                        .with_description(
                            spec.description
                                .clone()
                                .or_else(|| category.description.clone()),
                        )
                        .with_opt_in(spec.opt_in),
                    );
                }
            }
        }

        // A pack may name the same location twice (for example `C:/Windows.old`
        // and `%WINDIR%/../Windows.old`); keep the first occurrence.
        let mut seen = HashSet::new();
        rules.retain(|rule| {
            seen.insert((
                rule.category,
                rule.root.clone(),
                rule.kind,
                rule.patterns.join("|"),
                rule.exclude.join("|"),
            ))
        });
        rules
    }

    /// Resolve the pack file for a layout: `ASC_RULES_DIR` first, then
    /// `<resources_dir>/rules/junk.json`.
    pub fn resolve_path(paths: &AppPaths) -> Option<PathBuf> {
        if let Some(dir) = std::env::var_os("ASC_RULES_DIR") {
            let dir = PathBuf::from(dir);
            if dir.is_file() {
                return Some(dir);
            }
            for candidate in [
                dir.join(JUNK_PACK_FILE),
                dir.join("rules").join(JUNK_PACK_FILE),
            ] {
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            return None;
        }
        let resources = paths.resources_dir();
        [
            resources.join("rules").join(JUNK_PACK_FILE),
            resources.join(JUNK_PACK_FILE),
        ]
        .into_iter()
        .find(|candidate| candidate.is_file())
    }

    /// Directory searched for the pack. This is `ASC_RULES_DIR` when set,
    /// otherwise `<resources_dir>/rules`.
    pub fn rules_dir(paths: &AppPaths) -> PathBuf {
        std::env::var_os("ASC_RULES_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths.resources_dir().join("rules"))
    }
}

/// Resolve junk rules with the normal precedence: a valid `junk.json` wins,
/// otherwise the built-in table is used.
///
/// Native Linux/macOS layouts always add the host cache, temporary-file,
/// trash and configuration-leftover rules. A pack alone cannot describe the
/// developer/desktop cache roots of the running machine, so these rules are
/// merged after the pack and deduplicated.
pub fn resolved_junk_rules(paths: &AppPaths) -> Vec<JunkRule> {
    #[cfg_attr(windows, allow(unused_mut))]
    let mut rules = JunkRules::for_paths(paths).rules(paths);
    #[cfg(not(windows))]
    if paths.is_native() {
        rules.extend(native_junk_rules(paths));
    }
    dedup_rules(rules)
}

fn rule_kind(action: PackAction, template: &str, include: &[String]) -> JunkRuleKind {
    match action {
        PackAction::EmptyRecycleBin => JunkRuleKind::RecycleBin,
        PackAction::DeleteDirectory => JunkRuleKind::WholeRoot,
        PackAction::DeleteFile => {
            if is_literal_file_root(template, include) {
                JunkRuleKind::SingleFile
            } else {
                JunkRuleKind::Files
            }
        }
    }
}

/// A template whose final component is named by a literal include pattern
/// addresses one file (for example `%WINDIR%/MEMORY.DMP`).
fn is_literal_file_root(template: &str, include: &[String]) -> bool {
    let name = template
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or_default();
    include.iter().any(|pattern| {
        !pattern.contains(['*', '?', '/', '\\']) && pattern.eq_ignore_ascii_case(name)
    })
}

fn expand_template(paths: &AppPaths, template: &str) -> Option<PathBuf> {
    let expanded = paths.expand(template);
    let normalized = crate::scanner::normalize(&expanded);
    if normalized.as_os_str().is_empty() {
        return None;
    }
    let Some(anchor) = template_anchor(paths, template) else {
        if !paths.is_native() && has_windows_drive(template) {
            return None;
        }
        return Some(normalized);
    };
    let escapes = template.split(['/', '\\']).any(|segment| segment == "..");
    let allowed = if escapes {
        anchor.parent().unwrap_or(&anchor)
    } else {
        &anchor
    };
    if normalized.starts_with(allowed) {
        Some(normalized)
    } else {
        None
    }
}

fn template_anchor(paths: &AppPaths, template: &str) -> Option<PathBuf> {
    let mut anchors: Vec<(String, PathBuf)> = vec![
        (
            "%PROGRAMFILES(X86)%".to_string(),
            paths.program_files_x86.clone(),
        ),
        ("%PROGRAMFILES%".to_string(), paths.program_files.clone()),
        ("%USERPROFILE%".to_string(), paths.user_profile.clone()),
        (
            "%ALLUSERSPROFILE%".to_string(),
            paths.common_app_data.clone(),
        ),
        ("%COMMONAPPDATA%".to_string(), paths.common_app_data.clone()),
        (
            "%LOCALAPPDATA%".to_string(),
            paths.local_low_dir.parent()?.to_path_buf(),
        ),
        (
            "%APPDATA%".to_string(),
            paths.data_dir.parent()?.to_path_buf(),
        ),
        ("%DATAPATH%".to_string(), paths.data_dir.clone()),
        ("%WINDIR%".to_string(), paths.windows_dir.clone()),
        ("%TEMP%".to_string(), paths.temp_dir.clone()),
        ("%TMP%".to_string(), paths.temp_dir.clone()),
    ];
    anchors.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    let upper = template.to_ascii_uppercase();
    for (needle, value) in anchors {
        if upper.starts_with(&needle) {
            return Some(value);
        }
    }
    if template.starts_with("~/") {
        return Some(paths.user_profile.clone());
    }
    None
}

#[derive(Debug, Deserialize)]
struct JunkPackDoc {
    #[serde(default)]
    schema_version: Option<u32>,
    #[serde(default)]
    pack: Option<String>,
    #[serde(default)]
    categories: Vec<JunkCategoryDoc>,
}

#[derive(Debug, Deserialize)]
struct JunkCategoryDoc {
    key: String,
    #[serde(default)]
    risk: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    rules: Vec<JunkRuleDoc>,
}

#[derive(Debug, Deserialize)]
struct JunkRuleDoc {
    id: String,
    #[serde(default)]
    windows: Vec<String>,
    #[serde(default)]
    linux: Vec<String>,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    age_days: u64,
    #[serde(default)]
    max_depth: usize,
    #[serde(default)]
    risk: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    opt_in: bool,
}

fn parse_pack_document(document: JunkPackDoc, path: &Path) -> Result<Vec<PackCategory>> {
    let invalid = |message: String| {
        AscError::InvalidData(format!(
            "invalid junk rule pack {}: {message}",
            path.display()
        ))
    };

    if let Some(version) = document.schema_version {
        if version != 1 {
            return Err(invalid(format!(
                "unsupported schema_version {version} (expected 1)"
            )));
        }
    }
    if let Some(pack) = &document.pack {
        if !pack.eq_ignore_ascii_case("junk") {
            return Err(invalid(format!("pack is {pack:?}, expected \"junk\"")));
        }
    }
    if document.categories.is_empty() {
        return Err(invalid("no categories".to_string()));
    }

    let mut seen_categories = HashSet::new();
    let mut seen_rules = HashSet::new();
    let mut categories = Vec::with_capacity(document.categories.len());
    for category in document.categories {
        let Some(mapped) = JunkCategory::from_key(&category.key) else {
            return Err(invalid(format!("unknown category key {:?}", category.key)));
        };
        if !seen_categories.insert(mapped) {
            return Err(invalid(format!("duplicate category {:?}", category.key)));
        }
        if category.rules.is_empty() {
            return Err(invalid(format!("category {:?} has no rules", category.key)));
        }
        let risk = parse_risk(category.risk.as_deref())
            .map_err(|message| invalid(format!("category {:?}: {message}", category.key)))?;
        let mut rules = Vec::with_capacity(category.rules.len());
        for rule in category.rules {
            if rule.id.trim().is_empty() {
                return Err(invalid(format!(
                    "category {:?} contains a rule without an id",
                    category.key
                )));
            }
            if !seen_rules.insert(rule.id.clone()) {
                return Err(invalid(format!("duplicate rule id {:?}", rule.id)));
            }
            if rule.windows.is_empty() && rule.linux.is_empty() {
                return Err(invalid(format!(
                    "rule {:?} has no windows or linux paths",
                    rule.id
                )));
            }
            for template in rule.windows.iter().chain(rule.linux.iter()) {
                validate_path_template(template).map_err(|message| {
                    invalid(format!(
                        "rule {:?} path template {template:?}: {message}",
                        rule.id
                    ))
                })?;
            }
            if rule.age_days > MAX_RULE_AGE_DAYS {
                return Err(invalid(format!(
                    "rule {:?} age_days {} exceeds {}",
                    rule.id, rule.age_days, MAX_RULE_AGE_DAYS
                )));
            }
            if rule.max_depth > MAX_RULE_DEPTH {
                return Err(invalid(format!(
                    "rule {:?} max_depth {} exceeds {}",
                    rule.id, rule.max_depth, MAX_RULE_DEPTH
                )));
            }
            let include = rule
                .include
                .iter()
                .map(|pattern| normalize_glob(pattern))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|message| invalid(format!("rule {:?} include: {message}", rule.id)))?;
            let exclude = rule
                .exclude
                .iter()
                .map(|pattern| normalize_glob(pattern))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|message| invalid(format!("rule {:?} exclude: {message}", rule.id)))?;
            let risk = parse_risk(rule.risk.as_deref())
                .map_err(|message| invalid(format!("rule {:?}: {message}", rule.id)))?;
            let action = parse_pack_action(rule.action.as_deref())
                .map_err(|message| invalid(format!("rule {:?}: {message}", rule.id)))?;
            if action == PackAction::DeleteDirectory && mapped != JunkCategory::OldWindows {
                return Err(invalid(format!(
                    "rule {:?}: DeleteDirectory is only allowed for the old_windows category",
                    rule.id
                )));
            }
            if action == PackAction::EmptyRecycleBin && mapped != JunkCategory::RecycleBin {
                return Err(invalid(format!(
                    "rule {:?}: EmptyRecycleBin is only allowed for the recycle_bin category",
                    rule.id
                )));
            }
            rules.push(PackRule {
                id: rule.id,
                windows: rule.windows,
                linux: rule.linux,
                include,
                exclude,
                age_days: rule.age_days,
                max_depth: rule.max_depth,
                risk,
                action,
                description: rule.description,
                opt_in: rule.opt_in,
            });
        }
        categories.push(PackCategory {
            category: mapped,
            risk,
            description: category.description,
            rules,
        });
    }
    Ok(categories)
}

fn parse_risk(value: Option<&str>) -> std::result::Result<Option<Risk>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let risk = match value.trim().to_ascii_lowercase().as_str() {
        "info" => Risk::Info,
        "low" => Risk::Low,
        "medium" => Risk::Medium,
        "high" => Risk::High,
        "critical" => Risk::Critical,
        other => return Err(format!("unknown risk {other:?}")),
    };
    Ok(Some(risk))
}

fn parse_pack_action(value: Option<&str>) -> std::result::Result<PackAction, String> {
    let Some(value) = value else {
        return Ok(PackAction::DeleteFile);
    };
    match value.trim() {
        "DeleteFile" => Ok(PackAction::DeleteFile),
        "DeleteDirectory" => Ok(PackAction::DeleteDirectory),
        "EmptyRecycleBin" => Ok(PackAction::EmptyRecycleBin),
        other => Err(format!(
            "unsupported action {other:?} (expected DeleteFile, DeleteDirectory or EmptyRecycleBin)"
        )),
    }
}

fn normalize_glob(pattern: &str) -> std::result::Result<String, String> {
    let pattern = pattern.trim().replace('\\', "/");
    let pattern = pattern.trim_end_matches('/');
    if pattern.is_empty() {
        return Err("empty glob".to_string());
    }
    if pattern.contains('\0') {
        return Err("glob contains NUL".to_string());
    }
    if pattern.starts_with('/') {
        return Err("glob must be relative to the rule root".to_string());
    }
    for segment in pattern.split('/') {
        if segment.is_empty() {
            return Err(format!("glob {pattern:?} has an empty path segment"));
        }
        if segment == "." || segment == ".." {
            return Err(format!("glob {pattern:?} escapes the rule root"));
        }
        if segment.contains(':') {
            return Err(format!(
                "glob {pattern:?} contains a drive or stream separator"
            ));
        }
        if segment.contains("**") && segment != "**" {
            return Err(format!(
                "glob {pattern:?} mixes ** with other characters in one segment"
            ));
        }
    }
    Ok(pattern.to_string())
}

fn validate_path_template(template: &str) -> std::result::Result<(), String> {
    let template = template.trim();
    if template.is_empty() {
        return Err("empty path template".to_string());
    }
    if template.contains('\0') {
        return Err("path template contains NUL".to_string());
    }
    validate_path_variables(template)?;
    let normalized = template.replace('\\', "/");
    let absolute = normalized.starts_with('/')
        || normalized.starts_with('~')
        || has_windows_drive(&normalized);
    if !absolute && !normalized.starts_with('%') {
        return Err("path template must be absolute or start with a %variable%".to_string());
    }

    // Count how far `..` climbs above the first real component. One level is
    // accepted because the pack uses `%WINDIR%/../Windows.old`; a second
    // level would escape the configured anchor and is rejected.
    let mut depth: isize = 0;
    let mut anchor_seen = false;
    for segment in normalized.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if !anchor_seen {
                    return Err("path template starts with ..".to_string());
                }
                depth -= 1;
                if depth < 0 {
                    return Err("path template escapes its configured root".to_string());
                }
            }
            _ => {
                anchor_seen = true;
                if depth >= 0 {
                    depth += 1;
                }
            }
        }
    }
    if depth <= 0 {
        return Err("path template resolves to a filesystem root".to_string());
    }
    if normalized
        .split('/')
        .filter(|segment| !segment.is_empty())
        .count()
        == 1
        && has_windows_drive(&normalized)
    {
        return Err("path template resolves to a drive root".to_string());
    }
    Ok(())
}

fn has_windows_drive(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

const KNOWN_PATH_VARIABLES: &[&str] = &[
    "TEMP",
    "TMP",
    "WINDIR",
    "USERPROFILE",
    "ALLUSERSPROFILE",
    "COMMONAPPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "DATAPATH",
    "APPDATA",
    "LOCALAPPDATA",
];

fn validate_path_variables(template: &str) -> std::result::Result<(), String> {
    let mut rest = template;
    while let Some(start) = rest.find('%') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            return Err(format!("unclosed %variable% in {template:?}"));
        };
        let variable = &after[..end];
        if variable.is_empty()
            || !KNOWN_PATH_VARIABLES
                .iter()
                .any(|known| known.eq_ignore_ascii_case(variable))
        {
            return Err(format!("unknown path variable %{variable}%"));
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::JunkScanner;
    use asc_core::model::ScanModule;
    use asc_core::AppConfig;

    #[test]
    fn glob_matching_is_case_insensitive() {
        assert!(matches_pattern("thumbcache_*.db", "ThumbCache_123.db"));
        assert!(matches_pattern("*.PF", "notepad.pf"));
        assert!(!matches_pattern("*.pf", "notepad.txt"));
        assert!(matches_pattern("setup?.exe", "setup1.exe"));
        assert!(!matches_pattern("setup?.exe", "setup12.exe"));
    }

    #[test]
    fn relative_globs_keep_star_inside_a_segment() {
        assert!(matches_glob("*/Cache/*", "Default/Cache/data_0"));
        assert!(!matches_glob("*/Cache/*", "Default/Cache/nested/data_0"));
        assert!(matches_glob("**/Cache/**", "Default/Cache/nested/data_0"));
        assert!(matches_glob("**/Cache/**", "Default/Cache"));
        assert!(matches_glob(
            "Users/*/Documents/*",
            "Users/alice/Documents/a.docx"
        ));
        assert!(!matches_glob(
            "Users/*/Documents/*",
            "Users/alice/Pictures/a.png"
        ));
    }

    #[test]
    fn simulation_rules_cover_all_windows_categories() {
        let paths = AppPaths::simulation();
        let rules = junk_rules(&paths);
        assert!(!paths.is_native());
        for category in JunkCategory::ALL {
            if category == JunkCategory::Leftovers {
                continue;
            }
            assert!(
                rules.iter().any(|r| r.category == category),
                "no rule for {category:?}"
            );
        }
        // Native leftovers are never part of a simulated Windows layout.
        assert!(!rules.iter().any(|r| r.category == JunkCategory::Leftovers));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_rules_add_leftovers_caches_and_trash() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = fixture_paths(dir.path());
        paths.data_dir = paths.user_profile.join(".config").join("aegiscare");
        paths.local_low_dir = paths.user_profile.join(".local/share/aegiscare");
        std::fs::create_dir_all(
            paths
                .user_profile
                .join(".cache/google-chrome/Default/Cache"),
        )
        .unwrap();

        let rules = native_junk_rules(&paths);
        let categories: HashSet<JunkCategory> = rules.iter().map(|rule| rule.category).collect();
        assert!(categories.contains(&JunkCategory::Leftovers));
        assert!(categories.contains(&JunkCategory::Temp));
        assert!(categories.contains(&JunkCategory::BrowserCache));
        assert!(categories.contains(&JunkCategory::RecycleBin));
        assert!(categories.contains(&JunkCategory::DeveloperCache));
        assert!(categories.contains(&JunkCategory::PackageManagerCache));
        assert!(categories.contains(&JunkCategory::ContainerCache));
        assert!(categories.contains(&JunkCategory::SystemJournal));
        assert!(categories.contains(&JunkCategory::ShaderCache));
        assert!(categories.contains(&JunkCategory::CoreDump));

        let leftovers = rules
            .iter()
            .find(|rule| rule.category == JunkCategory::Leftovers)
            .expect("leftovers rule");
        assert_eq!(leftovers.root, paths.user_profile.join(".config"));
        assert!(leftovers.patterns.iter().any(|p| p == "*.bak"));

        let stale = paths.user_profile.join(".config/app/settings.conf.bak");
        let old = paths.user_profile.join(".config/app/settings.conf.old");
        let keep = paths.user_profile.join(".config/app/settings.conf");
        let keyring = paths
            .user_profile
            .join(".config/keyrings/login.keyring.bak");
        let sock = paths.user_profile.join(".config/app/agent.sock");
        for path in [&stale, &old, &keep, &keyring, &sock] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        assert!(leftovers.matches_file(&stale));
        assert!(leftovers.matches_file(&old));
        assert!(!leftovers.matches_file(&keep));
        // Directories are pruned before their contents are visited.
        assert!(leftovers.is_excluded(&paths.user_profile.join(".config/keyrings")));
        assert!(!leftovers.matches_file(&sock));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_macos_rules_add_leftovers_caches_and_trash() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = fixture_paths(dir.path());
        // Use the native Library layout without changing HOME or writing to it.
        paths.data_dir = AppPaths::native_config_dir();
        let cache_root = paths.user_cache_root();
        assert_eq!(cache_root, paths.user_profile.join("Library/Caches"));
        let cache = cache_root.join("Google/Chrome/Default/Cache");
        fs::create_dir_all(&cache).unwrap();

        let rules = native_junk_rules(&paths);
        let categories: HashSet<JunkCategory> = rules.iter().map(|rule| rule.category).collect();
        for category in [
            JunkCategory::Leftovers,
            JunkCategory::Temp,
            JunkCategory::BrowserCache,
            JunkCategory::RecycleBin,
            JunkCategory::DeveloperCache,
            JunkCategory::PackageManagerCache,
            JunkCategory::Logs,
            JunkCategory::CoreDump,
        ] {
            assert!(categories.contains(&category), "no rule for {category:?}");
        }
        let chrome = rules
            .iter()
            .find(|rule| rule.id == "native.browser.chrome.cache")
            .expect("Chrome cache rule");
        assert_eq!(chrome.root, cache);
        assert!(chrome.matches_file(&cache.join("data_0")));
        assert!(chrome.is_excluded(&cache.join("Singleton.sock")));

        let leftovers = rules
            .iter()
            .find(|rule| rule.id == "native.config.leftovers")
            .expect("leftovers rule");
        let data = paths.user_profile.join("Library/Application Support");
        assert_eq!(leftovers.root, data);
        assert!(leftovers.matches_file(&data.join("app/settings.conf.bak")));
        assert!(leftovers.matches_file(&data.join("app/settings.conf.old")));
        assert!(!leftovers.matches_file(&data.join("app/settings.conf")));
        assert!(leftovers.is_excluded(&data.join("keyrings")));
        assert!(!leftovers.matches_file(&data.join("app/agent.sock")));
    }

    fn repo_rules_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources")
            .join("rules")
    }

    fn fixture_paths(root: &Path) -> AppPaths {
        AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata"),
            local_low_dir: root.join("locallow"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("profile"),
        }
    }

    fn write_pack(root: &Path, json: serde_json::Value) -> PathBuf {
        let path = root.join("rules").join(JUNK_PACK_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
        path
    }

    fn pack_with_rules(rules: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "pack": "junk",
            "categories": [{
                "key": "temp",
                "title": "Temporary Files",
                "risk": "Low",
                "description": "fixture",
                "rules": rules
            }]
        })
    }

    #[test]
    fn parses_the_real_junk_pack() {
        let rules = JunkRules::load(repo_rules_dir().join(JUNK_PACK_FILE)).unwrap();
        assert!(!rules.is_builtin());
        assert!(rules.source_path().is_some());
        assert_eq!(rules.category_count(), 20);
        assert_eq!(rules.rule_count(), 38);

        let resolved = rules.rules(&AppPaths::simulation());
        assert!(resolved.len() >= 38);
        for category in JunkCategory::ALL {
            if category == JunkCategory::Leftovers {
                // The shipped pack predates the native-leftovers category.
                continue;
            }
            assert!(
                resolved.iter().any(|rule| rule.category == category),
                "pack did not resolve a rule for {category:?}"
            );
        }

        let temp_user = resolved
            .iter()
            .find(|rule| rule.id == "temp.user")
            .expect("temp.user rule");
        assert_eq!(temp_user.min_age, Some(Duration::from_secs(86_400)));
        assert!(temp_user.patterns.iter().any(|pattern| pattern == "*"));
        assert!(temp_user.exclude.iter().any(|pattern| pattern == "*.lock"));

        let chrome = resolved
            .iter()
            .find(|rule| rule.id == "browser.chrome.cache")
            .expect("chrome cache rule");
        assert!(chrome.patterns.iter().any(|pattern| pattern == "*/Cache/*"));
        assert_eq!(chrome.max_depth, 7);
    }

    #[test]
    fn missing_or_invalid_pack_falls_back_to_builtin() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        assert!(JunkRules::load(&missing).is_err());
        let fallback = JunkRules::load_or_builtin(&missing);
        assert!(fallback.is_builtin());
        assert_eq!(fallback.rule_count(), RULE_SPECS.len());
        assert_eq!(fallback.categories().len(), JunkCategory::ALL.len());

        let invalid = dir.path().join("invalid.json");
        std::fs::write(&invalid, b"{ not json").unwrap();
        assert!(JunkRules::load(&invalid).is_err());
        assert!(JunkRules::load_or_builtin(&invalid).is_builtin());

        let paths = fixture_paths(dir.path());
        std::fs::create_dir_all(&paths.install_dir).unwrap();
        assert!(JunkRules::resolve_path(&paths).is_none());
        assert!(JunkRules::for_paths(&paths).is_builtin());
    }

    #[test]
    fn custom_pack_resolves_and_applies_in_a_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let paths = fixture_paths(dir.path());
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

        let pack = pack_with_rules(serde_json::json!([{
            "id": "custom.temp.junk",
            "linux": ["%TEMP%"],
            "include": ["*.junk"],
            "exclude": ["keep.junk"],
            "age_days": 0,
            "max_depth": 2,
            "risk": "Medium",
            "action": "DeleteFile",
            "description": "custom pack rule"
        }]));
        let pack_path = write_pack(&paths.install_dir, pack);

        // `install_dir` exists, so resources_dir() points there and the pack
        // resolves through <install>/rules/junk.json.
        assert_eq!(JunkRules::resolve_path(&paths), Some(pack_path.clone()));
        assert!(!JunkRules::load(&pack_path).unwrap().is_builtin());

        let matched = paths.temp_dir.join("nested").join("old.junk");
        std::fs::create_dir_all(matched.parent().unwrap()).unwrap();
        std::fs::write(&matched, b"junk").unwrap();
        let excluded = paths.temp_dir.join("keep.junk");
        std::fs::write(&excluded, b"keep").unwrap();
        let other = paths.temp_dir.join("old.tmp");
        std::fs::write(&other, b"not in pack").unwrap();

        let scanner = JunkScanner::new(paths.clone(), AppConfig::default());
        let resolved = scanner.rules();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].id, "custom.temp.junk");
        assert_eq!(resolved[0].root, paths.temp_dir);
        assert_eq!(resolved[0].effective_risk(), Risk::Medium);
        assert_eq!(resolved[0].effective_description(), "custom pack rule");

        let ctx =
            asc_core::model::ScanContext::new(paths, AppConfig::default(), asc_core::Edition::Free);
        let result = scanner.scan(&ctx).unwrap();
        assert!(result
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(matched.as_path())));
        assert!(!result
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(excluded.as_path())));
        assert!(!result
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(other.as_path())));
        let item = result
            .items
            .iter()
            .find(|item| item.path.as_deref() == Some(matched.as_path()))
            .unwrap();
        assert_eq!(item.risk, Risk::Medium);
        assert_eq!(item.action, asc_core::model::FixAction::DeleteFile);
    }

    #[test]
    fn loader_rejects_unsafe_or_out_of_range_fields() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (
                "include escapes root",
                serde_json::json!([{
                    "id": "bad.glob", "linux": ["%TEMP%"],
                    "include": ["../escape"], "action": "DeleteFile"
                }]),
                "escapes the rule root",
            ),
            (
                "template escapes root",
                serde_json::json!([{
                    "id": "bad.path", "linux": ["%TEMP%/../../escape"],
                    "action": "DeleteFile"
                }]),
                "escapes its configured root",
            ),
            (
                "age too large",
                serde_json::json!([{
                    "id": "bad.age", "linux": ["%TEMP%"],
                    "age_days": 100_000, "action": "DeleteFile"
                }]),
                "age_days",
            ),
            (
                "depth too large",
                serde_json::json!([{
                    "id": "bad.depth", "linux": ["%TEMP%"],
                    "max_depth": 1000, "action": "DeleteFile"
                }]),
                "max_depth",
            ),
            (
                "unknown action",
                serde_json::json!([{
                    "id": "bad.action", "linux": ["%TEMP%"],
                    "action": "DeleteRegistryKey"
                }]),
                "unsupported action",
            ),
            (
                "directory action outside old_windows",
                serde_json::json!([{
                    "id": "bad.directory", "linux": ["%TEMP%"],
                    "action": "DeleteDirectory"
                }]),
                "DeleteDirectory is only allowed",
            ),
            (
                "mixed double star",
                serde_json::json!([{
                    "id": "bad.star", "linux": ["%TEMP%"],
                    "include": ["a**b"], "action": "DeleteFile"
                }]),
                "mixes **",
            ),
        ];
        for (name, rules, expected) in cases {
            let path = dir.path().join(format!("{}.json", name.replace(' ', "-")));
            std::fs::write(
                &path,
                serde_json::to_vec_pretty(&pack_with_rules(rules)).unwrap(),
            )
            .unwrap();
            let error = JunkRules::load(&path).unwrap_err().to_string();
            assert!(
                error.contains(expected),
                "case {name:?}: expected {expected:?} in {error:?}"
            );
        }
    }

    #[test]
    fn non_native_app_paths_stay_isolated_from_host_env_and_drive_literals() {
        let dir = tempfile::tempdir().unwrap();
        let paths = fixture_paths(dir.path());
        assert!(!paths.is_native());

        let builtin = junk_rules(&paths);
        for rule in &builtin {
            assert!(
                rule.root.starts_with(dir.path()),
                "builtin rule {} escaped sandbox: {}",
                rule.id,
                rule.root.display()
            );
        }

        let pack = JunkRules::load(repo_rules_dir().join(JUNK_PACK_FILE)).unwrap();
        let pack_rules = pack.rules(&paths);
        assert!(
            pack_rules
                .iter()
                .find(|r| r.id == "installers.downloads")
                .is_some_and(|r| r.opt_in),
            "installers.downloads must require opt-in"
        );
        for rule in &pack_rules {
            assert!(
                rule.root.starts_with(dir.path()),
                "pack rule {} escaped sandbox: {}",
                rule.id,
                rule.root.display()
            );
        }
    }
}
