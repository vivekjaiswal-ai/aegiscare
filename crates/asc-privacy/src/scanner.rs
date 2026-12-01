//! `PrivacyScanner`: turns browser profiles and Windows traces into
//! [`ProblemItem`]s for `ModuleId::PrivacySweep`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use asc_core::model::{
    FixAction, ModuleId, ProblemItem, Risk, ScanContext, ScanModule, ScanResult,
};
use asc_core::Result;

use crate::browser::{BrowserKind, BrowserProfile};
#[cfg(target_os = "macos")]
use crate::profiles::macos_browser_roots;
#[cfg(windows)]
use crate::profiles::{chromium_roots, firefox_roots};
#[cfg(all(not(windows), not(target_os = "macos")))]
use crate::profiles::{
    linux_cache_roots, linux_config_roots, linux_flatpak_roots, linux_snap_roots,
};
use crate::profiles::{simulated_roots, BrowserProfileDetector};
use crate::rules::PrivacyRulePack;
use crate::traces::{BrowserTrace, TraceKind, TraceSelection};
use crate::util;

/// Scanner configuration.
#[derive(Debug, Clone)]
pub struct PrivacyOptions {
    /// Root of a simulated user profile. Browser profiles below this root are
    /// cleanable; real non-Windows profiles are report-only.
    pub simulated_root: Option<PathBuf>,
    /// Scan the live home directory on non-Windows (`~/.config`, `~/.cache`)
    /// in report-only mode.
    pub scan_real_browsers: bool,
    /// Include Windows shell traces (Recent, RunMRU, TypedURLs, jump lists,
    /// thumbnail cache, clipboard/DNS report entries).
    pub include_windows_traces: bool,
    /// Include bookmark traces. Off by default; the cleaner additionally
    /// requires an explicit selection and policy.
    pub include_bookmarks: bool,
    /// Include password-store traces. They are reported, but the cleaner
    /// refuses to remove them without explicit selection and policy.
    pub include_passwords: bool,
    pub max_profiles: usize,
}

impl Default for PrivacyOptions {
    fn default() -> Self {
        Self {
            simulated_root: None,
            scan_real_browsers: true,
            include_windows_traces: cfg!(windows),
            include_bookmarks: false,
            include_passwords: false,
            max_profiles: 128,
        }
    }
}

impl PrivacyOptions {
    /// Read optional overrides used by the CLI and integration tests.
    pub fn from_env() -> Self {
        let mut options = Self::default();
        let env_root = std::env::var_os("ASC_PRIVACY_ROOT")
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var_os("ASC_ROOT").filter(|value| !value.is_empty()));
        if let Some(root) = env_root {
            options.simulated_root = Some(PathBuf::from(root));
            options.include_windows_traces = true;
        }
        if let Some(value) = std::env::var_os("ASC_PRIVACY_REAL_BROWSERS") {
            options.scan_real_browsers = value != "0";
        }
        if let Some(value) = std::env::var_os("ASC_PRIVACY_BOOKMARKS") {
            options.include_bookmarks = value == "1";
        }
        if let Some(value) = std::env::var_os("ASC_PRIVACY_WINDOWS_TRACES") {
            options.include_windows_traces = value == "1";
        }
        options
    }

    pub fn with_simulated_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.simulated_root = Some(root.into());
        self
    }
}

/// Browser and Windows privacy trace scanner.
#[derive(Debug, Clone)]
pub struct PrivacyScanner {
    pub options: PrivacyOptions,
    detector: Option<BrowserProfileDetector>,
    rules: Option<PrivacyRulePack>,
}

impl Default for PrivacyScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivacyScanner {
    pub fn new() -> Self {
        Self {
            options: PrivacyOptions::from_env(),
            detector: None,
            rules: None,
        }
    }

    pub fn with_options(options: PrivacyOptions) -> Self {
        Self {
            options,
            detector: None,
            rules: None,
        }
    }

    pub fn with_simulated_root(root: impl Into<PathBuf>) -> Self {
        let mut scanner = Self::new();
        scanner.options.simulated_root = Some(root.into());
        // A complete simulation root contains the Windows shell trace tree as
        // well as browser profiles.
        scanner.options.include_windows_traces = true;
        scanner
    }

    /// Use a pre-built detector instead of the platform/simulation defaults.
    pub fn with_detector(detector: BrowserProfileDetector) -> Self {
        let mut scanner = Self::new();
        scanner.detector = Some(detector);
        scanner
    }

    /// Use an explicit parsed rule pack instead of loading `privacy.json`.
    pub fn with_rules(mut self, rules: PrivacyRulePack) -> Self {
        self.rules = Some(rules);
        self
    }

    /// Load `privacy.json` from a directory (`ASC_RULES_DIR`-style override is
    /// available through [`PrivacyRulePack::load`]).
    pub fn with_rules_from_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.rules = PrivacyRulePack::load_from_dir(dir.as_ref());
        self
    }

    pub fn rules(&self) -> Option<&PrivacyRulePack> {
        self.rules.as_ref()
    }

    fn rules_for(&self, ctx: &ScanContext) -> Option<PrivacyRulePack> {
        self.rules
            .clone()
            .or_else(|| PrivacyRulePack::load(&ctx.paths))
    }

    pub fn detect_profiles(&self, ctx: &ScanContext) -> Vec<BrowserProfile> {
        let rules = self.rules_for(ctx);
        let detector = self
            .detector
            .clone()
            .unwrap_or_else(|| self.build_detector(ctx, rules.as_ref()));
        detector.detect()
    }

    pub(crate) fn effective_simulated_roots(&self, ctx: &ScanContext) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        let mut push_unique = |candidate: PathBuf| {
            if !candidate.as_os_str().is_empty() && !roots.contains(&candidate) {
                roots.push(candidate);
            }
        };

        if let Some(root) = &self.options.simulated_root {
            push_unique(root.clone());
            // Fixture/simulation layouts (e.g. `ASC_ROOT=<root>` with
            // `user_profile = <root>/Users/Test`) keep browser profiles below
            // `ctx.paths.user_profile` inside the simulated root.
            if !ctx.paths.is_native() && ctx.paths.user_profile.starts_with(root) {
                push_unique(ctx.paths.user_profile.clone());
            }
            return roots;
        }

        if !ctx.paths.is_native() {
            for candidate in derived_simulated_roots(&ctx.paths) {
                push_unique(candidate);
            }
        }
        roots
    }

    pub(crate) fn build_detector(
        &self,
        ctx: &ScanContext,
        rules: Option<&PrivacyRulePack>,
    ) -> BrowserProfileDetector {
        let mut detector = BrowserProfileDetector::new();
        detector.max_profiles = self.options.max_profiles;

        // Simulated roots are added first so a cleanable profile wins over a
        // report-only duplicate.
        for root in self.effective_simulated_roots(ctx) {
            if let Some(rules) = rules {
                for browser_root in rules.simulated_roots(&root, false) {
                    detector.add_root(browser_root);
                }
            }
            // The legacy per-platform layout is kept so existing fixtures and
            // portable installations continue to work alongside the pack.
            for browser_root in simulated_roots(&root) {
                detector.add_root(browser_root);
            }
        }

        #[cfg(windows)]
        {
            if self.options.scan_real_browsers && ctx.paths.is_native() {
                if let Some(rules) = rules {
                    for root in rules.windows_roots(&ctx.paths, false) {
                        detector.add_root(root);
                    }
                } else {
                    let local = std::env::var_os("LOCALAPPDATA")
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| ctx.paths.user_profile.join("AppData").join("Local"));
                    let roaming = std::env::var_os("APPDATA")
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| ctx.paths.user_profile.join("AppData").join("Roaming"));
                    for root in chromium_roots(Some(&local), Some(&roaming), false) {
                        detector.add_root(root);
                    }
                    for root in firefox_roots(Some(&roaming), false) {
                        detector.add_root(root);
                    }
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            if self.options.scan_real_browsers && ctx.paths.is_native() {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| ctx.paths.user_profile.clone());
                for root in macos_browser_roots(&home, false) {
                    detector.add_root(root);
                }
            }
        }

        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            if self.options.scan_real_browsers && ctx.paths.is_native() {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| ctx.paths.user_profile.clone());
                for root in linux_config_roots(&home, false) {
                    detector.add_root(root);
                }
                for root in linux_flatpak_roots(&home, false) {
                    detector.add_root(root);
                }
                for root in linux_snap_roots(&home, false) {
                    detector.add_root(root);
                }
                for root in linux_cache_roots(&home) {
                    detector.add_root(root);
                }
            }
        }

        detector
    }
}

impl ScanModule for PrivacyScanner {
    fn id(&self) -> ModuleId {
        ModuleId::PrivacySweep
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        let mut result = ScanResult::empty(ModuleId::PrivacySweep);
        result.deep = ctx.deep;

        if !ctx.wants(ModuleId::PrivacySweep) {
            return Ok(result.finish(started.elapsed()));
        }

        let rules = self.rules_for(ctx);
        let detector = self
            .detector
            .clone()
            .unwrap_or_else(|| self.build_detector(ctx, rules.as_ref()));
        ctx.report(ModuleId::PrivacySweep, 0, 1, "Detecting browser profiles");
        let profiles = detector.detect();
        let total = profiles.len().max(1) as u64;

        let selection = TraceSelection {
            include_passwords: self.options.include_passwords,
            include_bookmarks: self.options.include_bookmarks,
        };
        let sim_roots = self.effective_simulated_roots(ctx);
        let mut running_cache: Option<HashSet<BrowserKind>> = None;
        for (index, profile) in profiles.iter().enumerate() {
            ctx.report(
                ModuleId::PrivacySweep,
                index as u64,
                total,
                &format!("Scanning {}", profile.display_name()),
            );
            let is_simulated = sim_roots
                .iter()
                .any(|root| profile.profile_path.starts_with(root));
            let browser_running = if !is_simulated && !profile.report_only {
                running_cache
                    .get_or_insert_with(crate::browser::running_browsers)
                    .contains(&profile.browser)
            } else {
                false
            };
            let traces = match rules.as_ref() {
                Some(rules) => rules.profile_traces(profile, selection),
                None => profile.traces(selection),
            };
            for trace in traces {
                let locked = browser_running && trace.requires_browser_closed;
                push_item(ctx, &mut result, trace_item(&trace, is_simulated, locked));
            }
        }

        if self.options.include_windows_traces {
            ctx.report(
                ModuleId::PrivacySweep,
                total,
                total,
                "Scanning Windows shell traces",
            );
            for item in windows_trace_items(ctx, &sim_roots) {
                push_item(ctx, &mut result, item);
            }
        }

        ctx.report(
            ModuleId::PrivacySweep,
            total,
            total,
            "Privacy sweep complete",
        );
        Ok(result.finish(started.elapsed()))
    }

    fn fix(
        &self,
        items: &[ProblemItem],
        ctx: &asc_core::FixContext,
    ) -> Result<asc_core::FixResult> {
        crate::cleaner::PrivacyCleaner::clean(items, ctx)
    }
}

fn push_item(ctx: &ScanContext, result: &mut ScanResult, mut item: ProblemItem) {
    item.ensure_id();
    if ctx.config.is_ignored(&item.id) {
        return;
    }
    result.push(item);
}

fn trace_item(trace: &BrowserTrace, is_simulated: bool, browser_locked: bool) -> ProblemItem {
    let title = format!("{} - {}", trace.profile.display_name(), trace.kind.label());
    let mut description = format!(
        "{} {} trace: {} ({})",
        trace.profile.browser_name,
        trace.profile.profile_name,
        trace.path.display(),
        asc_core::util::human_size(trace.size)
    );
    if browser_locked {
        description.push_str(" [Browser is currently running; close it before cleaning]");
    }
    let risk = if trace.report_only {
        Risk::Info
    } else {
        trace.risk
    };
    let action = if trace.report_only {
        FixAction::Noop
    } else if trace.sqlite.is_some() {
        FixAction::Custom {
            handler: "privacy.sqlite_delete".into(),
        }
    } else if trace.is_dir {
        FixAction::DeleteDirectory
    } else {
        FixAction::DeleteFile
    };

    let mut item = ProblemItem::new(ModuleId::PrivacySweep, title)
        .with_path(trace.path.clone())
        .with_size(trace.size)
        .with_weight(trace.count)
        .with_risk(risk)
        .with_action(action)
        .with_description(description);
    item.fixable = !trace.report_only;
    item.metadata
        .insert("browser".into(), trace.profile.browser_name.clone());
    item.metadata.insert(
        "browser_key".into(),
        trace.profile.browser.key().to_string(),
    );
    item.metadata
        .insert("profile".into(), trace.profile.profile_name.clone());
    item.metadata.insert(
        "profile_path".into(),
        trace.profile.profile_path.to_string_lossy().into_owned(),
    );
    item.metadata
        .insert("trace_kind".into(), trace.kind.key().to_string());
    item.metadata
        .insert("clean_method".into(), trace.clean_method().to_string());
    item.metadata
        .insert("trace_count".into(), trace.count.to_string());
    item.metadata
        .insert("is_dir".into(), bool_meta(trace.is_dir));
    item.metadata.insert(
        "default_selected".into(),
        bool_meta(trace.kind.default_selected() && !trace.report_only),
    );
    if let Some(version) = &trace.profile.version {
        item.metadata
            .insert("browser_version".into(), version.clone());
    }
    if trace.report_only {
        item.metadata.insert("report_only".into(), "1".into());
    }
    if is_simulated {
        item.metadata.insert("simulated".into(), "1".into());
    }
    if browser_locked {
        item.metadata.insert("browser_locked".into(), "1".into());
    }
    if trace.requires_browser_closed {
        item.metadata
            .insert("requires_browser_closed".into(), "1".into());
    }
    if trace.requires_confirmation {
        item.metadata
            .insert("requires_confirmation".into(), "1".into());
    }
    if trace.sensitive {
        let kind = if trace.kind == TraceKind::PasswordStore {
            "password"
        } else {
            "bookmark"
        };
        item.metadata.insert("sensitive".into(), kind.into());
    }
    if let Some(spec) = &trace.sqlite {
        if let Ok(json) = serde_json::to_string(spec) {
            item.metadata.insert("sqlite_spec".into(), json);
        }
    }
    if !trace.note.is_empty() {
        item.metadata.insert("note".into(), trace.note.clone());
    }
    item
}

fn bool_meta(value: bool) -> String {
    if value {
        "1".into()
    } else {
        "0".into()
    }
}

// ---------------------------------------------------------------------------
// Windows shell traces
// ---------------------------------------------------------------------------

/// Derive simulated browser/trace roots from a non-native [`asc_core::AppPaths`]
/// layout (such as `aegis --root <dir>` or `AppPaths::simulation()`).
///
/// Never promotes the live host `$HOME`/`%USERPROFILE%` into a cleanable
/// simulated root.
fn derived_simulated_roots(paths: &asc_core::AppPaths) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_unique = |candidate: PathBuf| {
        if !candidate.as_os_str().is_empty() && !roots.contains(&candidate) {
            roots.push(candidate);
        }
    };

    let valid_parent = |p: &Path| -> Option<PathBuf> {
        let parent = p.parent()?;
        if parent.as_os_str().is_empty() || parent == Path::new("/") {
            return None;
        }
        Some(parent.to_path_buf())
    };

    let layout_root = valid_parent(&paths.windows_dir)
        .or_else(|| valid_parent(&paths.common_app_data))
        .or_else(|| valid_parent(&paths.install_dir));

    if let Some(ref root) = layout_root {
        push_unique(root.clone());
    }
    if paths
        .install_dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("install"))
    {
        if let Some(parent) = valid_parent(&paths.install_dir) {
            push_unique(parent);
        }
    }
    if !paths.data_dir.as_os_str().is_empty() {
        push_unique(paths.data_dir.clone());
    }

    let live_home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
        .map(PathBuf::from);
    let user_is_isolated = layout_root
        .as_ref()
        .is_some_and(|root| paths.user_profile.starts_with(root))
        || live_home
            .as_ref()
            .is_none_or(|home| paths.user_profile != *home);
    if user_is_isolated && !paths.user_profile.as_os_str().is_empty() {
        push_unique(paths.user_profile.clone());
    }

    roots
}

fn windows_bases(ctx: &ScanContext, sim_roots: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    let mut bases: Vec<(PathBuf, PathBuf)> = Vec::new();

    #[cfg(windows)]
    if ctx.paths.is_native() {
        let local = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| ctx.paths.user_profile.join("AppData").join("Local"));
        let roaming = std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| ctx.paths.user_profile.join("AppData").join("Roaming"));
        bases.push((roaming, local));
    }
    #[cfg(not(windows))]
    let _ = ctx;

    for root in sim_roots {
        for appdata in [root.join("AppData"), root.join("appdata")] {
            bases.push((appdata.join("Roaming"), appdata.join("Local")));
        }
        bases.push((root.join("Roaming"), root.join("Local")));
        let microsoft_windows = root.join("Microsoft").join("Windows");
        if microsoft_windows.join("Recent").is_dir() || microsoft_windows.join("Explorer").is_dir()
        {
            bases.push((root.clone(), root.clone()));
        }
    }

    let mut seen = HashSet::new();
    bases.retain(|(roaming, local)| {
        seen.insert((
            roaming.to_string_lossy().to_lowercase(),
            local.to_string_lossy().to_lowercase(),
        ))
    });
    bases
}

fn windows_trace_items(ctx: &ScanContext, sim_roots: &[PathBuf]) -> Vec<ProblemItem> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    for (roaming, local) in windows_bases(ctx, sim_roots) {
        let recent = roaming.join("Microsoft").join("Windows").join("Recent");
        if recent.is_dir() {
            let mut item = custom_item(
                "Recent Documents",
                recent.clone(),
                util::flat_dir_size(&recent),
                "privacy.recent_files",
                "Recent documents list (`%APPDATA%\\Microsoft\\Windows\\Recent`). \
                 Jump-list subdirectories are handled separately.",
            );
            item.metadata.insert(
                "preserve_subdirs".into(),
                "AutomaticDestinations,CustomDestinations".into(),
            );
            item.metadata
                .insert("windows_trace".into(), "recent_docs".into());
            push_unique(&mut items, &mut seen, item);
        }

        for (subdir, label) in [
            ("AutomaticDestinations", "Taskbar Jump Lists (automatic)"),
            ("CustomDestinations", "Taskbar Jump Lists (custom)"),
        ] {
            let path = recent.join(subdir);
            if path.is_dir() {
                let mut item = custom_item(
                    label,
                    path.clone(),
                    util::path_size(&path),
                    "privacy.directory",
                    "Taskbar jump-list database files.",
                );
                item.metadata
                    .insert("windows_trace".into(), "jump_list".into());
                push_unique(&mut items, &mut seen, item);
            }
        }

        let explorer = local.join("Microsoft").join("Windows").join("Explorer");
        if explorer.is_dir() {
            let (count, size) = matching_files(&explorer, "thumbcache_", ".db");
            if count > 0 {
                let mut item = custom_item(
                    "Thumbnail Cache",
                    explorer.clone(),
                    size,
                    "privacy.glob_files",
                    "Windows Explorer thumbnail cache (`thumbcache_*.db`).",
                );
                item.metadata
                    .insert("file_prefix".into(), "thumbcache_".into());
                item.metadata.insert("file_suffix".into(), ".db".into());
                item.metadata
                    .insert("windows_trace".into(), "thumbnail_cache".into());
                push_unique(&mut items, &mut seen, item);
            }
        }
    }

    // Registry-backed shell history. The cleaner validates these roots again
    // and only deletes HKCU Explorer / IE TypedURLs values.
    for (key, title, trace) in [
        (
            r"HKCU\Software\Microsoft\Internet Explorer\TypedURLs",
            "Typed URLs (Internet Explorer)",
            "typed_urls",
        ),
        (
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
            "Typed paths (Explorer)",
            "typed_paths",
        ),
        (
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
            "Run dialog history (RunMRU)",
            "run_mru",
        ),
        (
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
            "Recent documents list (RecentDocs)",
            "recent_docs_mru",
        ),
    ] {
        let mut item = custom_item(
            title,
            PathBuf::from(key),
            0,
            "privacy.registry_delete",
            "Registry MRU list removed by the privacy sweep.",
        );
        item.path = None;
        item.metadata.insert("registry_key".into(), key.into());
        item.metadata.insert("windows_trace".into(), trace.into());
        push_unique(&mut items, &mut seen, item);
    }

    // Clipboard and DNS are report-only in the sweep (matching the product's
    // warning notes), but the actual flush/clear helpers are available.
    let mut clipboard = custom_item(
        "Clipboard contents",
        PathBuf::new(),
        0,
        "privacy.clipboard_clear",
        "Report only: clipboard contents are not part of the automatic fix.",
    );
    clipboard.path = None;
    clipboard.fixable = false;
    clipboard.action = FixAction::Noop;
    clipboard.metadata.insert("report_only".into(), "1".into());
    clipboard
        .metadata
        .insert("clean_method".into(), "system".into());
    clipboard
        .metadata
        .insert("system_action".into(), "clipboard_clear".into());
    clipboard
        .metadata
        .insert("windows_trace".into(), "clipboard".into());
    push_unique(&mut items, &mut seen, clipboard);

    let mut dns = custom_item(
        "DNS Cache",
        PathBuf::new(),
        0,
        "privacy.dns_flush",
        "Report only: DNS cache flush is offered as a separate system action.",
    );
    dns.path = None;
    dns.fixable = false;
    dns.action = FixAction::Noop;
    dns.metadata.insert("report_only".into(), "1".into());
    dns.metadata.insert("clean_method".into(), "system".into());
    dns.metadata
        .insert("system_action".into(), "dns_flush".into());
    dns.metadata
        .insert("windows_trace".into(), "dns_cache".into());
    push_unique(&mut items, &mut seen, dns);

    items
}

fn custom_item(
    title: &str,
    path: PathBuf,
    size: u64,
    handler: &str,
    description: &str,
) -> ProblemItem {
    let action = FixAction::Custom {
        handler: handler.to_string(),
    };
    let mut item = ProblemItem::new(ModuleId::PrivacySweep, title)
        .with_size(size)
        .with_risk(Risk::Low)
        .with_action(action)
        .with_description(description.to_string());
    if !path.as_os_str().is_empty() {
        item.path = Some(path);
    }
    item.metadata.insert(
        "clean_method".into(),
        handler.trim_start_matches("privacy.").to_string(),
    );
    item
}

fn matching_files(dir: &Path, prefix: &str, suffix: &str) -> (u64, u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0u64;
    let mut size = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with(prefix) && name.ends_with(suffix) {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    count += 1;
                    size += meta.len();
                }
            }
        }
    }
    (count, size)
}

fn push_unique(items: &mut Vec<ProblemItem>, seen: &mut HashSet<String>, item: ProblemItem) {
    let key = format!(
        "{}|{}",
        item.title,
        item.path
            .as_ref()
            .map(|p| p.to_string_lossy().to_lowercase())
            .unwrap_or_default()
    );
    if seen.insert(key) {
        items.push(item);
    }
}

/// Exposed for CLI/tests: the registry roots this scanner is allowed to touch.
pub fn allowed_registry_roots() -> &'static [&'static str] {
    &[
        r"HKCU\Software\Microsoft\Internet Explorer\TypedURLs",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "sqlite")]
    use asc_core::FixContext;
    use asc_core::{AppConfig, AppPaths, Edition};

    fn paths(root: &Path) -> AppPaths {
        let mut paths = AppPaths::discover();
        paths.install_dir = root.join("install");
        paths.user_profile = root.join("home");
        paths
    }

    fn scanner(root: &Path) -> PrivacyScanner {
        let options = PrivacyOptions {
            simulated_root: Some(root.to_path_buf()),
            scan_real_browsers: false,
            include_windows_traces: true,
            include_bookmarks: false,
            include_passwords: true,
            max_profiles: 64,
        };
        PrivacyScanner::with_options(options)
    }

    fn ctx(root: &Path) -> ScanContext {
        ScanContext::new(paths(root), AppConfig::default(), Edition::Free)
    }

    fn write(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, b"trace").unwrap();
    }

    #[test]
    fn creates_items_for_browser_traces() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sim");
        let profile = root.join("AppData/Local/Google/Chrome/User Data/Default");
        write(&profile.join("History"));
        write(&profile.join("Network/Cookies"));
        write(&profile.join("Web Data"));
        std::fs::create_dir_all(profile.join("Cache")).unwrap();
        write(&profile.join("Local Storage/leveldb/000003.log"));
        std::fs::create_dir_all(profile.join("Sessions")).unwrap();
        write(&profile.join("Bookmarks"));

        let result = scanner(&root).scan(&ctx(dir.path())).unwrap();
        let kinds: Vec<&str> = result
            .items
            .iter()
            .filter_map(|item| item.metadata.get("trace_kind").map(String::as_str))
            .collect();
        assert!(kinds.contains(&"history"));
        assert!(kinds.contains(&"cookies"));
        assert!(kinds.contains(&"cache"));
        assert!(kinds.contains(&"site_data"));
        assert!(kinds.contains(&"session"));
        assert!(kinds.contains(&"form_data"));
        // Bookmarks are excluded unless explicitly requested.
        assert!(!kinds.contains(&"bookmarks"));
        assert!(result.problems > 0);
        assert!(result.bytes > 0);
    }

    #[test]
    fn password_items_are_sensitive_and_can_be_excluded() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sim");
        let profile = root.join("AppData/Local/Google/Chrome/User Data/Default");
        write(&profile.join("History"));
        write(&profile.join("Login Data"));

        let result = scanner(&root).scan(&ctx(dir.path())).unwrap();
        let password = result
            .items
            .iter()
            .find(|i| i.metadata.get("sensitive").map(String::as_str) == Some("password"))
            .expect("password trace");
        assert_eq!(
            password
                .metadata
                .get("default_selected")
                .map(String::as_str),
            Some("0")
        );
        assert!(password.fixable);

        let options = PrivacyOptions {
            simulated_root: Some(root),
            scan_real_browsers: false,
            include_windows_traces: false,
            include_passwords: false,
            ..PrivacyOptions::default()
        };
        let result = PrivacyScanner::with_options(options)
            .scan(&ctx(dir.path()))
            .unwrap();
        assert!(!result
            .items
            .iter()
            .any(|i| i.metadata.get("sensitive").map(String::as_str) == Some("password")));
    }

    #[test]
    fn bookmarks_can_be_included_explicitly() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sim");
        let profile = root.join("config/google-chrome/Default");
        write(&profile.join("History"));
        write(&profile.join("Bookmarks"));

        let options = PrivacyOptions {
            simulated_root: Some(root),
            scan_real_browsers: false,
            include_windows_traces: false,
            include_bookmarks: true,
            include_passwords: true,
            max_profiles: 64,
        };
        let result = PrivacyScanner::with_options(options)
            .scan(&ctx(dir.path()))
            .unwrap();
        let bookmark = result
            .items
            .iter()
            .find(|i| i.metadata.get("trace_kind").map(String::as_str) == Some("bookmarks"))
            .expect("bookmark trace");
        assert_eq!(
            bookmark.metadata.get("sensitive").map(String::as_str),
            Some("bookmark")
        );
        assert_eq!(
            bookmark
                .metadata
                .get("default_selected")
                .map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn ignore_list_filters_scanned_items() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sim");
        let profile = root.join("AppData/Local/Google/Chrome/User Data/Default");
        write(&profile.join("History"));
        write(&profile.join("Network/Cookies"));

        let mut context = ctx(dir.path());
        let first = scanner(&root).scan(&context).unwrap();
        let ignored = first.items[0].id.clone();
        context.config.ignored_ids.push(ignored.clone());
        let second = scanner(&root).scan(&context).unwrap();
        assert!(!second.items.iter().any(|item| item.id == ignored));
    }

    #[test]
    fn simulated_windows_traces_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sim");
        let roaming = root.join("AppData/Roaming/Microsoft/Windows/Recent");
        write(&roaming.join("document.lnk"));
        write(&roaming.join("AutomaticDestinations/app.automaticDestinations-ms"));
        let local = root.join("AppData/Local/Microsoft/Windows/Explorer");
        write(&local.join("thumbcache_96.db"));
        write(&local.join("unrelated.txt"));

        let result = scanner(&root).scan(&ctx(dir.path())).unwrap();
        let traces: Vec<&str> = result
            .items
            .iter()
            .filter_map(|item| item.metadata.get("windows_trace").map(String::as_str))
            .collect();
        assert!(traces.contains(&"recent_docs"));
        assert!(traces.contains(&"jump_list"));
        assert!(traces.contains(&"thumbnail_cache"));
        assert!(traces.contains(&"run_mru"));
        assert!(traces.contains(&"typed_urls"));
        assert!(traces.contains(&"clipboard"));
        assert!(traces.contains(&"dns_cache"));

        let dns = result
            .items
            .iter()
            .find(|i| i.metadata.get("windows_trace").map(String::as_str) == Some("dns_cache"))
            .unwrap();
        assert!(!dns.fixable);
        assert_eq!(
            dns.metadata.get("report_only").map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn report_only_profile_items_are_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let chrome_root = dir.path().join("home/.config/google-chrome");
        let profile = chrome_root.join("Default");
        write(&profile.join("History"));
        let mut detector = BrowserProfileDetector::new();
        detector.add_chromium_root_report_only(crate::browser::BrowserKind::Chrome, chrome_root);
        let scanner = PrivacyScanner::with_detector(detector);
        let result = scanner.scan(&ctx(dir.path())).unwrap();
        let browser_items: Vec<&ProblemItem> = result
            .items
            .iter()
            .filter(|item| item.metadata.contains_key("trace_kind"))
            .collect();
        assert!(!browser_items.is_empty());
        for item in browser_items {
            assert_eq!(
                item.metadata.get("report_only").map(String::as_str),
                Some("1")
            );
            assert!(!item.fixable);
        }
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn scanner_fix_delegates_to_cleaner() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sim");
        let file = root.join("AppData/Local/Google/Chrome/User Data/Default/History");
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let conn = rusqlite::Connection::open(&file).unwrap();
        conn.execute_batch(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);
             CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER);
             INSERT INTO urls (url) VALUES ('https://example.com');
             INSERT INTO visits (url) VALUES (1);",
        )
        .unwrap();
        drop(conn);

        let scan_ctx = ctx(dir.path());
        let result = scanner(&root).scan(&scan_ctx).unwrap();
        let item = result
            .items
            .iter()
            .find(|i| i.metadata.get("trace_kind").map(String::as_str) == Some("history"))
            .unwrap()
            .clone();
        let mut fix_ctx = FixContext::new(paths(dir.path()), AppConfig::default(), Edition::Free);
        fix_ctx.backup = true;
        fix_ctx.selected = Some(vec![item.id.clone()]);
        let fix = scanner(&root).fix(&[item], &fix_ctx).unwrap();
        assert_eq!(fix.fixed, 1);
        assert!(
            file.exists(),
            "targeted SQLite cleaning keeps the database file"
        );
        let conn = rusqlite::Connection::open(&file).unwrap();
        let urls: i64 = conn
            .query_row("SELECT COUNT(*) FROM urls", [], |r| r.get(0))
            .unwrap();
        assert_eq!(urls, 0);
    }

    #[test]
    fn default_scanner_discovers_simulated_profiles_from_ctx_paths_without_env() {
        use std::ffi::OsString;
        use std::sync::Mutex;

        static ENV_LOCK: Mutex<()> = Mutex::new(());

        struct EnvGuard {
            saved: Vec<(&'static str, Option<OsString>)>,
        }

        impl EnvGuard {
            fn capture(names: &[&'static str]) -> Self {
                let saved = names
                    .iter()
                    .map(|name| (*name, std::env::var_os(name)))
                    .collect();
                Self { saved }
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

        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = EnvGuard::capture(&[
            "ASC_PRIVACY_ROOT",
            "ASC_ROOT",
            "ASC_PRIVACY_REAL_BROWSERS",
            "ASC_PRIVACY_WINDOWS_TRACES",
        ]);
        std::env::remove_var("ASC_PRIVACY_ROOT");
        std::env::remove_var("ASC_ROOT");
        std::env::set_var("ASC_PRIVACY_REAL_BROWSERS", "0");

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let sim_paths = AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata").join("AegisCare"),
            local_low_dir: root.join("locallow").join("AegisCare"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("user"),
        };
        assert!(!sim_paths.is_native());

        let profile = sim_paths
            .user_profile
            .join("AppData/Local/Google/Chrome/User Data/Default");
        write(&profile.join("History"));
        write(&profile.join("Network/Cookies"));

        let scan_ctx = ScanContext::new(sim_paths, AppConfig::default(), Edition::Free);
        let scanner = PrivacyScanner::default();
        assert!(scanner.options.simulated_root.is_none());

        let result = scanner.scan(&scan_ctx).unwrap();
        let kinds: Vec<&str> = result
            .items
            .iter()
            .filter_map(|item| item.metadata.get("trace_kind").map(String::as_str))
            .collect();
        assert!(kinds.contains(&"history"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"cookies"), "kinds: {kinds:?}");
        assert!(result.items.iter().any(|item| item.fixable
            && item.metadata.get("trace_kind").map(String::as_str) == Some("history")));

        // Verify `PrivacyOptions::from_env` falls back to `ASC_ROOT` and prefers `ASC_PRIVACY_ROOT`.
        std::env::set_var("ASC_ROOT", root);
        let from_asc_root = PrivacyOptions::from_env();
        assert_eq!(from_asc_root.simulated_root.as_deref(), Some(root));
        assert!(from_asc_root.include_windows_traces);

        let override_root = root.join("privacy-override");
        std::env::set_var("ASC_PRIVACY_ROOT", &override_root);
        let from_privacy_root = PrivacyOptions::from_env();
        assert_eq!(
            from_privacy_root.simulated_root.as_deref(),
            Some(override_root.as_path())
        );
    }

    #[test]
    fn locked_browser_trace_surfaces_running_warning_in_description() {
        let dir = tempfile::tempdir().unwrap();
        let history = dir.path().join("Default/History");
        write(&history);
        let profile = BrowserProfile::new(
            BrowserKind::Chrome,
            None,
            "Default",
            dir.path().join("Default"),
            Some(dir.path().to_path_buf()),
            false,
        );
        let trace = profile
            .traces(TraceSelection::default())
            .into_iter()
            .find(|t| t.kind == TraceKind::History)
            .unwrap();
        let locked_item = trace_item(&trace, false, true);
        assert_eq!(
            locked_item
                .metadata
                .get("browser_locked")
                .map(String::as_str),
            Some("1")
        );
        assert!(locked_item.description.contains("currently running"));
    }

    #[test]
    fn non_native_app_paths_ignore_host_windows_env_vars() {
        use std::ffi::OsString;
        use std::sync::Mutex;

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved: Vec<(&'static str, Option<OsString>)> = ["LOCALAPPDATA", "APPDATA", "HOME"]
            .into_iter()
            .map(|k| (k, std::env::var_os(k)))
            .collect();

        let dir = tempfile::tempdir().unwrap();
        let host_fake = dir.path().join("host-env-leak");
        std::env::set_var("LOCALAPPDATA", host_fake.join("Local"));
        std::env::set_var("APPDATA", host_fake.join("Roaming"));
        std::env::set_var("HOME", host_fake.join("Home"));

        let sandbox = dir.path().join("sandbox");
        let sim_paths = AppPaths {
            install_dir: sandbox.join("install"),
            data_dir: sandbox.join("appdata").join("AegisCare"),
            local_low_dir: sandbox.join("locallow").join("AegisCare"),
            common_app_data: sandbox.join("programdata"),
            program_files: sandbox.join("program-files"),
            program_files_x86: sandbox.join("program-files-x86"),
            windows_dir: sandbox.join("windows"),
            temp_dir: sandbox.join("temp"),
            user_profile: sandbox.join("user"),
        };
        assert!(!sim_paths.is_native());

        let scan_ctx = ScanContext::new(sim_paths, AppConfig::default(), Edition::Free);
        let scanner = PrivacyScanner::with_options(PrivacyOptions {
            scan_real_browsers: true,
            include_windows_traces: true,
            ..PrivacyOptions::default()
        });
        let sim_roots = scanner.effective_simulated_roots(&scan_ctx);
        let bases = windows_bases(&scan_ctx, &sim_roots);
        for (roaming, local) in &bases {
            assert!(
                !roaming.starts_with(&host_fake) && !local.starts_with(&host_fake),
                "leaked host APPDATA/LOCALAPPDATA into non-native windows_bases: {bases:?}"
            );
        }

        let detector = scanner.build_detector(&scan_ctx, None);
        for root in detector.roots() {
            assert!(
                !root.path.starts_with(&host_fake),
                "leaked host APPDATA/LOCALAPPDATA into detector: {}",
                root.path.display()
            );
        }

        for (k, v) in saved {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}
