//! Browser profile discovery for Chromium-family browsers and Firefox.
//!
//! Paths mirror the lists extracted from `ASC.exe`:
//! `File1=%localappdata%\Google\Chrome\User Data\*|History`,
//! `File1=%appdata%\Microsoft\Edge\User Data\*|History`,
//! `File2=%appdata%\Mozilla\Firefox\Profiles\*|cookies.sqlite`,
//! `File1=%appdata%\Opera Software\Opera Stable|History`,
//! `BraveSoftware\Brave-Browser\User Data\`, `Vivaldi`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use asc_core::ini::Ini;

use crate::browser::{BrowserKind, BrowserProfile};

/// One filesystem location that may contain browser profiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserRoot {
    pub path: PathBuf,
    pub browser: BrowserKind,
    pub report_only: bool,
    /// Directory-name globs for child profiles. Empty means the built-in
    /// `Default`/`Profile *` rule.
    pub profile_globs: Vec<String>,
    /// The root is already a profile (Opera Stable) instead of a container.
    pub root_is_profile: bool,
}

impl BrowserRoot {
    pub fn chromium(browser: BrowserKind, path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            browser,
            report_only: false,
            profile_globs: Vec::new(),
            root_is_profile: false,
        }
    }

    pub fn firefox(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            browser: BrowserKind::Firefox,
            report_only: false,
            profile_globs: Vec::new(),
            root_is_profile: false,
        }
    }

    pub fn safari(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            browser: BrowserKind::Safari,
            report_only: false,
            profile_globs: Vec::new(),
            root_is_profile: true,
        }
    }

    pub fn with_profile_globs(
        mut self,
        globs: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.profile_globs = globs.into_iter().map(Into::into).collect();
        self
    }

    pub fn as_profile_root(mut self) -> Self {
        self.root_is_profile = true;
        self
    }

    pub fn as_report_only(mut self) -> Self {
        self.report_only = true;
        self
    }

    pub fn with_mode(mut self, report_only: bool) -> Self {
        self.report_only = report_only;
        self
    }
}

/// Discovers [`BrowserProfile`]s below a set of roots.
#[derive(Debug, Clone)]
pub struct BrowserProfileDetector {
    roots: Vec<BrowserRoot>,
    pub max_profiles: usize,
}

impl Default for BrowserProfileDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserProfileDetector {
    pub fn new() -> Self {
        Self {
            roots: Vec::new(),
            max_profiles: 128,
        }
    }

    pub fn add_root(&mut self, root: BrowserRoot) {
        self.roots.push(root);
    }

    pub fn add_chromium_root(&mut self, browser: BrowserKind, path: impl Into<PathBuf>) {
        self.add_root(BrowserRoot::chromium(browser, path));
    }

    pub fn add_chromium_root_report_only(
        &mut self,
        browser: BrowserKind,
        path: impl Into<PathBuf>,
    ) {
        self.add_root(BrowserRoot::chromium(browser, path).as_report_only());
    }

    pub fn add_firefox_root(&mut self, path: impl Into<PathBuf>) {
        self.add_root(BrowserRoot::firefox(path));
    }

    pub fn add_firefox_root_report_only(&mut self, path: impl Into<PathBuf>) {
        self.add_root(BrowserRoot::firefox(path).as_report_only());
    }

    pub fn add_safari_root(&mut self, path: impl Into<PathBuf>) {
        self.add_root(BrowserRoot::safari(path));
    }

    pub fn with_root(mut self, root: BrowserRoot) -> Self {
        self.add_root(root);
        self
    }

    pub fn roots(&self) -> &[BrowserRoot] {
        &self.roots
    }

    /// Detect all profiles, replacing a report-only duplicate with a
    /// cleanable one when the same profile is reachable through two roots.
    pub fn detect(&self) -> Vec<BrowserProfile> {
        let mut out: Vec<BrowserProfile> = Vec::new();
        for root in &self.roots {
            let found = match root.browser {
                BrowserKind::Firefox => detect_firefox(root),
                BrowserKind::Safari => detect_safari(root),
                _ => detect_chromium(root),
            };
            for profile in found {
                if out.len() >= self.max_profiles {
                    break;
                }
                if let Some(existing) = out.iter_mut().find(|p| p.identity() == profile.identity())
                {
                    if existing.report_only && !profile.report_only {
                        *existing = profile;
                    }
                    continue;
                }
                out.push(profile);
            }
        }
        out.sort_by(|a, b| {
            a.browser
                .cmp(&b.browser)
                .then_with(|| a.profile_path.cmp(&b.profile_path))
        });
        out
    }
}

fn sorted_dirs(path: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(path)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    dirs
}

fn read_trimmed(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

fn chromium_version(user_data: &Path, profile: &Path) -> Option<String> {
    for candidate in [
        user_data.join("Last Version"),
        user_data.join("LastVersion"),
        profile.join("Last Version"),
    ] {
        if let Some(version) = read_trimmed(&candidate) {
            return Some(version);
        }
    }
    None
}

fn firefox_version(profile: &Path) -> Option<String> {
    let compatibility = Ini::load_or_default(profile.join("compatibility.ini"));
    if let Some(version) = compatibility.get("Compatibility", "LastVersion") {
        if !version.trim().is_empty() {
            return Some(version.trim().to_string());
        }
    }
    let application = Ini::load_or_default(profile.join("application.ini"));
    application
        .get("App", "Version")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

pub(crate) fn has_chromium_markers(path: &Path) -> bool {
    const FILES: &[&str] = &[
        "History",
        "Cookies",
        "Web Data",
        "Login Data",
        "Preferences",
        "Bookmarks",
        "Top Sites",
        "Current Session",
        "Last Session",
    ];
    if FILES.iter().any(|name| path.join(name).is_file()) {
        return true;
    }
    if path.join("Network").join("Cookies").is_file() {
        return true;
    }
    const DIRS: &[&str] = &[
        "Cache",
        "Code Cache",
        "GPUCache",
        "Media Cache",
        "Local Storage",
        "IndexedDB",
        "Sessions",
        "Session Storage",
        "Service Worker",
    ];
    DIRS.iter().any(|name| path.join(name).is_dir())
}

fn has_firefox_markers(path: &Path) -> bool {
    const FILES: &[&str] = &[
        "places.sqlite",
        "cookies.sqlite",
        "formhistory.sqlite",
        "prefs.js",
        "compatibility.ini",
        "times.json",
        "sessionstore.jsonlz4",
    ];
    if FILES.iter().any(|name| path.join(name).is_file()) {
        return true;
    }
    ["sessionstore-backups", "cache2", "storage"]
        .iter()
        .any(|name| path.join(name).is_dir())
}

fn has_safari_markers(path: &Path) -> bool {
    const FILES: &[&str] = &[
        "History.db",
        "Downloads.plist",
        "LastSession.plist",
        "Bookmarks.plist",
        "Cookies.binarycookies",
    ];
    if FILES.iter().any(|name| path.join(name).is_file()) {
        return true;
    }
    ["LocalStorage", "Databases", "Favicon Cache"]
        .iter()
        .any(|name| path.join(name).is_dir())
}

fn detect_safari(root: &BrowserRoot) -> Vec<BrowserProfile> {
    let base = &root.path;
    if !base.is_dir() || !has_safari_markers(base) {
        return Vec::new();
    }
    vec![BrowserProfile::new(
        BrowserKind::Safari,
        None,
        "Default",
        base,
        Some(base.clone()),
        root.report_only,
    )]
}

fn is_chromium_profile_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "default" || lower.starts_with("profile ")
}

/// Case-insensitive single-segment glob (`*` only). Used for the profile
/// directory globs in `privacy.json`.
fn profile_name_matches(globs: &[String], name: &str) -> bool {
    if globs.is_empty() {
        return is_chromium_profile_name(name);
    }
    let name = name.to_ascii_lowercase();
    globs.iter().any(|glob| {
        let glob = glob.trim().to_ascii_lowercase();
        if glob == "." || glob == "*" {
            return true;
        }
        match glob.split_once('*') {
            Some((prefix, suffix)) => {
                name.starts_with(prefix)
                    && name.ends_with(suffix)
                    && name.len() >= prefix.len() + suffix.len()
            }
            None => name == glob,
        }
    })
}

fn detect_chromium(root: &BrowserRoot) -> Vec<BrowserProfile> {
    let user_data = &root.path;
    if !user_data.is_dir() {
        return Vec::new();
    }

    // `root_is_profile` templates (Opera) keep the profile directly in the
    // root. Prefer that interpretation when the pack says so, but still allow
    // the legacy empty-root fallback below.
    if root.root_is_profile && has_chromium_markers(user_data) {
        return vec![BrowserProfile::new(
            root.browser,
            chromium_version(user_data, user_data),
            "Default",
            user_data,
            Some(user_data.clone()),
            root.report_only,
        )];
    }

    let mut profiles = Vec::new();
    for dir in sorted_dirs(user_data) {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !profile_name_matches(&root.profile_globs, &name) || !has_chromium_markers(&dir) {
            continue;
        }
        profiles.push(BrowserProfile::new(
            root.browser,
            chromium_version(user_data, &dir),
            name,
            dir,
            Some(user_data.clone()),
            root.report_only,
        ));
    }

    // Opera (and some portable installations) keep the profile directly in
    // the root instead of a `Default`/`Profile N` child.
    if profiles.is_empty() && has_chromium_markers(user_data) {
        profiles.push(BrowserProfile::new(
            root.browser,
            chromium_version(user_data, user_data),
            "Default",
            user_data,
            Some(user_data.clone()),
            root.report_only,
        ));
    }
    profiles
}

fn detect_firefox(root: &BrowserRoot) -> Vec<BrowserProfile> {
    let base = &root.path;
    if !base.is_dir() {
        return Vec::new();
    }

    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    let mut seen = HashSet::new();
    let profiles_ini = base.join("profiles.ini");
    if profiles_ini.is_file() {
        let ini = Ini::load_or_default(&profiles_ini);
        for section in ini.section_names() {
            if !section.to_ascii_lowercase().starts_with("profile") {
                continue;
            }
            let Some(path_value) = ini.get(&section, "Path") else {
                continue;
            };
            let relative = ini
                .get(&section, "IsRelative")
                .map(|v| v.trim() != "0")
                .unwrap_or(true);
            let resolved = if relative {
                base.join(path_value)
            } else {
                PathBuf::from(path_value)
            };
            if !seen.insert(resolved.clone()) {
                continue;
            }
            let name = ini
                .get(&section, "Name")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    resolved
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                })
                .unwrap_or_else(|| "default".to_string());
            candidates.push((resolved, name));
        }
    }

    // No usable profiles.ini (or a fresh profile): fall back to directories
    // with Firefox markers.
    if candidates.is_empty() {
        for dir in sorted_dirs(base) {
            if has_firefox_markers(&dir) {
                let name = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "default".to_string());
                candidates.push((dir, name));
            }
        }
    }

    let mut profiles = Vec::new();
    for (path, name) in candidates {
        if !path.is_dir() || !has_firefox_markers(&path) {
            continue;
        }
        if !root.profile_globs.is_empty() {
            let dir_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !profile_name_matches(&root.profile_globs, &dir_name) {
                continue;
            }
        }
        profiles.push(BrowserProfile::new(
            BrowserKind::Firefox,
            firefox_version(&path),
            name,
            path,
            Some(base.clone()),
            root.report_only,
        ));
    }
    profiles
}

/// Chromium roots below `%LOCALAPPDATA%` and `%APPDATA%`.
pub fn chromium_roots(
    local_appdata: Option<&Path>,
    roaming_appdata: Option<&Path>,
    report_only: bool,
) -> Vec<BrowserRoot> {
    let mut out = Vec::new();
    if let Some(local) = local_appdata {
        for (browser, relative) in [
            (
                BrowserKind::Chrome,
                &["Google", "Chrome", "User Data"] as &[&str],
            ),
            (BrowserKind::Edge, &["Microsoft", "Edge", "User Data"]),
            (
                BrowserKind::Brave,
                &["BraveSoftware", "Brave-Browser", "User Data"],
            ),
            (BrowserKind::Vivaldi, &["Vivaldi", "User Data"]),
        ] {
            let mut path = local.to_path_buf();
            for part in relative {
                path.push(part);
            }
            out.push(BrowserRoot::chromium(browser, path).with_mode(report_only));
        }
        out.push(
            BrowserRoot::chromium(
                BrowserKind::Opera,
                local.join("Opera Software").join("Opera Stable"),
            )
            .with_mode(report_only),
        );
    }
    if let Some(roaming) = roaming_appdata {
        out.push(
            BrowserRoot::chromium(
                BrowserKind::Opera,
                roaming.join("Opera Software").join("Opera Stable"),
            )
            .with_mode(report_only),
        );
    }
    out
}

/// Firefox roots below `%APPDATA%\Mozilla\Firefox`.
pub fn firefox_roots(roaming_appdata: Option<&Path>, report_only: bool) -> Vec<BrowserRoot> {
    let mut out = Vec::new();
    if let Some(roaming) = roaming_appdata {
        out.push(
            BrowserRoot::firefox(roaming.join("Mozilla").join("Firefox")).with_mode(report_only),
        );
    }
    out
}

fn config_roots_in(config: &Path, report_only: bool) -> Vec<BrowserRoot> {
    let mut out = Vec::new();
    for (browser, relative) in [
        (BrowserKind::Chrome, "google-chrome"),
        (BrowserKind::Chromium, "chromium"),
        (BrowserKind::Edge, "microsoft-edge"),
        (BrowserKind::Brave, "BraveSoftware/Brave-Browser"),
        (BrowserKind::Opera, "opera"),
        (BrowserKind::Vivaldi, "vivaldi"),
    ] {
        out.push(BrowserRoot::chromium(browser, config.join(relative)).with_mode(report_only));
    }
    out
}

/// Linux layout: `~/.config/<browser>` and `~/.mozilla/firefox`.
pub fn linux_config_roots(home: &Path, report_only: bool) -> Vec<BrowserRoot> {
    let mut out = config_roots_in(&home.join(".config"), report_only);
    out.push(BrowserRoot::firefox(home.join(".mozilla").join("firefox")).with_mode(report_only));
    out
}

/// Linux Flatpak browser profile roots under `~/.var/app/<app-id>/config`.
pub fn linux_flatpak_roots(home: &Path, report_only: bool) -> Vec<BrowserRoot> {
    let base = home.join(".var").join("app");
    let mut out = vec![
        BrowserRoot::chromium(
            BrowserKind::Chrome,
            base.join("com.google.Chrome/config/google-chrome"),
        )
        .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Chromium,
            base.join("org.chromium.Chromium/config/chromium"),
        )
        .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Edge,
            base.join("com.microsoft.Edge/config/microsoft-edge"),
        )
        .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Brave,
            base.join("com.brave.Browser/config/BraveSoftware/Brave-Browser"),
        )
        .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Vivaldi,
            base.join("com.vivaldi.Vivaldi/config/vivaldi"),
        )
        .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Opera,
            base.join("com.opera.Opera/config/opera"),
        )
        .as_profile_root()
        .with_mode(report_only),
        BrowserRoot::firefox(base.join("org.mozilla.firefox/.mozilla/firefox"))
            .with_mode(report_only),
    ];
    // Keep stable ordering independent of filesystem iteration.
    out.shrink_to_fit();
    out
}

/// Linux Snap browser profile roots under `~/snap/<pkg>/common` and `current`.
pub fn linux_snap_roots(home: &Path, report_only: bool) -> Vec<BrowserRoot> {
    let base = home.join("snap");
    vec![
        BrowserRoot::chromium(BrowserKind::Chromium, base.join("chromium/common/chromium"))
            .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Brave,
            base.join("brave/current/.config/BraveSoftware/Brave-Browser"),
        )
        .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Vivaldi,
            base.join("vivaldi/current/.config/vivaldi"),
        )
        .with_mode(report_only),
        BrowserRoot::chromium(BrowserKind::Opera, base.join("opera/current/.config/opera"))
            .as_profile_root()
            .with_mode(report_only),
        BrowserRoot::firefox(base.join("firefox/common/.mozilla/firefox")).with_mode(report_only),
    ]
}

/// macOS browser profile roots under `~/Library/Application Support/...` and
/// `~/Library/Safari`.
pub fn macos_browser_roots(home: &Path, report_only: bool) -> Vec<BrowserRoot> {
    let app_support = home.join("Library").join("Application Support");
    vec![
        BrowserRoot::chromium(BrowserKind::Chrome, app_support.join("Google/Chrome"))
            .with_mode(report_only),
        BrowserRoot::chromium(BrowserKind::Edge, app_support.join("Microsoft Edge"))
            .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Brave,
            app_support.join("BraveSoftware/Brave-Browser"),
        )
        .with_mode(report_only),
        BrowserRoot::chromium(BrowserKind::Arc, app_support.join("Arc/User Data"))
            .with_mode(report_only),
        BrowserRoot::chromium(BrowserKind::Vivaldi, app_support.join("Vivaldi"))
            .with_mode(report_only),
        BrowserRoot::chromium(BrowserKind::Chromium, app_support.join("Chromium"))
            .with_mode(report_only),
        BrowserRoot::chromium(
            BrowserKind::Opera,
            app_support.join("com.operasoftware.Opera"),
        )
        .as_profile_root()
        .with_mode(report_only),
        BrowserRoot::firefox(app_support.join("Firefox")).with_mode(report_only),
        BrowserRoot::safari(home.join("Library/Safari")).with_mode(report_only),
    ]
}

/// Real Linux browser caches. These are scanned in report-only mode because
/// they belong to the live user profile, not to the simulated root.
pub fn linux_cache_roots(home: &Path) -> Vec<BrowserRoot> {
    let cache = home.join(".cache");
    let mut out = Vec::new();
    for (browser, relative) in [
        (BrowserKind::Chrome, "google-chrome"),
        (BrowserKind::Chromium, "chromium"),
        (BrowserKind::Edge, "microsoft-edge"),
        (BrowserKind::Brave, "BraveSoftware/Brave-Browser"),
        (BrowserKind::Opera, "opera"),
        (BrowserKind::Vivaldi, "vivaldi"),
    ] {
        out.push(BrowserRoot::chromium(browser, cache.join(relative)).as_report_only());
    }
    out.push(
        BrowserRoot::firefox(home.join(".cache").join("mozilla").join("firefox")).as_report_only(),
    );
    out
}

/// Browser roots inside a configurable simulation directory. Linux
/// (`<root>/.config`, Flatpak, Snap), macOS (`<root>/Library/...`) and
/// Windows (`<root>/AppData/Local`, `<root>/AppData/Roaming`) layouts are
/// recognised.
pub fn simulated_roots(root: &Path) -> Vec<BrowserRoot> {
    let mut out = Vec::new();
    out.extend(config_roots_in(&root.join(".config"), false));
    out.extend(config_roots_in(&root.join("config"), false));
    out.push(BrowserRoot::firefox(root.join(".mozilla").join("firefox")));
    out.push(BrowserRoot::firefox(root.join("Mozilla").join("Firefox")));
    out.extend(linux_flatpak_roots(root, false));
    out.extend(linux_snap_roots(root, false));
    out.extend(macos_browser_roots(root, false));

    for local in [
        root.join("AppData").join("Local"),
        root.join("LocalAppData"),
        root.join("Local"),
        root.join("appdata").join("local"),
    ] {
        out.extend(chromium_roots(Some(&local), None, false));
    }
    for roaming in [
        root.join("AppData").join("Roaming"),
        root.join("Roaming"),
        root.join("appdata").join("roaming"),
    ] {
        out.extend(chromium_roots(None, Some(&roaming), false));
        out.extend(firefox_roots(Some(&roaming), false));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, b"x").unwrap();
    }

    #[test]
    fn detects_chromium_profiles_and_version() {
        let dir = tempfile::tempdir().unwrap();
        let user_data = dir.path().join("User Data");
        write(&user_data.join("Default").join("History"));
        write(&user_data.join("Profile 1").join("Cookies"));
        std::fs::write(user_data.join("Last Version"), b"120.0.6099.71\n").unwrap();

        let mut detector = BrowserProfileDetector::new();
        detector.add_chromium_root(BrowserKind::Chrome, &user_data);
        let profiles = detector.detect();

        assert_eq!(profiles.len(), 2);
        assert!(profiles.iter().all(|p| {
            p.browser == BrowserKind::Chrome && p.version.as_deref() == Some("120.0.6099.71")
        }));
        let names: Vec<_> = profiles.iter().map(|p| p.profile_name.as_str()).collect();
        assert!(names.contains(&"Default"));
        assert!(names.contains(&"Profile 1"));
    }

    #[test]
    fn skips_guest_system_and_empty_profile_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let user_data = dir.path().join("User Data");
        write(&user_data.join("Default").join("History"));
        write(&user_data.join("Guest Profile").join("History"));
        write(&user_data.join("System Profile").join("History"));
        std::fs::create_dir_all(user_data.join("Profile 7")).unwrap();

        let mut detector = BrowserProfileDetector::new();
        detector.add_chromium_root(BrowserKind::Edge, &user_data);
        let profiles = detector.detect();

        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].profile_name, "Default");
    }

    #[test]
    fn detects_firefox_profiles_from_ini() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("Firefox");
        let one = base.join("Profiles/abc.default-release");
        let two = base.join("Profiles/def.work");
        write(&one.join("places.sqlite"));
        write(&two.join("cookies.sqlite"));
        std::fs::write(
            one.join("compatibility.ini"),
            b"[Compatibility]\r\nLastVersion=128.0_20240101\r\n",
        )
        .unwrap();
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(
            base.join("profiles.ini"),
            b"[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n\
              [Profile1]\nName=work\nIsRelative=1\nPath=Profiles/def.work\n",
        )
        .unwrap();

        let mut detector = BrowserProfileDetector::new();
        detector.add_firefox_root(&base);
        let profiles = detector.detect();

        assert_eq!(profiles.len(), 2);
        assert!(profiles.iter().all(|p| p.browser == BrowserKind::Firefox));
        let names: Vec<_> = profiles.iter().map(|p| p.profile_name.as_str()).collect();
        assert!(names.contains(&"default-release"));
        assert!(names.contains(&"work"));
        let default = profiles
            .iter()
            .find(|p| p.profile_name == "default-release")
            .unwrap();
        assert_eq!(default.version.as_deref(), Some("128.0_20240101"));
    }

    #[test]
    fn detects_firefox_directories_without_ini() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("Firefox");
        write(&base.join("x.default").join("places.sqlite"));
        let mut detector = BrowserProfileDetector::new();
        detector.add_firefox_root(&base);
        let profiles = detector.detect();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].profile_name, "x.default");
    }

    #[test]
    fn simulated_roots_use_windows_layout() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sim");
        write(&root.join("AppData/Local/Google/Chrome/User Data/Default/History"));
        write(&root.join("AppData/Roaming/Mozilla/Firefox/Profiles/a.default/places.sqlite"));
        std::fs::write(
            root.join("AppData/Roaming/Mozilla/Firefox/profiles.ini"),
            b"[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/a.default\n",
        )
        .unwrap();

        let mut detector = BrowserProfileDetector::new();
        for browser_root in simulated_roots(&root) {
            detector.add_root(browser_root);
        }
        let profiles = detector.detect();
        assert!(profiles.iter().any(|p| p.browser == BrowserKind::Chrome));
        assert!(profiles.iter().any(|p| p.browser == BrowserKind::Firefox));
        assert!(profiles.iter().all(|p| !p.report_only));
    }

    #[test]
    fn real_linux_cache_roots_are_report_only() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        write(&home.join(".cache/google-chrome/Default/Cache/Cache_Data/data_0"));

        let roots = linux_cache_roots(&home);
        assert!(roots.iter().all(|root| root.report_only));

        let mut detector = BrowserProfileDetector::new();
        for root in roots {
            detector.add_root(root);
        }
        let profiles = detector.detect();
        assert!(!profiles.is_empty());
        assert!(profiles.iter().all(|profile| profile.report_only));
        assert!(profiles
            .iter()
            .any(|profile| profile.browser == BrowserKind::Chrome));
    }

    #[test]
    fn duplicate_roots_are_deduplicated() {
        let dir = tempfile::tempdir().unwrap();
        let user_data = dir.path().join("User Data");
        write(&user_data.join("Default").join("History"));

        let mut detector = BrowserProfileDetector::new();
        detector.add_chromium_root(BrowserKind::Chrome, &user_data);
        detector.add_chromium_root(BrowserKind::Chrome, &user_data);
        assert_eq!(detector.detect().len(), 1);
    }

    #[test]
    fn detects_macos_chrome_arc_safari_and_firefox_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        write(&home.join("Library/Application Support/Google/Chrome/Default/History"));
        write(&home.join("Library/Application Support/Arc/User Data/Default/History"));
        write(&home.join("Library/Application Support/Firefox/Profiles/mac.default/places.sqlite"));
        std::fs::write(
            home.join("Library/Application Support/Firefox/profiles.ini"),
            b"[Profile0]\nName=mac\nIsRelative=1\nPath=Profiles/mac.default\n",
        )
        .unwrap();
        write(&home.join("Library/Safari/History.db"));

        let mut detector = BrowserProfileDetector::new();
        for root in macos_browser_roots(home, false) {
            detector.add_root(root);
        }
        let profiles = detector.detect();
        assert!(profiles.iter().any(|p| p.browser == BrowserKind::Chrome));
        assert!(profiles.iter().any(|p| p.browser == BrowserKind::Arc));
        assert!(profiles.iter().any(|p| p.browser == BrowserKind::Safari));
        assert!(profiles.iter().any(|p| p.browser == BrowserKind::Firefox));
        assert!(profiles.iter().all(|p| !p.report_only));
    }

    #[test]
    fn detects_linux_flatpak_and_snap_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        write(&home.join(".var/app/com.google.Chrome/config/google-chrome/Default/History"));
        write(&home.join(".var/app/org.mozilla.firefox/.mozilla/firefox/fp.default/places.sqlite"));
        write(&home.join("snap/chromium/common/chromium/Default/History"));
        write(&home.join("snap/firefox/common/.mozilla/firefox/sn.default/places.sqlite"));

        let mut detector = BrowserProfileDetector::new();
        for root in linux_flatpak_roots(home, false) {
            detector.add_root(root);
        }
        for root in linux_snap_roots(home, false) {
            detector.add_root(root);
        }
        let profiles = detector.detect();
        assert!(profiles.iter().any(|p| p.browser == BrowserKind::Chrome));
        assert!(profiles.iter().any(|p| p.browser == BrowserKind::Chromium));
        assert_eq!(
            profiles
                .iter()
                .filter(|p| p.browser == BrowserKind::Firefox)
                .count(),
            2
        );
    }
}
