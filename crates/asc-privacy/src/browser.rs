use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sysinfo::{ProcessRefreshKind, RefreshKind, System, UpdateKind};

/// Browsers inspected by the privacy sweep. The keys match the abbreviated
/// identifiers used in the shipped cleaner log (`GC`, `Edge`, `FF`, `Opera`,
/// `VD`), based on `BrowserCleaner.log` and `ASC.exe` strings such as
/// `2_GC - Internet Cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BrowserKind {
    Chrome,
    Edge,
    Brave,
    Opera,
    Vivaldi,
    Chromium,
    Firefox,
    Arc,
    Safari,
}

impl BrowserKind {
    pub const ALL: [BrowserKind; 9] = [
        Self::Chrome,
        Self::Edge,
        Self::Brave,
        Self::Opera,
        Self::Vivaldi,
        Self::Chromium,
        Self::Firefox,
        Self::Arc,
        Self::Safari,
    ];

    /// Original-style short key (`GC`, `EDGE`, `FF`, `OPERA`, `VD`, ...).
    pub fn key(self) -> &'static str {
        match self {
            Self::Chrome => "GC",
            Self::Edge => "EDGE",
            Self::Brave => "BRAVE",
            Self::Opera => "OPERA",
            Self::Vivaldi => "VD",
            Self::Chromium => "CHROMIUM",
            Self::Firefox => "FF",
            Self::Arc => "ARC",
            Self::Safari => "SAFARI",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Edge => "edge",
            Self::Brave => "brave",
            Self::Opera => "opera",
            Self::Vivaldi => "vivaldi",
            Self::Chromium => "chromium",
            Self::Firefox => "firefox",
            Self::Arc => "arc",
            Self::Safari => "safari",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Edge => "Microsoft Edge",
            Self::Brave => "Brave",
            Self::Opera => "Opera",
            Self::Vivaldi => "Vivaldi",
            Self::Chromium => "Chromium",
            Self::Firefox => "Mozilla Firefox",
            Self::Arc => "Arc",
            Self::Safari => "Safari",
        }
    }

    pub fn family(self) -> BrowserFamily {
        match self {
            Self::Firefox => BrowserFamily::Firefox,
            Self::Safari => BrowserFamily::Safari,
            _ => BrowserFamily::Chromium,
        }
    }

    pub fn is_chromium(self) -> bool {
        self.family() == BrowserFamily::Chromium
    }

    pub fn is_safari(self) -> bool {
        self.family() == BrowserFamily::Safari
    }

    /// Executable / process names associated with this browser across Windows,
    /// Linux, and macOS (lowercase).
    pub fn process_names(self) -> &'static [&'static str] {
        match self {
            Self::Chrome => &["chrome", "google-chrome", "chrome.exe", "google chrome"],
            Self::Edge => &["msedge", "microsoft-edge", "msedge.exe", "microsoft edge"],
            Self::Brave => &["brave", "brave-browser", "brave.exe", "brave browser"],
            Self::Opera => &["opera", "opera.exe"],
            Self::Vivaldi => &["vivaldi", "vivaldi-bin", "vivaldi.exe"],
            Self::Chromium => &[
                "chromium",
                "chromium-browser",
                "chromium-browse",
                "chromium.exe",
            ],
            Self::Firefox => &["firefox", "firefox-bin", "firefox-esr", "firefox.exe"],
            Self::Arc => &["arc", "arc.exe", "arc helper"],
            Self::Safari => &["safari", "com.apple.webkit.networking"],
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| {
            b.key().eq_ignore_ascii_case(key)
                || b.slug().eq_ignore_ascii_case(key)
                || b.display_name().eq_ignore_ascii_case(key)
        })
    }
}

/// Identify which browsers are currently running given a list of process names.
pub fn detect_running_browsers_from_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> HashSet<BrowserKind> {
    let mut running = HashSet::new();
    for raw in names {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = Path::new(trimmed)
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_else(|| trimmed.to_ascii_lowercase());
        for browser in BrowserKind::ALL {
            if browser.process_names().iter().any(|candidate| {
                normalized == *candidate
                    || normalized
                        .strip_suffix(".exe")
                        .is_some_and(|stem| stem == *candidate)
            }) {
                running.insert(browser);
            }
        }
    }
    running
}

/// Inspect live OS processes via `sysinfo` and return every browser that
/// currently has a running process (and therefore may lock profile databases).
pub fn running_browsers() -> HashSet<BrowserKind> {
    let system = System::new_with_specifics(
        RefreshKind::nothing()
            .with_processes(ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet)),
    );
    let mut names = Vec::new();
    for proc_ in system.processes().values() {
        names.push(proc_.name().to_string_lossy().into_owned());
        if let Some(exe_name) = proc_.exe().and_then(|path| path.file_name()) {
            names.push(exe_name.to_string_lossy().into_owned());
        }
    }
    detect_running_browsers_from_names(names.iter().map(String::as_str))
}

/// True when `kind` currently has a running browser process on this host.
pub fn is_browser_running(kind: BrowserKind) -> bool {
    running_browsers().contains(&kind)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BrowserFamily {
    Chromium,
    Firefox,
    Safari,
}

/// A detected browser profile.
///
/// Chromium-family browsers keep `profile_path` below `user_data_dir`
/// (`Default`, `Profile 1`, ...); Firefox profiles are resolved through
/// `profiles.ini` and usually live below `~/.mozilla/firefox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProfile {
    pub browser: BrowserKind,
    pub browser_name: String,
    pub version: Option<String>,
    pub family: BrowserFamily,
    /// Chromium profile directory name (`Default`, `Profile 1`) or Firefox
    /// profile name from `profiles.ini`.
    pub profile_name: String,
    pub profile_path: PathBuf,
    pub user_data_dir: Option<PathBuf>,
    /// True for real user profiles on a non-Windows host. Such profiles are
    /// reported but never modified (the Linux build only cleans a simulated
    /// root or the user's caches).
    pub report_only: bool,
}

impl BrowserProfile {
    pub fn new(
        browser: BrowserKind,
        version: Option<String>,
        profile_name: impl Into<String>,
        profile_path: impl Into<PathBuf>,
        user_data_dir: Option<PathBuf>,
        report_only: bool,
    ) -> Self {
        Self {
            browser,
            browser_name: browser.display_name().to_string(),
            version,
            family: browser.family(),
            profile_name: profile_name.into(),
            profile_path: profile_path.into(),
            user_data_dir,
            report_only,
        }
    }

    /// `Google Chrome`, or `Google Chrome (Profile 1)` when a named profile
    /// other than `Default` is involved.
    pub fn display_name(&self) -> String {
        if self.profile_name.is_empty() || self.profile_name.eq_ignore_ascii_case("Default") {
            self.browser_name.clone()
        } else {
            format!("{} ({})", self.browser_name, self.profile_name)
        }
    }

    pub fn is_chromium(&self) -> bool {
        self.family == BrowserFamily::Chromium
    }

    pub fn is_firefox(&self) -> bool {
        self.family == BrowserFamily::Firefox
    }

    pub fn is_safari(&self) -> bool {
        self.family == BrowserFamily::Safari
    }

    pub fn history_path(&self) -> PathBuf {
        if self.is_firefox() {
            self.profile_path.join("places.sqlite")
        } else if self.is_safari() {
            self.profile_path.join("History.db")
        } else {
            self.profile_path.join("History")
        }
    }

    pub fn cookies_path(&self) -> PathBuf {
        if self.is_firefox() {
            self.profile_path.join("cookies.sqlite")
        } else if self.is_safari() {
            self.profile_path.join("Cookies.binarycookies")
        } else {
            let network = self.profile_path.join("Network").join("Cookies");
            if network.exists() {
                network
            } else {
                self.profile_path.join("Cookies")
            }
        }
    }

    /// Stable, case-insensitive identity used to deduplicate roots that are
    /// reachable through more than one simulated layout.
    pub fn identity(&self) -> String {
        format!(
            "{}|{}",
            self.browser.key(),
            self.profile_path.to_string_lossy().to_lowercase()
        )
    }

    pub fn matches_path(&self, path: &Path) -> bool {
        path.starts_with(&self.profile_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_names_match_product_labels() {
        assert_eq!(BrowserKind::Chrome.display_name(), "Google Chrome");
        assert_eq!(BrowserKind::Edge.key(), "EDGE");
        assert_eq!(BrowserKind::Firefox.family(), BrowserFamily::Firefox);
        assert!(BrowserKind::Brave.is_chromium());
        assert_eq!(BrowserKind::from_key("GC"), Some(BrowserKind::Chrome));
        assert_eq!(BrowserKind::from_key("ARC"), Some(BrowserKind::Arc));
        assert_eq!(BrowserKind::from_key("SAFARI"), Some(BrowserKind::Safari));
        assert!(BrowserKind::Arc.is_chromium());
        assert!(BrowserKind::Safari.is_safari());
    }

    #[test]
    fn running_browser_detection_matches_cross_platform_process_names() {
        let running = detect_running_browsers_from_names([
            "chrome",
            "chromium-browse",
            "firefox-bin",
            "Safari",
            "Arc",
            "brave-browser",
            "systemd",
            "sshd",
        ]);
        assert!(running.contains(&BrowserKind::Chrome));
        assert!(running.contains(&BrowserKind::Chromium));
        assert!(running.contains(&BrowserKind::Firefox));
        assert!(running.contains(&BrowserKind::Safari));
        assert!(running.contains(&BrowserKind::Arc));
        assert!(running.contains(&BrowserKind::Brave));
        assert!(!running.contains(&BrowserKind::Edge));
        assert!(!running.contains(&BrowserKind::Opera));
    }

    #[test]
    fn profile_display_name_includes_named_profiles() {
        let p = BrowserProfile::new(
            BrowserKind::Chrome,
            Some("120.0".into()),
            "Profile 1",
            "/tmp/profile",
            None,
            false,
        );
        assert_eq!(p.display_name(), "Google Chrome (Profile 1)");
        assert_eq!(p.version.as_deref(), Some("120.0"));
    }
}
