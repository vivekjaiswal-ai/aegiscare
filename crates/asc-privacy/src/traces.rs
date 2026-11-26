//! Per-profile trace discovery and the SQLite delete plans used by the cleaner.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use asc_core::model::Risk;

use crate::browser::BrowserProfile;
use crate::sqlite::{SqliteCleanSpec, SqliteDelete};
use crate::util;

/// Categories from the browser cleaner/PrivacySweep UI.
///
/// Labels follow the strings observed in `ASC.exe`/`BrowserCleaner.exe`
/// (`CM_HISTORY`, `CM_COOKIEFILES`, `CM_INTERNETCACHE`, `CM_SAVEDFORMINFO`,
/// `CM_SAVEPASSWORDS`, `CM_SESSION`, `CM_DOWNLOADHISTORY`,
/// `CM_BOOKMARKSBACKUP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TraceKind {
    History,
    Cookies,
    Cache,
    Session,
    FormData,
    PasswordStore,
    MediaCache,
    SiteData,
    Downloads,
    Bookmarks,
}

impl TraceKind {
    pub const ALL: [TraceKind; 10] = [
        Self::History,
        Self::Cookies,
        Self::Cache,
        Self::Session,
        Self::FormData,
        Self::PasswordStore,
        Self::MediaCache,
        Self::SiteData,
        Self::Downloads,
        Self::Bookmarks,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::History => "history",
            Self::Cookies => "cookies",
            Self::Cache => "cache",
            Self::Session => "session",
            Self::FormData => "form_data",
            Self::PasswordStore => "password_store",
            Self::MediaCache => "media_cache",
            Self::SiteData => "site_data",
            Self::Downloads => "downloads",
            Self::Bookmarks => "bookmarks",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::History => "History",
            Self::Cookies => "Cookies",
            Self::Cache => "Internet Cache",
            Self::Session => "Session",
            Self::FormData => "Saved Form Info",
            Self::PasswordStore => "Saved Passwords",
            Self::MediaCache => "Media Cache",
            Self::SiteData => "Site Data",
            Self::Downloads => "Download History",
            Self::Bookmarks => "Bookmarks",
        }
    }

    /// Passwords and bookmarks may only be removed when the caller explicitly
    /// selects the item *and* enables the matching cleaner policy.
    pub fn is_sensitive(self) -> bool {
        matches!(self, Self::PasswordStore | Self::Bookmarks)
    }

    /// Default checkbox state in the UI: sensitive categories start unchecked.
    pub fn default_selected(self) -> bool {
        !self.is_sensitive()
    }
}

/// Selection switches for [`BrowserProfile::traces`].
/// Saved passwords and bookmarks are sensitive and default to `false`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TraceSelection {
    pub include_passwords: bool,
    pub include_bookmarks: bool,
}

/// A concrete file or directory that holds one category of browser traces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserTrace {
    pub profile: BrowserProfile,
    pub kind: TraceKind,
    pub path: PathBuf,
    pub size: u64,
    /// Individual files or database rows represented by this trace.
    pub count: u64,
    pub is_dir: bool,
    pub sensitive: bool,
    pub report_only: bool,
    /// Severity from the rule pack (or the built-in fallback table).
    pub risk: Risk,
    /// The pack asks the UI to confirm before this trace is cleaned.
    pub requires_confirmation: bool,
    /// Browsers keep SQLite databases locked; the UI asks the user to close
    /// them before fixing (`DataStateCallback: closebrowsers` in `ASC.log`).
    pub requires_browser_closed: bool,
    /// When present the database is kept and these rows are deleted.
    pub sqlite: Option<SqliteCleanSpec>,
    pub note: String,
}

impl BrowserTrace {
    pub fn requires_browser_closed_by_default(kind: TraceKind) -> bool {
        !matches!(kind, TraceKind::Cache | TraceKind::MediaCache)
    }

    pub fn clean_method(&self) -> &'static str {
        if self.report_only {
            "report_only"
        } else if self.sqlite.is_some() {
            "sqlite"
        } else if self.is_dir {
            "directory"
        } else {
            "file"
        }
    }
}

/// Built-in severity used by the hardcoded fallback trace table.
pub(crate) fn default_risk(kind: TraceKind) -> Risk {
    match kind {
        TraceKind::PasswordStore | TraceKind::Bookmarks => Risk::High,
        TraceKind::History | TraceKind::Cookies | TraceKind::FormData => Risk::Medium,
        TraceKind::Session | TraceKind::Downloads => Risk::Low,
        TraceKind::Cache | TraceKind::MediaCache | TraceKind::SiteData => Risk::Low,
    }
}

fn add_trace(
    out: &mut Vec<BrowserTrace>,
    profile: &BrowserProfile,
    kind: TraceKind,
    path: PathBuf,
    sqlite: Option<SqliteCleanSpec>,
    size_override: Option<u64>,
    note: &str,
) {
    add_trace_ext(
        out,
        profile,
        kind,
        path,
        sqlite,
        size_override,
        note,
        default_risk(kind),
        false,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn add_trace_ext(
    out: &mut Vec<BrowserTrace>,
    profile: &BrowserProfile,
    kind: TraceKind,
    path: PathBuf,
    sqlite: Option<SqliteCleanSpec>,
    size_override: Option<u64>,
    note: &str,
    risk: Risk,
    requires_confirmation: bool,
) {
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if !meta.is_file() && !meta.is_dir() {
        return;
    }
    let is_dir = meta.is_dir();
    let size = size_override.unwrap_or_else(|| util::path_size(&path));
    let count = if is_dir {
        util::count_files(&path)
    } else if let Some(spec) = sqlite.as_ref() {
        crate::sqlite::count_sqlite_rows(&path, spec).unwrap_or(1)
    } else {
        1
    };
    out.push(BrowserTrace {
        profile: profile.clone(),
        kind,
        path,
        size,
        count: count.max(1),
        is_dir,
        sensitive: kind.is_sensitive(),
        report_only: profile.report_only,
        risk,
        requires_confirmation,
        requires_browser_closed: BrowserTrace::requires_browser_closed_by_default(kind),
        sqlite,
        note: note.to_string(),
    });
}

// ---------------------------------------------------------------------------
// SQLite delete plans
// ---------------------------------------------------------------------------

/// Chromium `History`: visits/URLs plus the auxiliary history tables. The
/// `downloads` tables are deliberately not touched here; they belong to
/// [`TraceKind::Downloads`].
pub fn chromium_history_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![
        SqliteDelete::new("visits"),
        SqliteDelete::new("urls"),
        SqliteDelete::new("keyword_search_terms"),
        SqliteDelete::new("segments"),
        SqliteDelete::new("segment_usage"),
        SqliteDelete::new("visit_source"),
        SqliteDelete::new("content_annotations"),
        SqliteDelete::new("context_annotations"),
        SqliteDelete::new("clusters"),
        SqliteDelete::new("cluster_keywords"),
        SqliteDelete::new("cluster_visit_duplicates"),
    ])
}

pub fn chromium_downloads_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![
        SqliteDelete::new("downloads_url_chains"),
        SqliteDelete::new("downloads_slices"),
        SqliteDelete::new("downloads"),
    ])
}

pub fn chromium_cookies_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![SqliteDelete::new("cookies")])
}

pub fn chromium_form_data_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![
        SqliteDelete::new("autofill"),
        SqliteDelete::new("autofill_profiles"),
        SqliteDelete::new("autofill_profile_names"),
        SqliteDelete::new("autofill_profile_emails"),
        SqliteDelete::new("autofill_profile_phones"),
        SqliteDelete::new("autofill_profiles_trash"),
        SqliteDelete::new("autofill_sync_metadata"),
    ])
}

pub fn chromium_password_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![SqliteDelete::new("logins")])
}

pub fn chromium_top_sites_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![SqliteDelete::new("top_sites")])
}

/// Firefox history lives in `places.sqlite`. Bookmarked places are kept by the
/// `WHERE` clause, so `moz_bookmarks` and every bookmark entry survives.
pub fn firefox_history_spec() -> SqliteCleanSpec {
    let keep_bookmarks = "id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL)";
    SqliteCleanSpec::new(vec![
        SqliteDelete::new("moz_historyvisits"),
        SqliteDelete::new("moz_inputhistory"),
        SqliteDelete::new("moz_places").where_clause(keep_bookmarks),
        SqliteDelete::new("moz_annos")
            .where_clause("place_id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL)"),
    ])
}

pub fn firefox_cookies_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![SqliteDelete::new("moz_cookies")])
}

pub fn firefox_form_data_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![SqliteDelete::new("moz_formhistory")])
}

pub fn firefox_downloads_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![SqliteDelete::new("moz_downloads")])
}

/// Only bookmark entries (`type = 1`) are removed; folders and roots stay.
pub fn firefox_bookmarks_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![
        SqliteDelete::new("moz_bookmarks").where_clause("type = 1"),
        SqliteDelete::new("moz_bookmarks_deleted"),
    ])
}

/// Safari `History.db`: delete visits and items while preserving the database.
pub fn safari_history_spec() -> SqliteCleanSpec {
    SqliteCleanSpec::new(vec![
        SqliteDelete::new("history_visits"),
        SqliteDelete::new("history_items"),
    ])
}

impl BrowserProfile {
    /// Enumerate existing trace files/directories for this profile.
    pub fn traces(&self, selection: TraceSelection) -> Vec<BrowserTrace> {
        if self.is_firefox() {
            self.firefox_traces(selection)
        } else if self.is_safari() {
            self.safari_traces(selection)
        } else {
            self.chromium_traces(selection)
        }
    }

    fn safari_traces(&self, selection: TraceSelection) -> Vec<BrowserTrace> {
        let profile = &self.profile_path;
        let mut out = Vec::new();

        let history = profile.join("History.db");
        if history.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::History,
                history,
                Some(safari_history_spec()),
                None,
                "Safari history rows are deleted from History.db.",
            );
        }

        let cookies = profile.join("Cookies.binarycookies");
        if cookies.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::Cookies,
                cookies,
                None,
                None,
                "Safari binary cookie store.",
            );
        }

        let downloads = profile.join("Downloads.plist");
        if downloads.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::Downloads,
                downloads,
                None,
                None,
                "Safari download history plist.",
            );
        }

        let session = profile.join("LastSession.plist");
        if session.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::Session,
                session,
                None,
                None,
                "Safari last session tabs.",
            );
        }

        for (name, kind) in [
            ("LocalStorage", TraceKind::SiteData),
            ("Databases", TraceKind::SiteData),
            ("Favicon Cache", TraceKind::Cache),
        ] {
            let path = profile.join(name);
            if path.is_dir() {
                add_trace(
                    &mut out,
                    self,
                    kind,
                    path,
                    None,
                    None,
                    "Safari site storage or cache directory.",
                );
            }
        }

        if selection.include_bookmarks {
            let bookmarks = profile.join("Bookmarks.plist");
            if bookmarks.is_file() {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::Bookmarks,
                    bookmarks,
                    None,
                    None,
                    "Safari bookmarks plist. Only removed when explicitly allowed.",
                );
            }
        }

        out
    }

    fn chromium_traces(&self, selection: TraceSelection) -> Vec<BrowserTrace> {
        let profile = &self.profile_path;
        let mut out = Vec::new();

        let history = profile.join("History");
        if history.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::History,
                history.clone(),
                Some(chromium_history_spec()),
                None,
                "History rows are deleted from the database; bookmarks are untouched.",
            );
            add_trace(
                &mut out,
                self,
                TraceKind::Downloads,
                history,
                Some(chromium_downloads_spec()),
                Some(0),
                "Download rows stored in the History database.",
            );
        }

        // Modern Chromium keeps cookies under Network/Cookies; older builds
        // and some forks still use the profile-root Cookies file.
        for rel in [
            Path::new("Network").join("Cookies"),
            PathBuf::from("Cookies"),
        ] {
            let path = profile.join(rel);
            if path.is_file() {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::Cookies,
                    path,
                    Some(chromium_cookies_spec()),
                    None,
                    "Cookie rows are deleted from the database.",
                );
            }
        }

        let top_sites = profile.join("Top Sites");
        if top_sites.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::History,
                top_sites,
                Some(chromium_top_sites_spec()),
                None,
                "Frequently visited sites database.",
            );
        }

        let login_data = profile.join("Login Data");
        if selection.include_passwords && login_data.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::PasswordStore,
                login_data,
                Some(chromium_password_spec()),
                None,
                "Saved password rows. The database file is kept.",
            );
        }

        let web_data = profile.join("Web Data");
        if web_data.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::FormData,
                web_data,
                Some(chromium_form_data_spec()),
                None,
                "Autofill/form entries are deleted from the database.",
            );
        }

        let sessions = profile.join("Sessions");
        if sessions.is_dir() {
            add_trace(
                &mut out,
                self,
                TraceKind::Session,
                sessions,
                None,
                None,
                "Restorable session tabs.",
            );
        }
        for name in [
            "Current Session",
            "Current Tabs",
            "Last Session",
            "Last Tabs",
        ] {
            let path = profile.join(name);
            if path.is_file() {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::Session,
                    path,
                    None,
                    None,
                    "Restorable session file.",
                );
            }
        }

        for (name, kind) in [
            ("Cache", TraceKind::Cache),
            ("Code Cache", TraceKind::Cache),
            ("GPUCache", TraceKind::Cache),
        ] {
            let path = profile.join(name);
            if path.is_dir() {
                add_trace(
                    &mut out,
                    self,
                    kind,
                    path,
                    None,
                    None,
                    "Browser cache directory.",
                );
            }
        }
        let media_cache = profile.join("Media Cache");
        if media_cache.is_dir() {
            add_trace(
                &mut out,
                self,
                TraceKind::MediaCache,
                media_cache,
                None,
                None,
                "Cached audio/video data.",
            );
        }

        for name in [
            "Local Storage",
            "IndexedDB",
            "Service Worker",
            "Session Storage",
        ] {
            let path = profile.join(name);
            if path.is_dir() {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::SiteData,
                    path,
                    None,
                    None,
                    "Per-site storage and service-worker data.",
                );
            }
        }

        if selection.include_bookmarks {
            let bookmarks = profile.join("Bookmarks");
            if bookmarks.is_file() {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::Bookmarks,
                    bookmarks,
                    None,
                    None,
                    "Bookmark file. Only removed when bookmarks are explicitly allowed.",
                );
            }
        }

        out
    }

    fn firefox_traces(&self, selection: TraceSelection) -> Vec<BrowserTrace> {
        let profile = &self.profile_path;
        let mut out = Vec::new();

        let places = profile.join("places.sqlite");
        if places.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::History,
                places.clone(),
                Some(firefox_history_spec()),
                None,
                "History visits are deleted; bookmarked places are preserved.",
            );
            if selection.include_bookmarks {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::Bookmarks,
                    places,
                    Some(firefox_bookmarks_spec()),
                    Some(0),
                    "Bookmark rows inside places.sqlite. Only removed when explicitly allowed.",
                );
            }
        }

        let cookies = profile.join("cookies.sqlite");
        if cookies.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::Cookies,
                cookies,
                Some(firefox_cookies_spec()),
                None,
                "Cookie rows are deleted from the database.",
            );
        }

        let form_history = profile.join("formhistory.sqlite");
        if form_history.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::FormData,
                form_history,
                Some(firefox_form_data_spec()),
                None,
                "Saved form entries.",
            );
        }

        if selection.include_passwords {
            let logins = profile.join("logins.json");
            if logins.is_file() {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::PasswordStore,
                    logins,
                    None,
                    None,
                    "Saved password file. Only removed when explicitly allowed.",
                );
            }
        }

        let downloads = profile.join("downloads.sqlite");
        if downloads.is_file() {
            add_trace(
                &mut out,
                self,
                TraceKind::Downloads,
                downloads,
                Some(firefox_downloads_spec()),
                None,
                "Download list database.",
            );
        }

        for name in [
            "sessionstore.jsonlz4",
            "sessionstore.js",
            "sessionstore.bak",
        ] {
            let path = profile.join(name);
            if path.is_file() {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::Session,
                    path,
                    None,
                    None,
                    "Restorable session file.",
                );
            }
        }
        let session_backups = profile.join("sessionstore-backups");
        if session_backups.is_dir() {
            add_trace(
                &mut out,
                self,
                TraceKind::Session,
                session_backups,
                None,
                None,
                "Restorable session backups.",
            );
        }

        for (name, kind) in [
            ("cache2", TraceKind::Cache),
            ("startupCache", TraceKind::Cache),
            ("OfflineCache", TraceKind::MediaCache),
        ] {
            let path = profile.join(name);
            if path.is_dir() {
                add_trace(
                    &mut out,
                    self,
                    kind,
                    path,
                    None,
                    None,
                    "Browser cache directory.",
                );
            }
        }

        for name in [
            "storage/default",
            "storage/temporary",
            "indexedDB",
            "serviceworker",
        ] {
            let path = profile.join(name);
            if path.is_dir() {
                add_trace(
                    &mut out,
                    self,
                    TraceKind::SiteData,
                    path,
                    None,
                    None,
                    "Per-site storage and service-worker data.",
                );
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::BrowserKind;

    fn chrome_profile(root: &Path) -> BrowserProfile {
        std::fs::create_dir_all(root).unwrap();
        BrowserProfile::new(
            BrowserKind::Chrome,
            Some("120.0".into()),
            "Default",
            root,
            root.parent().map(Path::to_path_buf),
            false,
        )
    }

    #[test]
    fn chromium_traces_only_include_existing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let profile = chrome_profile(dir.path());
        std::fs::write(profile.profile_path.join("History"), b"x").unwrap();
        std::fs::create_dir(profile.profile_path.join("Cache")).unwrap();
        let traces = profile.traces(TraceSelection::default());
        assert!(traces.iter().any(|t| t.kind == TraceKind::History));
        assert!(traces.iter().any(|t| t.kind == TraceKind::Downloads));
        assert!(traces.iter().any(|t| t.kind == TraceKind::Cache));
        assert!(!traces.iter().any(|t| t.kind == TraceKind::Bookmarks));
        for trace in &traces {
            assert!(trace.path.exists());
        }
    }

    #[test]
    fn directory_traces_report_the_number_of_files_they_group() {
        let dir = tempfile::tempdir().unwrap();
        let profile = chrome_profile(dir.path());
        let cache = profile.profile_path.join("Cache");
        std::fs::create_dir_all(cache.join("nested")).unwrap();
        std::fs::write(cache.join("one.bin"), b"one").unwrap();
        std::fs::write(cache.join("nested/two.bin"), b"two").unwrap();
        let traces = profile.traces(TraceSelection::default());
        let trace = traces
            .iter()
            .find(|trace| trace.kind == TraceKind::Cache)
            .unwrap();
        assert_eq!(trace.count, 2);
        assert_eq!(trace.size, 6);
    }

    #[test]
    fn firefox_history_preserves_bookmarks_in_the_plan() {
        let spec = firefox_history_spec();
        let places = spec
            .deletes
            .iter()
            .find(|d| d.table == "moz_places")
            .unwrap();
        assert!(places
            .where_clause
            .as_deref()
            .unwrap()
            .contains("moz_bookmarks"));
        assert_eq!(spec.deletes[0].table, "moz_historyvisits");
    }

    #[test]
    fn sensitive_kinds_default_unselected() {
        assert!(!TraceKind::PasswordStore.default_selected());
        assert!(!TraceKind::Bookmarks.default_selected());
        assert!(TraceKind::History.default_selected());
        assert!(TraceKind::PasswordStore.is_sensitive());
    }

    #[test]
    fn firefox_traces_cover_history_cookies_sessions_and_cache() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("places.sqlite"), b"db").unwrap();
        std::fs::write(root.join("cookies.sqlite"), b"db").unwrap();
        std::fs::write(root.join("formhistory.sqlite"), b"db").unwrap();
        std::fs::write(root.join("logins.json"), b"{}").unwrap();
        std::fs::write(root.join("sessionstore.jsonlz4"), b"session").unwrap();
        std::fs::create_dir_all(root.join("sessionstore-backups")).unwrap();
        std::fs::create_dir_all(root.join("cache2/entries")).unwrap();
        std::fs::create_dir_all(root.join("storage/default")).unwrap();

        let profile = BrowserProfile::new(
            BrowserKind::Firefox,
            Some("128.0".into()),
            "default-release",
            root,
            None,
            false,
        );
        // Passwords are off in the default selection.
        let default_traces = profile.traces(TraceSelection::default());
        assert!(!default_traces
            .iter()
            .any(|trace| trace.kind == TraceKind::PasswordStore));

        let traces = profile.traces(TraceSelection {
            include_passwords: true,
            include_bookmarks: false,
        });
        for kind in [
            TraceKind::History,
            TraceKind::Cookies,
            TraceKind::FormData,
            TraceKind::Session,
            TraceKind::Cache,
            TraceKind::SiteData,
            TraceKind::PasswordStore,
        ] {
            assert!(
                traces.iter().any(|trace| trace.kind == kind),
                "missing {kind:?}"
            );
        }
        let password = traces
            .iter()
            .find(|trace| trace.kind == TraceKind::PasswordStore)
            .unwrap();
        assert!(password.sensitive);
        assert!(traces.iter().all(|trace| !trace.report_only));
    }
}
