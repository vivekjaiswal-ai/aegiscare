//! Loader for `resources/rules/privacy.json`.
//!
//! The pack is data, not code. This module turns the declarative profile
//! templates, trace kinds and exclusions into the structures used by
//! [`crate::profiles`] and [`crate::traces`]. When the pack is missing or
//! malformed the scanner keeps using its built-in table, so an incomplete
//! installation cannot break the privacy sweep.
//!
//! `ASC_RULES_DIR` overrides the rule directory (useful for tests and portable
//! installations). It must point at the directory that contains
//! `privacy.json`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use asc_core::model::Risk;
use asc_core::{AppPaths, AscError, Result};
use serde::Deserialize;

use crate::browser::{BrowserFamily, BrowserKind, BrowserProfile};
use crate::profiles::BrowserRoot;
use crate::sqlite::{SqliteCleanSpec, SqliteDelete};
use crate::traces::{add_trace_ext, default_risk, TraceKind, TraceSelection};

pub const PRIVACY_RULES_FILE: &str = "privacy.json";
pub const RULES_DIR_ENV: &str = "ASC_RULES_DIR";

/// Resolve the directory that holds `privacy.json`.
///
/// `ASC_RULES_DIR` is an explicit override. Otherwise the pack lives under
/// `AppPaths::resources_dir()/rules`, which is both the repository layout and
/// the staged install layout.
pub fn rules_dir(paths: &AppPaths) -> PathBuf {
    if let Some(dir) = std::env::var_os(RULES_DIR_ENV) {
        return PathBuf::from(dir);
    }
    paths.resources_dir().join("rules")
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PrivacyDefaults {
    pub clean_passwords: bool,
    pub clean_bookmarks: bool,
    pub clean_site_data: bool,
    pub min_age_days: u64,
    pub secure_delete: bool,
    pub close_browsers_before_clean: bool,
}

impl Default for PrivacyDefaults {
    fn default() -> Self {
        Self {
            clean_passwords: false,
            clean_bookmarks: false,
            clean_site_data: true,
            min_age_days: 0,
            secure_delete: false,
            close_browsers_before_clean: true,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PrivacyProfileTemplate {
    pub id: String,
    pub family: String,
    pub root_is_profile: bool,
    pub browsers: Vec<String>,
    pub windows_roots: Vec<String>,
    pub linux_sim_roots: Vec<String>,
    pub profile_globs: Vec<String>,
    pub notes: String,
}

impl PrivacyProfileTemplate {
    pub fn family(&self) -> BrowserFamily {
        if self.family.eq_ignore_ascii_case("firefox") {
            BrowserFamily::Firefox
        } else if self.family.eq_ignore_ascii_case("safari") {
            BrowserFamily::Safari
        } else {
            BrowserFamily::Chromium
        }
    }

    /// Browser for the root at `index`. The pack keeps `browsers` and the root
    /// lists in the same order; unknown names fall back to the family default.
    fn browser_at(&self, index: usize) -> BrowserKind {
        match self.family() {
            BrowserFamily::Firefox => return BrowserKind::Firefox,
            BrowserFamily::Safari => return BrowserKind::Safari,
            BrowserFamily::Chromium => {}
        }
        if let Some(name) = self.browsers.get(index) {
            if let Some(kind) = browser_from_name(name) {
                return kind;
            }
        }
        BrowserKind::Chrome
    }
}

fn browser_from_name(name: &str) -> Option<BrowserKind> {
    let lower = name.trim().to_ascii_lowercase();
    if lower.contains("edge") {
        Some(BrowserKind::Edge)
    } else if lower.contains("brave") {
        Some(BrowserKind::Brave)
    } else if lower.contains("opera") {
        Some(BrowserKind::Opera)
    } else if lower.contains("vivaldi") {
        Some(BrowserKind::Vivaldi)
    } else if lower.contains("chromium") {
        Some(BrowserKind::Chromium)
    } else if lower.contains("chrome") {
        Some(BrowserKind::Chrome)
    } else if lower.contains("firefox") {
        Some(BrowserKind::Firefox)
    } else if lower == "arc" || lower.contains("arc browser") {
        Some(BrowserKind::Arc)
    } else if lower.contains("safari") {
        Some(BrowserKind::Safari)
    } else {
        None
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PrivacyTraceDefinition {
    pub id: String,
    pub title: String,
    pub risk: String,
    pub default_enabled: bool,
    pub opt_in: bool,
    pub requires_confirmation: bool,
    pub description: String,
    pub sqlite: Vec<PrivacySqliteTrace>,
    pub files: Vec<PrivacyFileTrace>,
}

impl PrivacyTraceDefinition {
    pub fn kind(&self) -> Option<TraceKind> {
        trace_kind_from_id(&self.id)
    }

    pub fn risk(&self) -> Option<Risk> {
        parse_risk(&self.risk)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PrivacySqliteTrace {
    pub family: String,
    pub database: String,
    pub table: String,
    #[serde(rename = "where")]
    pub where_clause: String,
    pub optional: bool,
    pub description: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PrivacyFileTrace {
    pub family: String,
    pub globs: Vec<String>,
    pub description: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PrivacyExclusion {
    pub id: String,
    pub profiles: Vec<String>,
    pub globs: Vec<String>,
    pub sqlite_tables: Vec<String>,
    pub reason: String,
}

impl PrivacyExclusion {
    fn applies_to(&self, family: BrowserFamily) -> bool {
        if self.profiles.is_empty() {
            return true;
        }
        let wanted = match family {
            BrowserFamily::Chromium => "chromium",
            BrowserFamily::Firefox => "firefox",
            BrowserFamily::Safari => "safari",
        };
        self.profiles
            .iter()
            .any(|profile| profile.eq_ignore_ascii_case(wanted))
    }
}

/// Parsed `privacy.json`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PrivacyRulePack {
    pub schema_version: Option<u32>,
    pub pack: String,
    pub defaults: PrivacyDefaults,
    pub profiles: Vec<PrivacyProfileTemplate>,
    pub trace_kinds: Vec<PrivacyTraceDefinition>,
    pub exclusions: Vec<PrivacyExclusion>,
    pub default_exclusions: Vec<String>,
}

impl PrivacyRulePack {
    pub fn load_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|e| AscError::io(path, e))?;
        serde_json::from_str(&text)
            .map_err(|e| AscError::InvalidData(format!("{}: {e}", path.display())))
    }

    /// Load from `dir`; returns `None` when `privacy.json` is absent. A
    /// malformed pack is treated as absent so the fallback table remains
    /// available, but callers that need the error can use [`load_file`].
    pub fn load_from_dir(dir: &Path) -> Option<Self> {
        let path = dir.join(PRIVACY_RULES_FILE);
        if !path.is_file() {
            return None;
        }
        Self::load_file(path).ok()
    }

    /// Load the pack for `paths`, honouring `ASC_RULES_DIR`.
    pub fn load(paths: &AppPaths) -> Option<Self> {
        Self::load_from_dir(&rules_dir(paths))
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty() && self.trace_kinds.is_empty() && self.exclusions.is_empty()
    }

    pub fn trace_kind(&self, id: &str) -> Option<&PrivacyTraceDefinition> {
        self.trace_kinds.iter().find(|trace| trace.id == id)
    }

    pub fn default_exclusion_ids(&self) -> &[String] {
        &self.default_exclusions
    }

    /// Browser roots for a real Windows installation. Paths are expanded with
    /// [`AppPaths::expand`] and paired with the template's browser list.
    pub fn windows_roots(&self, paths: &AppPaths, report_only: bool) -> Vec<BrowserRoot> {
        let mut out = Vec::new();
        for template in &self.profiles {
            for (index, raw) in template.windows_roots.iter().enumerate() {
                out.push(self.browser_root(template, index, paths.expand(raw), report_only));
            }
        }
        out
    }

    /// Browser roots for the `%DATAPATH%/sim/...` sandbox layout used by the
    /// Linux build and tests. `datapath` replaces `%DATAPATH%`.
    pub fn simulated_roots(&self, datapath: &Path, report_only: bool) -> Vec<BrowserRoot> {
        let mut out = Vec::new();
        for template in &self.profiles {
            for (index, raw) in template.linux_sim_roots.iter().enumerate() {
                let expanded = expand_datapath(raw, datapath);
                out.push(self.browser_root(template, index, expanded, report_only));
            }
        }
        out
    }

    fn browser_root(
        &self,
        template: &PrivacyProfileTemplate,
        index: usize,
        path: PathBuf,
        report_only: bool,
    ) -> BrowserRoot {
        let root = match template.family() {
            BrowserFamily::Firefox => BrowserRoot::firefox(path),
            BrowserFamily::Safari => BrowserRoot::safari(path),
            BrowserFamily::Chromium => BrowserRoot::chromium(template.browser_at(index), path),
        };
        let root = root.with_mode(report_only);
        let root = root.with_profile_globs(template.profile_globs.clone());
        if template.root_is_profile {
            root.as_profile_root()
        } else {
            root
        }
    }

    /// True when `path` inside `profile` is protected by an exclusion that
    /// applies to the given trace kind and selection. Password/bookmark
    /// exclusions are lifted only by the corresponding explicit opt-in.
    pub fn is_path_excluded(
        &self,
        profile: &BrowserProfile,
        path: &Path,
        kind: TraceKind,
        selection: TraceSelection,
    ) -> bool {
        let relative = path.strip_prefix(&profile.profile_path).unwrap_or(path);
        self.exclusions.iter().any(|exclusion| {
            exclusion.applies_to(profile.family)
                && exclusion_is_active(exclusion, kind, selection)
                && exclusion
                    .globs
                    .iter()
                    .any(|glob| glob_matches_path(glob, relative) || glob_matches_path(glob, path))
        })
    }

    /// True when a SQLite table is protected by `sqlite_tables`
    /// (`database:table` entries) for the profile family.
    pub fn is_sqlite_table_excluded(
        &self,
        family: BrowserFamily,
        database: &str,
        table: &str,
        kind: TraceKind,
        selection: TraceSelection,
    ) -> bool {
        let key = format!("{database}:{table}").to_ascii_lowercase();
        self.exclusions.iter().any(|exclusion| {
            exclusion.applies_to(family)
                && exclusion_is_active(exclusion, kind, selection)
                && exclusion
                    .sqlite_tables
                    .iter()
                    .any(|entry| entry.eq_ignore_ascii_case(&key))
        })
    }

    /// Enumerate traces for `profile` from the pack. Missing paths, optional
    /// databases and excluded tables are skipped. An empty result means the
    /// pack had nothing applicable; callers should fall back only when the
    /// pack itself is absent.
    pub fn profile_traces(
        &self,
        profile: &BrowserProfile,
        selection: TraceSelection,
    ) -> Vec<crate::traces::BrowserTrace> {
        if profile.is_safari()
            && !self.trace_kinds.iter().any(|definition| {
                definition
                    .sqlite
                    .iter()
                    .any(|s| s.family.eq_ignore_ascii_case("safari"))
                    || definition
                        .files
                        .iter()
                        .any(|f| f.family.eq_ignore_ascii_case("safari"))
            })
        {
            return profile
                .traces(selection)
                .into_iter()
                .filter(|trace| !self.is_path_excluded(profile, &trace.path, trace.kind, selection))
                .collect();
        }
        let mut out = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut sized_databases: HashSet<String> = HashSet::new();

        for definition in &self.trace_kinds {
            let Some(kind) = definition.kind() else {
                continue;
            };
            if !definition_enabled(definition, kind, selection) {
                continue;
            }
            let risk = definition.risk().unwrap_or_else(|| default_risk(kind));

            // SQLite deletes are grouped per database file so one BrowserTrace
            // carries a plan for every applicable table.
            let mut groups: Vec<(PathBuf, SqliteCleanSpec)> = Vec::new();
            for sqlite in &definition.sqlite {
                if !family_matches(&sqlite.family, profile.family) {
                    continue;
                }
                if self.is_sqlite_table_excluded(
                    profile.family,
                    &sqlite.database,
                    &sqlite.table,
                    kind,
                    selection,
                ) {
                    continue;
                }
                let database = native_relative_path(&sqlite.database);
                let db_path = profile.profile_path.join(&database);
                if !db_path.is_file() {
                    // `optional` databases are absent in many browser
                    // versions; non-optional ones may still be missing in old
                    // or new schemas. Never error on either.
                    continue;
                }
                let mut delete = SqliteDelete::new(&sqlite.table);
                let clause = sqlite.where_clause.trim();
                if !clause.is_empty() && clause != "1=1" {
                    delete = delete.where_clause(clause);
                }
                match groups.iter_mut().find(|(existing, _)| {
                    existing
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&database.to_string_lossy())
                }) {
                    Some((_, spec)) => spec.deletes.push(delete),
                    None => groups.push((database, SqliteCleanSpec::new(vec![delete]))),
                }
            }
            for (database, spec) in groups {
                if spec.is_empty() {
                    continue;
                }
                let path = profile.profile_path.join(&database);
                if self.is_path_excluded(profile, &path, kind, selection) {
                    continue;
                }
                let key = format!("{}|{}", kind.key(), path.to_string_lossy().to_lowercase());
                if !seen.insert(key) {
                    continue;
                }
                let size_override =
                    if sized_databases.insert(database.to_string_lossy().to_lowercase()) {
                        None
                    } else {
                        Some(0)
                    };
                add_trace_ext(
                    &mut out,
                    profile,
                    kind,
                    path,
                    Some(spec),
                    size_override,
                    &definition.description,
                    risk,
                    definition.requires_confirmation,
                );
            }

            for file in &definition.files {
                if !family_matches(&file.family, profile.family) {
                    continue;
                }
                for path in expand_file_globs(&profile.profile_path, &file.globs) {
                    if self.is_path_excluded(profile, &path, kind, selection) {
                        continue;
                    }
                    let key = format!("{}|{}", kind.key(), path.to_string_lossy().to_lowercase());
                    if !seen.insert(key) {
                        continue;
                    }
                    let note = if file.description.is_empty() {
                        definition.description.as_str()
                    } else {
                        file.description.as_str()
                    };
                    add_trace_ext(
                        &mut out,
                        profile,
                        kind,
                        path,
                        None,
                        None,
                        note,
                        risk,
                        definition.requires_confirmation,
                    );
                }
            }
        }

        // Bookmark deletion is an explicit opt-in that is not represented as a
        // trace kind in the pack (bookmarks are protected by default). Keep the
        // built-in bookmark enumeration when the caller asks for it.
        if selection.include_bookmarks
            && !out.iter().any(|trace| trace.kind == TraceKind::Bookmarks)
        {
            for trace in profile.traces(selection) {
                if trace.kind == TraceKind::Bookmarks
                    && !self.is_path_excluded(profile, &trace.path, trace.kind, selection)
                {
                    out.push(trace);
                }
            }
        }

        out
    }
}

fn exclusion_is_active(
    exclusion: &PrivacyExclusion,
    kind: TraceKind,
    selection: TraceSelection,
) -> bool {
    if exclusion.id.starts_with("passwords.") && kind == TraceKind::PasswordStore {
        return !selection.include_passwords;
    }
    if exclusion.id.starts_with("bookmarks.") && kind == TraceKind::Bookmarks {
        return !selection.include_bookmarks;
    }
    true
}

fn definition_enabled(
    definition: &PrivacyTraceDefinition,
    kind: TraceKind,
    selection: TraceSelection,
) -> bool {
    match kind {
        TraceKind::PasswordStore => selection.include_passwords,
        TraceKind::Bookmarks => selection.include_bookmarks,
        _ => definition.default_enabled,
    }
}

fn family_matches(family: &str, target: BrowserFamily) -> bool {
    if family.is_empty() {
        return true;
    }
    match target {
        BrowserFamily::Chromium => family.eq_ignore_ascii_case("chromium"),
        BrowserFamily::Firefox => family.eq_ignore_ascii_case("firefox"),
        BrowserFamily::Safari => family.eq_ignore_ascii_case("safari"),
    }
}

pub fn trace_kind_from_id(id: &str) -> Option<TraceKind> {
    let id = id.trim().to_ascii_lowercase();
    match id.as_str() {
        "history" => Some(TraceKind::History),
        "cookies" => Some(TraceKind::Cookies),
        "cache" => Some(TraceKind::Cache),
        "session" => Some(TraceKind::Session),
        "formdata" | "form_data" => Some(TraceKind::FormData),
        "passwords" | "password_store" => Some(TraceKind::PasswordStore),
        "media_cache" | "mediacache" => Some(TraceKind::MediaCache),
        "site_data" | "sitedata" => Some(TraceKind::SiteData),
        "downloads" => Some(TraceKind::Downloads),
        "bookmarks" => Some(TraceKind::Bookmarks),
        _ => None,
    }
}

pub fn parse_risk(value: &str) -> Option<Risk> {
    match value.trim().to_ascii_lowercase().as_str() {
        "info" => Some(Risk::Info),
        "low" => Some(Risk::Low),
        "medium" | "med" => Some(Risk::Medium),
        "high" => Some(Risk::High),
        "critical" => Some(Risk::Critical),
        _ => None,
    }
}

fn native_relative_path(value: &str) -> PathBuf {
    value
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .fold(PathBuf::new(), |path, part| path.join(part))
}

fn expand_datapath(raw: &str, datapath: &Path) -> PathBuf {
    let value = datapath.to_string_lossy();
    let mut out = raw.to_string();
    loop {
        let lower = out.to_ascii_lowercase();
        let Some(position) = lower.find("%datapath%") else {
            break;
        };
        out.replace_range(position..position + "%DATAPATH%".len(), &value);
    }
    PathBuf::from(out)
}

/// Expand the `files[].globs` of a trace definition relative to `root`.
///
/// A trailing `/*` is treated as "this directory and everything in it" so a
/// cache root is reported once instead of once per child entry. Other globs
/// support `*` within a segment and `**` across segments.
pub fn expand_file_globs(root: &Path, globs: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for glob in globs {
        let glob = glob.trim().trim_start_matches('/');
        if glob.is_empty() {
            continue;
        }
        if let Some(parent) = glob.strip_suffix("/*") {
            if !parent.contains('*') {
                let path = join_segments(root, parent);
                if path.is_dir() && seen.insert(path.clone()) {
                    out.push(path);
                }
                continue;
            }
        }
        for path in glob_candidates(root, glob) {
            if seen.insert(path.clone()) {
                out.push(path);
            }
        }
    }
    out
}

fn join_segments(root: &Path, relative: &str) -> PathBuf {
    relative
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .fold(root.to_path_buf(), |path, part| path.join(part))
}

fn glob_candidates(root: &Path, pattern: &str) -> Vec<PathBuf> {
    let segments: Vec<String> = pattern
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .map(str::to_string)
        .collect();
    expand_segments(root, &segments)
}

fn expand_segments(base: &Path, segments: &[String]) -> Vec<PathBuf> {
    let Some((segment, rest)) = segments.split_first() else {
        return if base.exists() {
            vec![base.to_path_buf()]
        } else {
            Vec::new()
        };
    };

    if segment == "**" {
        let mut out = expand_segments(base, rest);
        let Ok(entries) = std::fs::read_dir(base) else {
            return out;
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir() && !is_symlink(path))
            .collect();
        dirs.sort();
        for dir in dirs {
            out.extend(expand_segments(&dir, segments));
        }
        return out;
    }

    if segment.contains('*') {
        let Ok(entries) = std::fs::read_dir(base) else {
            return Vec::new();
        };
        let mut matches: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| !is_symlink(path))
            .filter(|path| {
                path.file_name()
                    .map(|name| wildcard_match(segment, &name.to_string_lossy()))
                    .unwrap_or(false)
            })
            .collect();
        matches.sort();
        if rest.is_empty() {
            return matches;
        }
        let mut out = Vec::new();
        for path in matches {
            if path.is_dir() {
                out.extend(expand_segments(&path, rest));
            }
        }
        return out;
    }

    let path = base.join(segment);
    if rest.is_empty() {
        if path.exists() {
            vec![path]
        } else {
            Vec::new()
        }
    } else if path.is_dir() {
        expand_segments(&path, rest)
    } else {
        Vec::new()
    }
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
}

/// Case-insensitive glob match for a single path segment. Only `*` is
/// special; it matches any run of characters inside the segment.
fn wildcard_match(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let value: Vec<char> = value.to_ascii_lowercase().chars().collect();
    let (mut p, mut v) = (0usize, 0usize);
    let (mut star, mut star_value) = (None, 0usize);
    while v < value.len() {
        if p < pattern.len() && pattern[p] == value[v] {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            star_value = v;
            p += 1;
        } else if let Some(star_index) = star {
            p = star_index + 1;
            star_value += 1;
            v = star_value;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Match an absolute or relative path against one of the exclusion globs.
/// `**` matches zero or more path segments.
fn glob_matches_path(pattern: &str, path: &Path) -> bool {
    let pattern = pattern.trim().replace('\\', "/");
    let pattern = pattern.trim_start_matches("./");
    let pattern_segments: Vec<String> = pattern
        .split('/')
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect();
    if pattern_segments.is_empty() {
        return false;
    }
    let path = path.to_string_lossy().replace('\\', "/");
    let path_segments: Vec<String> = path
        .split('/')
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect();
    match_segments(&pattern_segments, &path_segments)
}

fn match_segments(pattern: &[String], path: &[String]) -> bool {
    let Some((head, tail)) = pattern.split_first() else {
        return path.is_empty();
    };
    if head == "**" {
        if match_segments(tail, path) {
            return true;
        }
        if path.is_empty() {
            return false;
        }
        return match_segments(pattern, &path[1..]);
    }
    let Some((value, path_tail)) = path.split_first() else {
        return false;
    };
    if !wildcard_match(head, value) {
        return false;
    }
    match_segments(tail, path_tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repository_pack_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources")
            .join("rules")
            .join(PRIVACY_RULES_FILE)
    }

    #[test]
    fn parses_the_real_privacy_pack() {
        let pack = PrivacyRulePack::load_file(repository_pack_path()).unwrap();
        assert_eq!(pack.pack, "privacy");
        assert_eq!(pack.schema_version, Some(1));
        assert_eq!(pack.profiles.len(), 3);
        assert_eq!(pack.trace_kinds.len(), 8);
        assert_eq!(pack.exclusions.len(), 7);
        assert_eq!(pack.default_exclusions.len(), 7);
        let sqlite_entries: usize = pack
            .trace_kinds
            .iter()
            .map(|trace| trace.sqlite.len())
            .sum();
        assert_eq!(sqlite_entries, 23);
        assert!(!pack.defaults.clean_passwords);
        assert!(!pack.defaults.clean_bookmarks);
        assert!(pack.defaults.clean_site_data);
        let passwords = pack.trace_kind("passwords").unwrap();
        assert!(!passwords.default_enabled);
        assert!(passwords.opt_in);
        assert!(pack.trace_kinds.iter().all(|trace| trace.kind().is_some()));
    }

    #[test]
    fn wildcards_and_exclusion_globs_match() {
        assert!(wildcard_match("Profile *", "Profile 1"));
        assert!(!wildcard_match("Profile *", "Profile1"));
        assert!(glob_matches_path(
            "**/Bookmarks",
            Path::new("/home/user/.config/google-chrome/Default/Bookmarks")
        ));
        assert!(glob_matches_path(
            "**/Extensions/**",
            Path::new("Extensions/abc/1.0/manifest.json")
        ));
        assert!(glob_matches_path(
            "**/Extensions/**",
            Path::new("Extensions")
        ));
        assert!(!glob_matches_path(
            "**/Bookmarks",
            Path::new("/home/user/Default/Bookmarks.bak")
        ));
    }
}
