//! Loader for `resources/rules/startup_known.json`.
//!
//! The pack supplies advisory publisher trust, known process locations and
//! command-line suspicion indicators. It complements the observation-derived
//! `startupWhite.db`/`startupBlack.db` datasets: an explicit blacklist still
//! wins, and a known-good publisher never hides a suspicious command line.
//!
//! `ASC_RULES_DIR` overrides the rule directory (it must contain
//! `startup_known.json`). Missing or malformed packs leave the recommendation
//! engine on its built-in fallback rules.

use std::path::{Path, PathBuf};

use asc_core::{AppPaths, AscError, Result};
use serde::Deserialize;

use crate::item::StartupItem;
use crate::util::{norm_key, split_command_line};

pub const STARTUP_RULES_FILE: &str = "startup_known.json";
pub const RULES_DIR_ENV: &str = "ASC_RULES_DIR";

pub fn rules_dir(paths: &AppPaths) -> PathBuf {
    if let Some(dir) = std::env::var_os(RULES_DIR_ENV) {
        return PathBuf::from(dir);
    }
    paths.resources_dir().join("rules")
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct StartupKnownPack {
    pub schema_version: Option<u32>,
    pub pack: String,
    pub title: String,
    pub description: String,
    pub trust_levels: std::collections::HashMap<String, String>,
    pub publishers: Vec<KnownPublisher>,
    pub processes: Vec<KnownProcess>,
    pub suspicious_indicators: Vec<SuspiciousIndicator>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct KnownPublisher {
    pub id: String,
    pub display_name: String,
    pub aliases: Vec<String>,
    pub trust: String,
    pub notes: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct KnownProcess {
    pub name: String,
    pub publisher_id: String,
    pub expected_paths: Vec<String>,
    pub trust: String,
    pub category: String,
    pub notes: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SuspiciousIndicator {
    pub id: String,
    pub title: String,
    pub field: String,
    #[serde(rename = "match")]
    pub match_kind: String,
    pub values: Vec<String>,
    pub severity: String,
    pub description: String,
}

impl SuspiciousIndicator {
    /// Indicators at High/Critical override every trusted source, including a
    /// known-good publisher. Medium/Low indicators only escalate an otherwise
    /// `Safe` result.
    pub fn is_high_confidence(&self) -> bool {
        matches!(
            self.severity.trim().to_ascii_lowercase().as_str(),
            "high" | "critical"
        )
    }
}

/// Parsed and (optionally) path-expanded `startup_known.json`.
#[derive(Debug, Clone, Default)]
pub struct StartupKnownRules {
    pack: StartupKnownPack,
    paths: Option<AppPaths>,
}

impl StartupKnownRules {
    pub fn load_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|e| AscError::io(path, e))?;
        let pack = serde_json::from_str(&text)
            .map_err(|e| AscError::InvalidData(format!("{}: {e}", path.display())))?;
        Ok(Self { pack, paths: None })
    }

    /// Load from `dir`; `None` when the file is absent or malformed.
    pub fn load_from_dir(dir: &Path) -> Option<Self> {
        Self::load_file(dir.join(STARTUP_RULES_FILE)).ok()
    }

    /// Load the pack for `paths`, honouring `ASC_RULES_DIR`, and expand
    /// `%WINDIR%`-style variables with the product layout.
    pub fn load_for_paths(paths: &AppPaths) -> Option<Self> {
        let mut rules = Self::load_file(rules_dir(paths).join(STARTUP_RULES_FILE)).ok()?;
        rules.paths = Some(paths.clone());
        Some(rules)
    }

    pub fn with_paths(mut self, paths: &AppPaths) -> Self {
        self.paths = Some(paths.clone());
        self
    }

    pub fn is_empty(&self) -> bool {
        self.pack.publishers.is_empty()
            && self.pack.processes.is_empty()
            && self.pack.suspicious_indicators.is_empty()
    }

    pub fn pack(&self) -> &StartupKnownPack {
        &self.pack
    }

    pub fn publisher_count(&self) -> usize {
        self.pack.publishers.len()
    }

    pub fn process_count(&self) -> usize {
        self.pack.processes.len()
    }

    pub fn indicator_count(&self) -> usize {
        self.pack.suspicious_indicators.len()
    }

    pub fn is_trusted_publisher(&self, publisher: &str) -> bool {
        let publisher = norm_key(publisher);
        if publisher.is_empty() || publisher == "unknown" {
            return false;
        }
        self.pack.publishers.iter().any(|candidate| {
            candidate.trust.eq_ignore_ascii_case("known_good")
                && (norm_key(&candidate.id) == publisher
                    || norm_key(&candidate.display_name) == publisher
                    || candidate
                        .aliases
                        .iter()
                        .map(|alias| norm_key(alias))
                        .any(|alias| !alias.is_empty() && publisher.contains(&alias)))
        })
    }

    /// Match the process name *and* one of its expected path globs. A name
    /// match whose path is outside the expected locations is deliberately not
    /// trusted.
    pub fn known_process(&self, item: &StartupItem) -> Option<&KnownProcess> {
        let file_name = norm_key(&item.file_name());
        if file_name.is_empty() {
            return None;
        }
        self.pack.processes.iter().find(|process| {
            norm_key(&process.name) == file_name
                && expected_path_matches(self, &process.expected_paths, &item.command)
                && publisher_consistent(self, process, &item.publisher)
        })
    }

    /// First matching suspicious indicator, in pack order.
    pub fn matching_indicator(&self, item: &StartupItem) -> Option<&SuspiciousIndicator> {
        self.pack
            .suspicious_indicators
            .iter()
            .find(|indicator| indicator_matches(self, indicator, item))
    }

    fn expand(&self, value: &str) -> String {
        match &self.paths {
            Some(paths) => crate::util::expand_env(paths, value),
            None => expand_common(value),
        }
    }
}

fn publisher_consistent(
    rules: &StartupKnownRules,
    process: &KnownProcess,
    publisher: &str,
) -> bool {
    let publisher = norm_key(publisher);
    if publisher.is_empty() || publisher == "unknown" {
        return true;
    }
    match rules
        .pack
        .publishers
        .iter()
        .find(|candidate| candidate.id.eq_ignore_ascii_case(&process.publisher_id))
    {
        Some(candidate) => {
            let expected = norm_key(&candidate.id);
            let display = norm_key(&candidate.display_name);
            publisher == expected
                || publisher == display
                || candidate
                    .aliases
                    .iter()
                    .map(|alias| norm_key(alias))
                    .any(|alias| !alias.is_empty() && publisher.contains(&alias))
        }
        // The pack references a publisher that is not present; fall back to
        // the general trusted-publisher check.
        None => rules.is_trusted_publisher(&publisher),
    }
}

fn expected_path_matches(rules: &StartupKnownRules, patterns: &[String], command: &str) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let (executable, _) = split_command_line(command);
    let executable = PathBuf::from(executable.trim_matches('"'));
    patterns
        .iter()
        .map(|pattern| rules.expand(pattern))
        .any(|pattern| path_glob_match(&pattern, &executable))
}

fn indicator_matches(
    rules: &StartupKnownRules,
    indicator: &SuspiciousIndicator,
    item: &StartupItem,
) -> bool {
    let evidence = evidence_for(indicator, item);
    let lower = evidence.to_ascii_lowercase();
    let values: Vec<String> = indicator
        .values
        .iter()
        .map(|value| rules.expand(value))
        .collect();

    match indicator.match_kind.trim().to_ascii_lowercase().as_str() {
        "contains_any" => values.iter().any(|value| {
            let value = value.to_ascii_lowercase();
            !value.is_empty() && lower.contains(&value)
        }),
        "equals_any" => values
            .iter()
            .any(|value| lower.trim() == value.trim().to_ascii_lowercase()),
        "all_of" => values.iter().all(|value| {
            let value = value.to_ascii_lowercase();
            !value.is_empty() && lower.contains(&value)
        }),
        "file_name_equals" => {
            let file_name = item.file_name().to_ascii_lowercase();
            values
                .iter()
                .any(|value| file_name == value.trim().to_ascii_lowercase())
        }
        "path_under" => {
            let command = item.command.to_ascii_lowercase().replace('/', "\\");
            values.iter().any(|value| {
                let value = value
                    .trim()
                    .trim_matches('"')
                    .replace('/', "\\")
                    .to_ascii_lowercase();
                let value = value.trim_end_matches('\\');
                !value.is_empty()
                    && (command == value || command.starts_with(&format!("{value}\\")))
            })
        }
        _ => false,
    }
}

fn evidence_for(indicator: &SuspiciousIndicator, item: &StartupItem) -> String {
    match indicator.field.trim().to_ascii_lowercase().as_str() {
        "path" => item.command.clone(),
        "signature" => {
            let publisher = item.publisher.trim();
            if item.signed {
                publisher.to_string()
            } else if publisher.is_empty() || publisher.eq_ignore_ascii_case("unknown") {
                // No signer was observed at all: this is missing evidence, not
                // proof of an unsigned binary.
                "unverified".to_string()
            } else {
                "unsigned".to_string()
            }
        }
        // "command" and unknown fields use the full command line, which is
        // where encoded PowerShell and script-host arguments live.
        _ => item.command_line(),
    }
}

fn expand_common(value: &str) -> String {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let temp = std::env::var_os("TEMP")
        .or_else(|| std::env::var_os("TMP"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let windir = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let replacements: [(&str, String); 4] = [
        ("%TEMP%", temp.to_string_lossy().into_owned()),
        (
            "%USERPROFILE%",
            home.map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
        ("%WINDIR%", windir.to_string_lossy().into_owned()),
        (
            "%APPDATA%",
            std::env::var_os("APPDATA")
                .map(|value| PathBuf::from(value).to_string_lossy().into_owned())
                .unwrap_or_default(),
        ),
    ];
    let mut out = value.to_string();
    for (needle, replacement) in replacements {
        if replacement.is_empty() {
            continue;
        }
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(position) = lower.find(&needle.to_ascii_lowercase()) else {
                break;
            };
            out.replace_range(position..position + needle.len(), &replacement);
        }
    }
    out
}

/// Case-insensitive path glob with `*` inside a segment and `**` across
/// segments. It is used for the `expected_paths` entries.
pub fn path_glob_match(pattern: &str, path: &Path) -> bool {
    let pattern = pattern.trim().replace('\\', "/");
    let pattern_segments: Vec<String> = pattern
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| segment.to_ascii_lowercase())
        .collect();
    let path = path.to_string_lossy().replace('\\', "/");
    let path_segments: Vec<String> = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| segment.to_ascii_lowercase())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn repository_pack_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources")
            .join("rules")
            .join(STARTUP_RULES_FILE)
    }

    #[test]
    fn parses_the_real_startup_pack() {
        let rules = StartupKnownRules::load_file(repository_pack_path()).unwrap();
        assert_eq!(rules.pack.pack, "startup_known");
        assert_eq!(rules.pack.schema_version, Some(1));
        assert_eq!(rules.publisher_count(), 7);
        assert_eq!(rules.process_count(), 26);
        assert_eq!(rules.indicator_count(), 10);
        assert!(rules.is_trusted_publisher("Microsoft Corporation"));
        assert!(rules.is_trusted_publisher("NVIDIA Corporation"));
        assert!(!rules.is_trusted_publisher("Totally Unknown Signer"));
    }

    #[test]
    fn path_globs_handle_versioned_component_directories() {
        assert!(path_glob_match(
            r"C:\Windows\SystemApps\Microsoft.Windows.Search_*\SearchHost.exe",
            Path::new(
                r"C:\Windows\SystemApps\Microsoft.Windows.Search_1.14.2.0_x64__8wekyb3d8bbwe\SearchHost.exe"
            )
        ));
        assert!(!path_glob_match(
            r"C:\Windows\System32\svchost.exe",
            Path::new(r"C:\Users\me\svchost.exe")
        ));
    }

    #[test]
    fn non_native_app_paths_isolate_startup_rule_expansion() {
        use std::ffi::OsString;
        use std::sync::Mutex;

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved: Vec<(&'static str, Option<OsString>)> = [
            "LOCALAPPDATA",
            "APPDATA",
            "USERPROFILE",
            "TEMP",
            "SystemRoot",
        ]
        .into_iter()
        .map(|k| (k, std::env::var_os(k)))
        .collect();

        let dir = tempfile::tempdir().unwrap();
        let host_fake = dir.path().join("host-env-leak");
        std::env::set_var("LOCALAPPDATA", host_fake.join("Local"));
        std::env::set_var("APPDATA", host_fake.join("Roaming"));
        std::env::set_var("USERPROFILE", host_fake.join("User"));
        std::env::set_var("TEMP", host_fake.join("Temp"));
        std::env::set_var("SystemRoot", host_fake.join("Windows"));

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

        let rules = StartupKnownRules::load_file(repository_pack_path())
            .unwrap()
            .with_paths(&sim_paths);
        for var in [
            "%LOCALAPPDATA%/App/app.exe",
            "%APPDATA%/App/app.exe",
            "%USERPROFILE%/App/app.exe",
            "%TEMP%/app.exe",
            "%WINDIR%/System32/svchost.exe",
            "%SystemRoot%/System32/svchost.exe",
        ] {
            let expanded = rules.expand(var);
            assert!(
                expanded.starts_with(&*sandbox.to_string_lossy()),
                "expansion of {var} escaped sandbox: {expanded}"
            );
            assert!(
                !expanded.contains("host-env-leak"),
                "expansion of {var} leaked host env: {expanded}"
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
