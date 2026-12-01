//! Startup recommendation engine backed by the databases bundled in
//! `Database/`:
//!
//! | File | Encoding | Purpose |
//! |---|---|---|
//! | `startupWhite.db` | SQLite | known-good `whiteList` + trusted `signatureList` |
//! | `startupBlack.db` | SQLite | known-bad `blackList` |
//! | `startupService.db` | UTF-16LE INI | baseline service start types per Windows version |
//! | `startupSignature.db` | SQLite | trusted publisher signatures |
//! | `StartupInfoBlack.db` | UTF-16LE text | `file_publisher_type` blacklist |
//!
//! Every file is opened read-only. Missing or malformed files simply produce
//! an empty rule set so a scan never fails because the installation data is
//! incomplete.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use asc_core::AppPaths;

use crate::item::StartupItem;
use crate::rules::StartupKnownRules;
use crate::util::norm_key;
use crate::util::read_text_file;

/// The four recommendation states shown by Startup Optimize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(try_from = "String", into = "String")]
pub enum StartupRecommendation {
    Safe,
    #[default]
    Unknown,
    Risky,
    Blacklisted,
}

impl StartupRecommendation {
    pub fn key(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Unknown => "unknown",
            Self::Risky => "risky",
            Self::Blacklisted => "blacklisted",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Safe => "Safe",
            Self::Unknown => "Unknown",
            Self::Risky => "Risky",
            Self::Blacklisted => "Blacklisted",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match norm_key(value).as_str() {
            "safe" | "whitelist" | "whitelisted" => Some(Self::Safe),
            "unknown" => Some(Self::Unknown),
            "risky" | "risk" | "suspicious" => Some(Self::Risky),
            "blacklisted" | "blacklist" | "malware" => Some(Self::Blacklisted),
            _ => None,
        }
    }
}

impl From<StartupRecommendation> for String {
    fn from(value: StartupRecommendation) -> Self {
        value.key().to_string()
    }
}

impl TryFrom<String> for StartupRecommendation {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or_else(|| format!("unknown startup recommendation: {value}"))
    }
}

/// Recommendation plus the evidence that produced it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupAssessment {
    pub recommendation: StartupRecommendation,
    pub reason: String,
}

impl StartupAssessment {
    fn new(recommendation: StartupRecommendation, reason: impl Into<String>) -> Self {
        Self {
            recommendation,
            reason: reason.into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct DbEntry {
    md5: String,
    startup_name: String,
    file_name: String,
    publisher: String,
}

#[derive(Debug, Clone, Default)]
struct InfoBlackEntry {
    file_name: String,
    publisher: String,
}

/// Loaded, immutable rule set. Construct with [`StartupDatabase::load`] or
/// [`StartupDatabase::open`]; both tolerate missing files.
#[derive(Debug, Clone, Default)]
pub struct StartupDatabase {
    whitelist: Vec<DbEntry>,
    blacklist: Vec<DbEntry>,
    signatures: Vec<String>,
    info_black: Vec<InfoBlackEntry>,
    services: HashMap<String, u32>,
    known: StartupKnownRules,
    loaded: Vec<String>,
}

impl StartupDatabase {
    /// Load every database from `database_dir`. Never fails: individual files
    /// that are missing or unreadable are skipped.
    pub fn load(database_dir: impl AsRef<Path>) -> Self {
        let dir = database_dir.as_ref();
        let mut db = Self::default();

        let white = dir.join("startupWhite.db");
        if white.is_file() {
            db.whitelist = query_entries(&white, "whiteList");
            for signature in query_signatures(&white, "signatureList") {
                if !db.signatures.contains(&signature) {
                    db.signatures.push(signature);
                }
            }
            if !db.whitelist.is_empty() {
                db.loaded.push("startupWhite.db".into());
            }
        }

        let black = dir.join("startupBlack.db");
        if black.is_file() {
            db.blacklist = query_entries(&black, "blackList");
            if !db.blacklist.is_empty() {
                db.loaded.push("startupBlack.db".into());
            }
        }

        let signature = dir.join("startupSignature.db");
        if signature.is_file() {
            for value in query_signatures(&signature, "signatureList") {
                if !db.signatures.contains(&value) {
                    db.signatures.push(value);
                }
            }
            if !db.signatures.is_empty() {
                db.loaded.push("startupSignature.db".into());
            }
        }

        let info_black = dir.join("StartupInfoBlack.db");
        if info_black.is_file() {
            db.info_black = load_info_black(&info_black);
            if !db.info_black.is_empty() {
                db.loaded.push("StartupInfoBlack.db".into());
            }
        }

        let services = dir.join("startupService.db");
        if services.is_file() {
            db.services = load_service_db(&services);
            if !db.services.is_empty() {
                db.loaded.push("startupService.db".into());
            }
        }

        if let Some(known) = StartupKnownRules::load_from_dir(dir) {
            if !known.is_empty() {
                db.known = known;
                db.loaded.push(crate::rules::STARTUP_RULES_FILE.into());
            }
        }

        db
    }

    pub fn open(paths: &AppPaths) -> Self {
        let mut db = Self::load(paths.database_dir());
        db.known = db.known.with_paths(paths);
        if let Some(known) = StartupKnownRules::load_for_paths(paths) {
            if !known.is_empty() {
                db.known = known;
                if !db
                    .loaded
                    .iter()
                    .any(|name| name == crate::rules::STARTUP_RULES_FILE)
                {
                    db.loaded.push(crate::rules::STARTUP_RULES_FILE.into());
                }
            }
        }
        db
    }

    /// Replace the startup-known rule pack (tests and callers that load the
    /// pack from an explicit directory).
    pub fn with_known_rules(mut self, rules: StartupKnownRules) -> Self {
        if !rules.is_empty()
            && !self
                .loaded
                .iter()
                .any(|name| name == crate::rules::STARTUP_RULES_FILE)
        {
            self.loaded.push(crate::rules::STARTUP_RULES_FILE.into());
        }
        self.known = rules;
        self
    }

    pub fn known_rules(&self) -> &StartupKnownRules {
        &self.known
    }

    /// Names of the files that contributed at least one rule.
    pub fn loaded_sources(&self) -> &[String] {
        &self.loaded
    }

    pub fn is_empty(&self) -> bool {
        self.loaded.is_empty()
    }

    /// Baseline start type for a service (`0`=boot, `1`=system, `2`=auto,
    /// `3`=manual, `4`=disabled).
    pub fn expected_service_start(&self, name: &str) -> Option<u32> {
        self.services.get(&norm_key(name)).copied()
    }

    pub fn is_trusted_publisher(&self, publisher: &str) -> bool {
        let key = norm_key(publisher);
        if key.is_empty() || key == "unknown" {
            return false;
        }
        self.known.is_trusted_publisher(publisher)
            || self
                .signatures
                .iter()
                .any(|signature| publisher_matches(&key, &norm_key(signature)))
            || TRUSTED_PUBLISHERS
                .iter()
                .any(|trusted| key.contains(trusted))
    }

    pub fn assess(&self, item: &StartupItem) -> StartupAssessment {
        let md5 = file_md5(&item.command);
        let file_name = norm_key(&item.file_name());
        let startup_name = norm_key(&item.name);
        let publisher = norm_key(&item.publisher);

        // 1. Explicit blacklists always win, even over the trusted-publisher
        //    list (e.g. Microsoft's `windefend` appears in startupBlack.db).
        if let Some(entry) = self.find_black(&md5, &startup_name, &file_name, &publisher) {
            return StartupAssessment::new(
                StartupRecommendation::Blacklisted,
                format!("listed in startupBlack.db ({})", display_entry(entry)),
            );
        }
        if self.info_black_match(&file_name, &publisher) {
            return StartupAssessment::new(
                StartupRecommendation::Blacklisted,
                "listed in StartupInfoBlack.db",
            );
        }

        // 2. Broken entries cannot start and are reported as risky.
        if !item.file_exists {
            return StartupAssessment::new(
                StartupRecommendation::Risky,
                format!("executable not found: {}", item.command),
            );
        }

        // 3. Startup rule-pack and built-in command-line suspicion. A
        //    high-confidence indicator overrides the service baseline, the
        //    whitelist and every trusted publisher.
        if let Some(indicator) = self.known.matching_indicator(item) {
            if indicator.is_high_confidence() {
                return StartupAssessment::new(
                    StartupRecommendation::Risky,
                    format!("suspicious indicator {}: {}", indicator.id, indicator.title),
                );
            }
        }
        if suspicious_command(&item.command_line()) {
            return StartupAssessment::new(
                StartupRecommendation::Risky,
                "executable starts from a temporary/download directory or uses a hidden script host",
            );
        }

        let mut candidate: Option<StartupAssessment> = None;

        // 4. Service baseline from startupService.db.
        if item.location.is_service() {
            if let Some(expected) = self.expected_service_start(&item.name) {
                match expected {
                    0..=2 => {
                        candidate = Some(StartupAssessment::new(
                            StartupRecommendation::Safe,
                            "known Windows service in startupService.db",
                        ));
                    }
                    3 if item.enabled => {
                        return StartupAssessment::new(
                            StartupRecommendation::Risky,
                            "service is normally manual-start per startupService.db",
                        );
                    }
                    4 if item.enabled => {
                        return StartupAssessment::new(
                            StartupRecommendation::Risky,
                            "service is normally disabled per startupService.db",
                        );
                    }
                    _ => {}
                }
            }
        }

        // 5. Whitelist, known process locations and publisher signatures.
        if candidate.is_none() {
            if let Some(entry) = self.find_white(&md5, &startup_name, &file_name, &publisher) {
                candidate = Some(StartupAssessment::new(
                    StartupRecommendation::Safe,
                    format!("listed in startupWhite.db ({})", display_entry(entry)),
                ));
            } else if let Some(process) = self.known.known_process(item) {
                candidate = Some(StartupAssessment::new(
                    StartupRecommendation::Safe,
                    format!(
                        "known process {} from publisher {}",
                        process.name,
                        if process.publisher_id.is_empty() {
                            "unknown"
                        } else {
                            process.publisher_id.as_str()
                        }
                    ),
                ));
            } else if self.is_trusted_publisher(&item.publisher) {
                candidate = Some(StartupAssessment::new(
                    StartupRecommendation::Safe,
                    format!("trusted publisher: {}", item.publisher),
                ));
            }
        }

        // 6. A Medium/Low indicator (for example an unsigned binary) only
        //    escalates a result that would otherwise be Safe. It never hides a
        //    high-confidence match above.
        if let Some(indicator) = self.known.matching_indicator(item) {
            if candidate
                .as_ref()
                .is_some_and(|assessment| assessment.recommendation == StartupRecommendation::Safe)
            {
                candidate = Some(StartupAssessment::new(
                    StartupRecommendation::Risky,
                    format!("suspicious indicator {}: {}", indicator.id, indicator.title),
                ));
            }
        }

        candidate.unwrap_or_else(|| {
            StartupAssessment::new(StartupRecommendation::Unknown, "no database match")
        })
    }

    pub fn recommend(&self, item: &StartupItem) -> StartupRecommendation {
        self.assess(item).recommendation
    }

    fn find_black<'a>(
        &'a self,
        md5: &str,
        startup_name: &str,
        file_name: &str,
        publisher: &str,
    ) -> Option<&'a DbEntry> {
        self.blacklist
            .iter()
            .find(|entry| entry_matches(entry, md5, startup_name, file_name, publisher))
    }

    fn find_white<'a>(
        &'a self,
        md5: &str,
        startup_name: &str,
        file_name: &str,
        publisher: &str,
    ) -> Option<&'a DbEntry> {
        self.whitelist.iter().find(|entry| {
            if !entry.md5.is_empty() && !md5.is_empty() && entry.md5.eq_ignore_ascii_case(md5) {
                return true;
            }
            let name_match =
                !entry.startup_name.is_empty() && norm_key(&entry.startup_name) == startup_name;
            let file_match = !entry.file_name.is_empty() && norm_key(&entry.file_name) == file_name;
            let publisher_match =
                !entry.publisher.is_empty() && norm_key(&entry.publisher) == publisher;
            let has_file = !entry.file_name.is_empty();
            let has_publisher = !entry.publisher.is_empty();
            (name_match && (file_match || publisher_match || (!has_file && !has_publisher)))
                || (file_match && (publisher_match || !has_publisher))
        })
    }

    fn info_black_match(&self, file_name: &str, publisher: &str) -> bool {
        self.info_black.iter().any(|entry| {
            let entry_file = norm_key(&entry.file_name);
            let entry_publisher = norm_key(&entry.publisher);
            !entry_file.is_empty()
                && entry_file == file_name
                && (entry_publisher.is_empty() || entry_publisher == publisher)
        })
    }
}

fn entry_matches(
    entry: &DbEntry,
    md5: &str,
    startup_name: &str,
    file_name: &str,
    publisher: &str,
) -> bool {
    if !entry.md5.is_empty() && !md5.is_empty() && entry.md5.eq_ignore_ascii_case(md5) {
        return true;
    }
    let name_match =
        !entry.startup_name.is_empty() && norm_key(&entry.startup_name) == startup_name;
    let file_match = !entry.file_name.is_empty() && norm_key(&entry.file_name) == file_name;
    let publisher_match = !entry.publisher.is_empty() && norm_key(&entry.publisher) == publisher;
    let has_file = !entry.file_name.is_empty();
    let has_publisher = !entry.publisher.is_empty();
    (name_match && (file_match || publisher_match || (!has_file && !has_publisher)))
        || (file_match && (publisher_match || !has_publisher))
}

fn display_entry(entry: &DbEntry) -> String {
    if !entry.startup_name.is_empty() {
        entry.startup_name.clone()
    } else if !entry.file_name.is_empty() {
        entry.file_name.clone()
    } else {
        entry.md5.clone()
    }
}

fn open_read_only(path: &Path) -> Option<Connection> {
    if !path.is_file() {
        return None;
    }
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()
}

fn query_entries(path: &Path, table: &str) -> Vec<DbEntry> {
    let Some(connection) = open_read_only(path) else {
        return Vec::new();
    };
    let sql = format!("SELECT MD5, StartupName, FileName, MFName, Type FROM {table}");
    let Ok(mut statement) = connection.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = statement.query_map([], |row| {
        Ok(DbEntry {
            md5: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
            startup_name: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
            file_name: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
            publisher: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
        })
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

fn query_signatures(path: &Path, table: &str) -> Vec<String> {
    let Some(connection) = open_read_only(path) else {
        return Vec::new();
    };
    let sql = format!("SELECT signature FROM {table}");
    let Ok(mut statement) = connection.prepare(&sql) else {
        return Vec::new();
    };
    let Ok(rows) = statement.query_map([], |row| row.get::<_, Option<String>>(0)) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok)
        .flatten()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

fn load_info_black(path: &Path) -> Vec<InfoBlackEntry> {
    let Ok(text) = read_text_file(path) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        // Format: `<file>_<publisher>_<type>`.
        let Some((rest, _kind)) = line.rsplit_once('_') else {
            continue;
        };
        let (file_name, publisher) = match rest.split_once('_') {
            Some((file, publisher)) => (file, publisher),
            None => (rest, ""),
        };
        entries.push(InfoBlackEntry {
            file_name: file_name.trim().to_string(),
            publisher: publisher.trim().to_string(),
        });
    }
    entries
}

fn load_service_db(path: &Path) -> HashMap<String, u32> {
    let Ok(text) = read_text_file(path) else {
        return HashMap::new();
    };
    let mut sections: Vec<(String, Vec<(String, u32)>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            sections.push((name.trim().to_string(), Vec::new()));
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let Ok(value) = value.trim().parse::<u32>() else {
            continue;
        };
        if let Some((_, entries)) = sections.last_mut() {
            entries.push((name.trim().to_string(), value));
        }
    }

    // Prefer the newest client baseline present in the file. The trailing
    // [ServicesWin*] sections only contain a handful of version deltas and are
    // merged in as fallbacks.
    let preferred = ["win10", "win11", "win8.1_x64", "win8_x64", "win7_x64"];
    let chosen = preferred
        .iter()
        .find_map(|needle| {
            sections
                .iter()
                .find(|(name, entries)| !entries.is_empty() && name.to_lowercase().contains(needle))
        })
        .or_else(|| {
            sections
                .iter()
                .filter(|(name, entries)| {
                    !entries.is_empty() && !name.to_lowercase().starts_with("services")
                })
                .max_by_key(|(_, entries)| entries.len())
        });

    let mut services = HashMap::new();
    if let Some((_, entries)) = chosen {
        for (name, value) in entries {
            services.insert(norm_key(name), *value);
        }
    }
    for (section, entries) in &sections {
        if !section.to_lowercase().starts_with("services") {
            continue;
        }
        for (name, value) in entries {
            services.entry(norm_key(name)).or_insert(*value);
        }
    }
    services
}

fn file_md5(command: &str) -> String {
    let path = Path::new(command.trim_matches('"'));
    let Ok(metadata) = fs::metadata(path) else {
        return String::new();
    };
    if !metadata.is_file() || metadata.len() > 64 * 1024 * 1024 {
        return String::new();
    }
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    format!("{:x}", md5::compute(bytes))
}

fn publisher_matches(publisher: &str, signature: &str) -> bool {
    if publisher.is_empty() || signature.is_empty() {
        return false;
    }
    publisher == signature
        || (publisher.len() >= 4 && signature.contains(publisher))
        || (signature.len() >= 4 && publisher.contains(signature))
}

fn suspicious_command(command: &str) -> bool {
    let lower = command.to_ascii_lowercase().replace('/', "\\");
    let temp = lower.contains("\\temp\\")
        || lower.contains("\\tmp\\")
        || lower.contains("\\downloads\\")
        || lower.contains("\\appdata\\local\\temp\\")
        || lower.starts_with("\\tmp\\")
        || lower.starts_with("\\temp\\");
    let powershell = lower.contains("powershell") || lower.contains("pwsh");
    let encoded = lower.contains("-enc")
        || lower.contains("-encodedcommand")
        || lower.contains("frombase64string")
        || lower.contains("-windowstyle hidden")
        || lower.contains("-w hidden");
    let script_host =
        lower.contains("wscript") || lower.contains("cscript") || lower.contains("mshta");
    let remote = lower.contains("http://") || lower.contains("https://");
    temp || (powershell && encoded) || (script_host && (encoded || remote))
}

/// Publishers the product treats as trusted even when an installation's
/// signature database is missing. Signature-database matches take precedence
/// by being checked first, but the outcome (Safe) is identical.
const TRUSTED_PUBLISHERS: &[&str] = &[
    "microsoft",
    "google",
    "mozilla",
    "valve",
    "nvidia",
    "intel",
    "advancedmicrodevices",
    "realtek",
    "adobe",
    "oracle",
    "dropbox",
    "spotify",
    "zoom",
    "slack",
    "discord",
    "videolan",
    "apple",
    "amazon",
    "epicgames",
    "electronicarts",
    "blizzard",
    "bitdefender",
    "kaspersky",
    "eset",
    "iobit",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommendation_keys_round_trip() {
        for value in [
            StartupRecommendation::Safe,
            StartupRecommendation::Unknown,
            StartupRecommendation::Risky,
            StartupRecommendation::Blacklisted,
        ] {
            let text: String = value.into();
            assert_eq!(StartupRecommendation::parse(&text), Some(value));
        }
    }

    #[test]
    fn service_sections_choose_win10() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("startupService.db");
        let text = "\u{feff}[win7_x64]\r\nFoo=2\r\n[Win10]\r\nBar=4\r\nBaz=2\r\n[ServicesWin7]\r\nOld=4\r\n";
        let mut bytes = Vec::new();
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&path, bytes).unwrap();
        let map = load_service_db(&path);
        assert_eq!(map.get("bar"), Some(&4));
        assert_eq!(map.get("old"), Some(&4));
        assert_eq!(map.get("foo"), None);
    }
}
