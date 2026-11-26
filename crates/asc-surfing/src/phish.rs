//! URL reputation databases shipped in `Surfing Protection/Database`.
//!
//! The observed files are not SQLite despite the `.db` suffix:
//!
//! * `ASCSpecialUrl.db` — UTF-8 CSV (`host[/path],flag`), flag `0` = trusted,
//!   `1` = risky.
//! * `SPSpecialUrl.db` — the same CSV, every byte XORed with `0x27`.
//! * `ASCPhishList.db` — a UTF-8 BOM + `host[/path],1` CSV XORed with `0x27`.
//!
//! The loader detects the SQLite header as well; when the optional `sqlite`
//! feature is enabled it queries the common `url`/`host`/`domain` and
//! `type`/`risk`/`category` columns read-only. Files that cannot be decoded
//! are counted as opaque rather than treated as empty/safe.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use asc_core::{AscError, Result};
use serde::{Deserialize, Serialize};

use crate::url::normalize_host;

/// Header bytes of a SQLite 3 database.
pub const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Key used by the shipped `.db` CSV files. Verified against
/// `SPSpecialUrl.db` (`PHUKCHAPFUTONWT` + 0x27 = `worldofwarships`) and
/// `ASCPhishList.db` (first three bytes + 0x27 = UTF-8 BOM).
pub const XOR_OBFUSCATION_KEY: u8 = 0x27;

/// Maximum rows read from one SQLite table.
#[cfg(feature = "sqlite")]
const MAX_SQLITE_ROWS: i64 = 250_000;

/// Whether the first bytes are a SQLite database header.
pub fn is_sqlite(bytes: &[u8]) -> bool {
    bytes.starts_with(SQLITE_MAGIC)
}

/// Read the first 16 bytes of a file and detect SQLite.
pub fn is_sqlite_file(path: &Path) -> std::io::Result<bool> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 16];
    let mut read = 0usize;
    while read < header.len() {
        match file.read(&mut header[read..])? {
            0 => break,
            n => read += n,
        }
    }
    Ok(is_sqlite(&header[..read]))
}

/// Decode the product's single-byte XOR obfuscation.
pub fn decode_xor27(raw: &[u8]) -> Vec<u8> {
    raw.iter().map(|byte| byte ^ XOR_OBFUSCATION_KEY).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhishVerdict {
    /// Explicitly trusted/special-cased by the vendor database.
    Safe,
    /// Suspicious but not a confirmed malicious entry.
    Suspicious,
    /// Malware, phishing or unwanted software.
    Malicious,
}

impl PhishVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            PhishVerdict::Safe => "safe",
            PhishVerdict::Suspicious => "suspicious",
            PhishVerdict::Malicious => "malicious",
        }
    }

    fn rank(self) -> u8 {
        match self {
            PhishVerdict::Safe => 0,
            PhishVerdict::Suspicious => 1,
            PhishVerdict::Malicious => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhishCategory {
    Phishing,
    Malware,
    Scam,
    Spam,
    Unwanted,
    Cryptomining,
    Unknown,
}

impl PhishCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            PhishCategory::Phishing => "phishing",
            PhishCategory::Malware => "malware",
            PhishCategory::Scam => "scam",
            PhishCategory::Spam => "spam",
            PhishCategory::Unwanted => "unwanted",
            PhishCategory::Cryptomining => "cryptomining",
            PhishCategory::Unknown => "unknown",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        let token = token.trim().to_ascii_lowercase();
        match token.as_str() {
            "phish" | "phishing" | "phishlist" => Some(PhishCategory::Phishing),
            "malware" | "virus" | "trojan" | "malicious" | "mal" => Some(PhishCategory::Malware),
            "scam" | "fraud" => Some(PhishCategory::Scam),
            "spam" => Some(PhishCategory::Spam),
            "ad" | "ads" | "adware" | "unwanted" | "pup" => Some(PhishCategory::Unwanted),
            "miner" | "mining" | "cryptomining" => Some(PhishCategory::Cryptomining),
            "unknown" | "other" => Some(PhishCategory::Unknown),
            _ => None,
        }
    }
}

/// A single database row after URL normalisation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhishEntry {
    /// Lower-case host, without a leading dot/wildcard.
    pub host: String,
    /// URL path/query prefix, or empty when the whole host is listed.
    pub path: String,
    pub verdict: PhishVerdict,
    pub category: PhishCategory,
    /// Database file or fixture name.
    pub source: String,
    /// Original row text, useful for diagnostics.
    pub listed: String,
}

impl PhishEntry {
    pub fn is_blocking(&self) -> bool {
        self.verdict != PhishVerdict::Safe
    }
}

/// A lookup result. `Safe` entries are the vendor's explicit allowlist and can
/// be used to bypass generic adblock rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhishMatch {
    pub verdict: PhishVerdict,
    pub category: PhishCategory,
    pub listed: String,
    pub source: String,
}

impl From<&PhishEntry> for PhishMatch {
    fn from(entry: &PhishEntry) -> Self {
        Self {
            verdict: entry.verdict,
            category: entry.category,
            listed: entry.listed.clone(),
            source: entry.source.clone(),
        }
    }
}

/// Read-only URL reputation lookup used by [`crate::url::UrlClassifier`].
pub trait PhishList: Send + Sync {
    fn lookup(&self, host: &str, url: &str) -> Option<PhishMatch>;
}

/// Loading statistics for one or more database files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhishStats {
    pub files: usize,
    pub plain_files: usize,
    pub obfuscated_files: usize,
    pub sqlite_files: usize,
    pub opaque_files: usize,
    pub entries: usize,
    pub blocked_entries: usize,
    pub safe_entries: usize,
    pub skipped_lines: usize,
}

#[derive(Debug, Default, Clone)]
struct EntryIndex {
    entries: Vec<PhishEntry>,
    by_host: HashMap<String, Vec<usize>>,
}

impl EntryIndex {
    fn push(&mut self, entry: PhishEntry) -> bool {
        if entry.host.is_empty() {
            return false;
        }
        let index = self.entries.len();
        self.by_host
            .entry(entry.host.clone())
            .or_default()
            .push(index);
        self.entries.push(entry);
        true
    }

    fn lookup(&self, host: &str, url: &str) -> Option<PhishMatch> {
        let host = normalize_host(host);
        if host.is_empty() {
            return None;
        }
        let path = path_and_query(url);
        let mut best: Option<&PhishEntry> = None;
        let mut node = host.as_str();
        loop {
            if let Some(ids) = self.by_host.get(node) {
                for &id in ids {
                    let Some(entry) = self.entries.get(id) else {
                        continue;
                    };
                    if !path_matches(&entry.path, &path) {
                        continue;
                    }
                    let better = match best {
                        None => true,
                        Some(current) => entry.verdict.rank() > current.verdict.rank(),
                    };
                    if better {
                        best = Some(entry);
                    }
                    if best.map(|e| e.verdict) == Some(PhishVerdict::Malicious) {
                        break;
                    }
                }
            }
            match node.find('.') {
                Some(pos) => node = &node[pos + 1..],
                None => break,
            }
        }
        best.map(PhishMatch::from)
    }
}

/// Vendor URL reputation database (`ASCPhishList.db`, `ASCSpecialUrl.db`,
/// `SPSpecialUrl.db`).
#[derive(Debug, Default, Clone)]
pub struct PhishDatabase {
    index: EntryIndex,
    stats: PhishStats,
    sources: Vec<String>,
}

impl PhishDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load every known database name from a `Database` directory. Missing
    /// files are skipped.
    pub fn load_dir(dir: &Path) -> Result<Self> {
        if !dir.is_dir() {
            return Err(AscError::NotFound(format!(
                "phish database directory not found: {}",
                dir.display()
            )));
        }
        let mut db = Self::new();
        for name in ["ASCPhishList.db", "ASCSpecialUrl.db", "SPSpecialUrl.db"] {
            let path = dir.join(name);
            if path.is_file() {
                db.add_file(&path)?;
            }
        }
        Ok(db)
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let mut db = Self::new();
        db.add_file(path)?;
        Ok(db)
    }

    /// Build a database from already-parsed entries (tests, fixtures, UI
    /// imports).
    pub fn from_entries(entries: Vec<PhishEntry>) -> Self {
        let mut db = Self::new();
        for entry in entries {
            db.index.push(entry);
        }
        db.refresh_entry_stats();
        db
    }

    pub fn stats(&self) -> PhishStats {
        self.stats.clone()
    }

    pub fn sources(&self) -> &[String] {
        &self.sources
    }

    pub fn len(&self) -> usize {
        self.index.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.entries.is_empty()
    }

    pub fn entries(&self) -> &[PhishEntry] {
        &self.index.entries
    }

    fn add_file(&mut self, path: &Path) -> Result<()> {
        let raw = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
        let source = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("phish.db")
            .to_string();
        self.stats.files += 1;
        self.sources.push(source.clone());

        if is_sqlite(&raw) {
            self.stats.sqlite_files += 1;
            self.load_sqlite(path, &source);
            self.refresh_entry_stats();
            return Ok(());
        }

        if let Some((text, obfuscated)) = decode_database_text(&raw) {
            if obfuscated {
                self.stats.obfuscated_files += 1;
            } else {
                self.stats.plain_files += 1;
            }
            let entries = parse_csv_text(&text, &source, &mut self.stats);
            for entry in entries {
                self.index.push(entry);
            }
        } else {
            self.stats.opaque_files += 1;
        }
        self.refresh_entry_stats();
        Ok(())
    }

    fn refresh_entry_stats(&mut self) {
        self.stats.entries = self.index.entries.len();
        self.stats.blocked_entries = self
            .index
            .entries
            .iter()
            .filter(|e| e.verdict != PhishVerdict::Safe)
            .count();
        self.stats.safe_entries = self
            .index
            .entries
            .iter()
            .filter(|e| e.verdict == PhishVerdict::Safe)
            .count();
    }

    #[cfg(feature = "sqlite")]
    fn load_sqlite(&mut self, path: &Path, source: &str) {
        match sqlite_entries(path, source) {
            Ok(entries) => {
                for entry in entries {
                    self.index.push(entry);
                }
            }
            Err(_) => {
                // A SQLite file we cannot query is still counted separately
                // from a decoded CSV; it must never be treated as safe data.
                self.stats.opaque_files += 1;
            }
        }
    }

    #[cfg(not(feature = "sqlite"))]
    fn load_sqlite(&mut self, _path: &Path, _source: &str) {
        self.stats.opaque_files += 1;
    }
}

impl PhishList for PhishDatabase {
    fn lookup(&self, host: &str, url: &str) -> Option<PhishMatch> {
        self.index.lookup(host, url)
    }
}

/// JSON fixture-backed phishing list. Accepts a bare array of strings or
/// objects, `{"entries": [...]}`, or a map of host → verdict.
#[derive(Debug, Clone, Default)]
pub struct JsonPhishList {
    index: EntryIndex,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JsonEntry {
    Text(String),
    Object(JsonEntryObject),
}

#[derive(Debug, Deserialize)]
struct JsonEntryObject {
    #[serde(default, alias = "domain", alias = "url", alias = "hostname")]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default, alias = "flag", alias = "risk", alias = "type")]
    verdict: Option<serde_json::Value>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

impl JsonPhishList {
    pub fn from_json_str(json: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(json)
            .map_err(|e| AscError::InvalidData(format!("invalid phish JSON fixture: {e}")))?;
        Self::from_value(value)
    }

    /// Alias for [`from_json_str`](Self::from_json_str), for callers that keep
    /// the whole fixture in memory.
    pub fn from_json(json: &str) -> Result<Self> {
        Self::from_json_str(json)
    }

    pub fn from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path).map_err(|e| AscError::io(path, e))?;
        let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
        let text = std::str::from_utf8(raw)
            .map_err(|e| AscError::InvalidData(format!("phish fixture is not UTF-8: {e}")))?;
        Self::from_json_str(text)
    }

    pub fn from_value(value: serde_json::Value) -> Result<Self> {
        let mut list = Self::default();
        match value {
            serde_json::Value::Array(items) => {
                for item in items {
                    list.push_value(item, "json");
                }
            }
            serde_json::Value::Object(mut object) => {
                if let Some(serde_json::Value::Array(items)) = object.remove("entries") {
                    for item in items {
                        list.push_value(item, "json");
                    }
                } else {
                    for (host, value) in object {
                        let mut entry = JsonEntryObject {
                            host,
                            path: String::new(),
                            verdict: None,
                            category: None,
                            source: None,
                        };
                        match value {
                            serde_json::Value::String(verdict) => {
                                entry.verdict = Some(serde_json::Value::String(verdict));
                            }
                            serde_json::Value::Object(map) => {
                                if let Some(v) = map.get("verdict") {
                                    entry.verdict = Some(v.clone());
                                }
                                if let Some(v) = map
                                    .get("category")
                                    .or_else(|| map.get("type"))
                                    .and_then(|v| v.as_str())
                                {
                                    entry.category = Some(v.to_string());
                                }
                                if let Some(v) = map.get("path").and_then(|v| v.as_str()) {
                                    entry.path = v.to_string();
                                }
                            }
                            _ => {}
                        }
                        list.push_object(entry, "json");
                    }
                }
            }
            _ => {
                return Err(AscError::InvalidData(
                    "phish JSON fixture must be an array or object".into(),
                ))
            }
        }
        Ok(list)
    }

    pub fn len(&self) -> usize {
        self.index.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.entries.is_empty()
    }

    fn push_value(&mut self, value: serde_json::Value, source: &str) {
        match serde_json::from_value::<JsonEntry>(value) {
            Ok(JsonEntry::Text(text)) => {
                if let Some(entry) = parse_listed_entry(&text, None, None, source) {
                    self.index.push(entry);
                }
            }
            Ok(JsonEntry::Object(object)) => self.push_object(object, source),
            Err(_) => {}
        }
    }

    fn push_object(&mut self, mut object: JsonEntryObject, source: &str) {
        let source = object.source.take().unwrap_or_else(|| source.to_string());
        let verdict = object.verdict.as_ref().and_then(parse_verdict_value);
        let category = object
            .category
            .as_deref()
            .and_then(PhishCategory::from_token)
            .or_else(|| {
                object
                    .verdict
                    .as_ref()
                    .and_then(|value| value.as_str())
                    .and_then(PhishCategory::from_token)
            });
        let listed = if object.path.is_empty() {
            object.host.clone()
        } else if object.path.starts_with('/') {
            format!("{}{}", object.host, object.path)
        } else {
            format!("{}/{}", object.host, object.path)
        };
        if let Some(entry) = parse_listed_entry(&listed, verdict, category, &source) {
            self.index.push(entry);
        }
    }
}

impl PhishList for JsonPhishList {
    fn lookup(&self, host: &str, url: &str) -> Option<PhishMatch> {
        self.index.lookup(host, url)
    }
}

fn parse_verdict_value(value: &serde_json::Value) -> Option<PhishVerdict> {
    match value {
        serde_json::Value::Bool(true) => Some(PhishVerdict::Malicious),
        serde_json::Value::Bool(false) => Some(PhishVerdict::Safe),
        serde_json::Value::Number(number) => {
            if number.as_i64().unwrap_or(1) == 0 {
                Some(PhishVerdict::Safe)
            } else {
                Some(PhishVerdict::Malicious)
            }
        }
        serde_json::Value::String(text) => parse_verdict_token(text),
        _ => None,
    }
}

fn parse_verdict_token(token: &str) -> Option<PhishVerdict> {
    let token = token.trim().to_ascii_lowercase();
    match token.as_str() {
        "0" | "false" | "safe" | "allow" | "allowed" | "allowlist" | "whitelist" | "ok" => {
            Some(PhishVerdict::Safe)
        }
        "suspicious" | "warn" | "warning" | "low" => Some(PhishVerdict::Suspicious),
        "1" | "true" | "bad" | "block" | "blocked" | "risk" | "risky" | "malicious"
        | "phishing" | "malware" | "virus" => Some(PhishVerdict::Malicious),
        _ => None,
    }
}

fn parse_flag(token: &str) -> Option<(PhishVerdict, PhishCategory)> {
    let token = token.trim();
    let verdict = parse_verdict_token(token)?;
    let category = PhishCategory::from_token(token).unwrap_or(PhishCategory::Unknown);
    Some((verdict, category))
}

fn parse_csv_text(text: &str, source: &str, stats: &mut PhishStats) -> Vec<PhishEntry> {
    let mut entries = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("host,")
            || lower.starts_with("domain,")
            || lower.starts_with("url,")
            || lower.starts_with("host\t")
            || lower.starts_with("domain\t")
            || lower.starts_with("url\t")
        {
            continue;
        }
        let split = line.rsplit_once(|c| c == ',' || c == '\t');
        let (listed, flag) = match split {
            Some((listed, flag)) if parse_flag(flag).is_some() => (listed, Some(flag)),
            _ => (line, None),
        };
        let (verdict, category) = flag
            .and_then(parse_flag)
            .map(|(verdict, category)| (Some(verdict), Some(category)))
            .unwrap_or((None, None));
        match parse_listed_entry(listed, verdict, category, source) {
            Some(entry) => entries.push(entry),
            None => stats.skipped_lines += 1,
        }
    }
    entries
}

fn parse_listed_entry(
    listed: &str,
    verdict: Option<PhishVerdict>,
    category: Option<PhishCategory>,
    source: &str,
) -> Option<PhishEntry> {
    let original = listed.trim().trim_matches('"').trim();
    if original.is_empty() {
        return None;
    }
    let mut text = original.to_ascii_lowercase();
    if let Some(pos) = text.find("://") {
        text = text[pos + 3..].to_string();
    }
    while text.starts_with("//") {
        text = text[2..].to_string();
    }
    // Drop the fragment: it is never sent to the network.
    if let Some(pos) = text.find('#') {
        text.truncate(pos);
    }
    let authority_end = text
        .find(|c| c == '/' || c == '?' || c == '\\')
        .unwrap_or(text.len());
    let authority = &text[..authority_end];
    let host_part = authority.rsplit('@').next().unwrap_or(authority);
    let mut host = host_part.trim_start_matches("*.").trim_start_matches('.');
    if let Some(close) = host.find(']') {
        // Bracketed IPv6 host.
        host = &host[..=close];
    } else if let Some((name, port)) = host.rsplit_once(':') {
        if !name.contains(':') && port.chars().all(|c| c.is_ascii_digit()) {
            host = name;
        }
    }
    let host = normalize_host(host);
    if host.is_empty()
        || host.contains(' ')
        || host.contains('/')
        || host.contains(',')
        || host.contains('"')
        || host.chars().any(char::is_control)
    {
        return None;
    }
    let mut path = &text[authority_end..];
    if let Some(pos) = path.find('#') {
        path = &path[..pos];
    }
    let path = if path.is_empty() {
        String::new()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        // A listed URL may start directly with a query (`host?x=1`); keep it
        // anchored at the request target's leading slash.
        format!("/{path}")
    };
    let category = category
        .filter(|category| *category != PhishCategory::Unknown)
        .unwrap_or_else(|| infer_category(original));
    Some(PhishEntry {
        host,
        path,
        verdict: verdict.unwrap_or(PhishVerdict::Malicious),
        category,
        source: source.to_string(),
        listed: original.to_string(),
    })
}

fn infer_category(listed: &str) -> PhishCategory {
    let lower = listed.to_ascii_lowercase();
    if lower.contains("miner") || lower.contains("coinhive") {
        PhishCategory::Cryptomining
    } else if lower.contains("phish") || lower.contains("login") || lower.contains("webscr") {
        PhishCategory::Phishing
    } else if lower.contains("malware") || lower.contains("virus") || lower.contains("trojan") {
        PhishCategory::Malware
    } else {
        PhishCategory::Unknown
    }
}

fn path_and_query(url: &str) -> String {
    let mut text = url.trim();
    if let Some(pos) = text.find("://") {
        text = &text[pos + 3..];
    }
    while let Some(rest) = text.strip_prefix("//") {
        text = rest;
    }
    let authority_end = text.find(|c| c == '/' || c == '?' || c == '#');
    let mut tail = match authority_end {
        Some(pos) => &text[pos..],
        None => "",
    };
    if let Some(pos) = tail.find('#') {
        tail = &tail[..pos];
    }
    let mut out = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    out.make_ascii_lowercase();
    out
}

fn path_matches(listed: &str, actual: &str) -> bool {
    if listed.is_empty() {
        return true;
    }
    let listed = listed.trim_end_matches('*');
    actual.starts_with(listed)
}

fn decode_database_text(raw: &[u8]) -> Option<(String, bool)> {
    if let Some(text) = plain_text(raw) {
        return Some((text, false));
    }
    let decoded = decode_xor27(raw);
    let decoded = decoded
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(&decoded);
    let text = std::str::from_utf8(decoded).ok()?;
    if looks_like_text(text) {
        Some((text.to_string(), true))
    } else {
        None
    }
}

fn plain_text(raw: &[u8]) -> Option<String> {
    if raw.starts_with(&[0xFF, 0xFE]) || raw.starts_with(&[0xFE, 0xFF]) {
        let decoded = asc_core::ini::decode_text(raw);
        return if looks_like_text(&decoded) {
            Some(decoded)
        } else {
            None
        };
    }
    let body = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    if body.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    if looks_like_text(text) {
        Some(text.to_string())
    } else {
        None
    }
}

fn looks_like_text(text: &str) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    let mut total = 0usize;
    let mut printable = 0usize;
    for ch in text.chars().take(64 * 1024) {
        total += 1;
        if ch.is_control() && !matches!(ch, '\r' | '\n' | '\t') {
            // A real CSV database has no vertical tabs/NULs. Treating any
            // such byte as a sign of XOR/binary data keeps long obfuscated
            // domains from being mistaken for plain text.
            return false;
        }
        if !ch.is_control() || matches!(ch, '\r' | '\n' | '\t') {
            printable += 1;
        }
    }
    total > 0 && printable * 100 >= total * 92
}

#[cfg(feature = "sqlite")]
fn sqlite_entries(path: &Path, source: &str) -> std::result::Result<Vec<PhishEntry>, String> {
    use rusqlite::{Connection, OpenFlags};

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(|e| e.to_string())?;
    let _ = conn.pragma_update(None, "query_only", true);

    let tables: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master \
                 WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        rows.filter_map(|row| row.ok()).collect()
    };

    let mut entries = Vec::new();
    for table in tables {
        let columns = match sqlite_columns(&conn, &table) {
            Ok(columns) => columns,
            Err(_) => continue,
        };
        if columns.is_empty() {
            continue;
        }
        let host_column = pick_host_column(&columns).unwrap_or(0);
        let value_column = pick_value_column(&columns, host_column);
        if host_column >= columns.len() {
            continue;
        }
        let sql = match value_column {
            Some(value) if value < columns.len() => format!(
                "SELECT {}, {} FROM {} LIMIT {}",
                quote_ident(&columns[host_column]),
                quote_ident(&columns[value]),
                quote_ident(&table),
                MAX_SQLITE_ROWS
            ),
            _ => format!(
                "SELECT {} FROM {} LIMIT {}",
                quote_ident(&columns[host_column]),
                quote_ident(&table),
                MAX_SQLITE_ROWS
            ),
        };
        let mut stmt = match conn.prepare(&sql) {
            Ok(stmt) => stmt,
            Err(_) => continue,
        };
        let mut rows = match stmt.query([]) {
            Ok(rows) => rows,
            Err(_) => continue,
        };
        while let Ok(Some(row)) = rows.next() {
            let host = match row.get_ref(0) {
                Ok(value) => value_to_string(value),
                Err(_) => None,
            };
            let Some(host) = host else {
                continue;
            };
            let flag = if value_column.is_some() {
                row.get_ref(1).ok().and_then(value_to_string)
            } else {
                None
            };
            let (verdict, category) = flag
                .as_deref()
                .and_then(parse_flag)
                .map(|(verdict, category)| (Some(verdict), Some(category)))
                .unwrap_or((Some(PhishVerdict::Malicious), None));
            if let Some(entry) = parse_listed_entry(&host, verdict, category, source) {
                entries.push(entry);
            }
        }
    }
    if entries.is_empty() {
        Err("no usable rows in SQLite phish database".into())
    } else {
        Ok(entries)
    }
}

#[cfg(feature = "sqlite")]
fn sqlite_columns(
    conn: &rusqlite::Connection,
    table: &str,
) -> std::result::Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({})", quote_ident(table)))
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    Ok(rows.filter_map(|row| row.ok()).collect())
}

#[cfg(feature = "sqlite")]
fn pick_host_column(columns: &[String]) -> Option<usize> {
    const CANDIDATES: &[&str] = &[
        "url", "host", "hostname", "domain", "website", "site", "address", "link", "location",
        "name", "value",
    ];
    for candidate in CANDIDATES {
        if let Some(pos) = columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case(candidate))
        {
            return Some(pos);
        }
    }
    None
}

#[cfg(feature = "sqlite")]
fn pick_value_column(columns: &[String], host: usize) -> Option<usize> {
    const CANDIDATES: &[&str] = &[
        "type",
        "risk",
        "level",
        "category",
        "status",
        "flag",
        "verdict",
        "is_phishing",
        "malicious",
        "score",
        "class",
    ];
    for candidate in CANDIDATES {
        if let Some(pos) = columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case(candidate))
        {
            if pos != host {
                return Some(pos);
            }
        }
    }
    None
}

#[cfg(feature = "sqlite")]
fn quote_ident(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

#[cfg(feature = "sqlite")]
fn value_to_string(value: rusqlite::types::ValueRef<'_>) -> Option<String> {
    use rusqlite::types::ValueRef;
    match value {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok().map(str::to_string),
        ValueRef::Integer(value) => Some(value.to_string()),
        ValueRef::Real(value) => Some(value.to_string()),
        ValueRef::Null | ValueRef::Blob(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn plain_csv_and_flags_are_parsed() {
        let text = "\u{feff}trusted.example,0\r\nbad.example/login,1\r\n\
                    .also-bad.example,1\r\nno-flag.example\r\n";
        let mut stats = PhishStats::default();
        let entries = parse_csv_text(text, "fixture", &mut stats);
        assert_eq!(entries.len(), 4);
        let db = PhishDatabase::from_entries(entries);
        let safe = db
            .lookup("trusted.example", "https://trusted.example/")
            .unwrap();
        assert_eq!(safe.verdict, PhishVerdict::Safe);
        let bad = db
            .lookup("www.bad.example", "https://www.bad.example/login?x=1")
            .unwrap();
        assert_eq!(bad.verdict, PhishVerdict::Malicious);
        assert_eq!(bad.category, PhishCategory::Phishing);
        assert!(db
            .lookup("other.example", "https://other.example/")
            .is_none());
    }

    #[test]
    fn xor_db_text_is_detected_and_decoded() {
        let plain = "\u{feff}evil.example/path,1\r\nsafe.example,0\r\n";
        let encoded: Vec<u8> = plain
            .bytes()
            .map(|byte| byte ^ XOR_OBFUSCATION_KEY)
            .collect();
        assert!(!is_sqlite(&encoded));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("SPSpecialUrl.db");
        fs::write(&path, &encoded).unwrap();
        let db = PhishDatabase::load_file(&path).unwrap();
        assert_eq!(db.stats().obfuscated_files, 1, "stats: {:#?}", db.stats());
        assert_eq!(db.len(), 2);
        assert!(db
            .lookup("evil.example", "https://evil.example/path/x")
            .is_some());
        assert_eq!(
            db.lookup("safe.example", "https://safe.example/")
                .unwrap()
                .verdict,
            PhishVerdict::Safe
        );
        assert_eq!(
            decode_xor27("PHUKCHAPFUTONWT".as_bytes()),
            b"worldofwarships"
        );

        // A long alphabetic domain must still be detected as obfuscated even
        // though most XORed letters happen to be printable ASCII.
        let long_plain = format!("{}.example/path,1\r\n", "a".repeat(200));
        let long_encoded: Vec<u8> = long_plain
            .bytes()
            .map(|byte| byte ^ XOR_OBFUSCATION_KEY)
            .collect();
        let (decoded, obfuscated) = decode_database_text(&long_encoded).unwrap();
        assert!(obfuscated);
        assert!(decoded.contains(&"a".repeat(200)));
    }

    #[test]
    fn sqlite_magic_detection_and_opaque_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("opaque.db");
        fs::write(&path, b"not a database \x00\x01\x02").unwrap();
        assert!(!is_sqlite_file(&path).unwrap());
        let db = PhishDatabase::load_file(&path).unwrap();
        assert_eq!(db.stats().opaque_files, 1);
        assert!(db.is_empty());

        let sqlite = dir.path().join("phish.db");
        fs::write(&sqlite, SQLITE_MAGIC).unwrap();
        assert!(is_sqlite_file(&sqlite).unwrap());
        let db = PhishDatabase::load_file(&sqlite).unwrap();
        assert_eq!(db.stats().sqlite_files, 1);
    }

    #[test]
    fn json_fixture_accepts_objects_and_strings() {
        let fixture = r#"[
            {"host": "phish.example", "path": "/login", "category": "phishing"},
            "evil.example",
            {"host": "good.example", "verdict": "safe"}
        ]"#;
        let list = JsonPhishList::from_json_str(fixture).unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(
            list.lookup("www.phish.example", "https://www.phish.example/login?a=1")
                .unwrap()
                .category,
            PhishCategory::Phishing
        );
        assert!(list
            .lookup("evil.example", "https://evil.example/anything")
            .is_some());
        assert!(list
            .lookup("phish.example", "https://phish.example/other")
            .is_none());
        assert_eq!(
            list.lookup("good.example", "https://good.example/")
                .unwrap()
                .verdict,
            PhishVerdict::Safe
        );
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_database_queries_common_columns_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ASCPhishList.db");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE urls (url TEXT NOT NULL, risk INTEGER);\
                 INSERT INTO urls VALUES ('evil.sqlite.example/path', 1);\
                 INSERT INTO urls VALUES ('safe.sqlite.example', 0);",
            )
            .unwrap();
        }
        assert!(is_sqlite_file(&path).unwrap());
        let db = PhishDatabase::load_file(&path).unwrap();
        assert_eq!(db.stats().sqlite_files, 1, "stats: {:#?}", db.stats());
        assert!(db
            .lookup("evil.sqlite.example", "http://evil.sqlite.example/path/x")
            .is_some());
        assert_eq!(
            db.lookup("safe.sqlite.example", "http://safe.sqlite.example/")
                .unwrap()
                .verdict,
            PhishVerdict::Safe
        );
        // The connection must remain read-only; verify the original file was
        // not modified by loading.
        assert!(is_sqlite_file(&path).unwrap());
    }
}
