//! Browser native-messaging bridge and manifest generation.
//!
//! Chrome, Edge and Firefox launch the native host (`SPNativeMessage.exe`,
//! `SPNativeMessage_Edge.exe`, `FF_SPNativeMessage.exe`) and exchange frames
//! consisting of a 4-byte little-endian length followed by UTF-8 JSON. The
//! protocol here is intentionally small and defensive:
//!
//! * [`check_url`](NativeRequest::CheckUrl) → block/allow decision,
//! * [`get_settings`](NativeRequest::GetSettings) → effective settings and
//!   engine counters,
//! * [`set_enabled`](NativeRequest::SetEnabled) → toggle Surfing Protection,
//! * [`report`](NativeRequest::Report) → record a false-positive/threat report,
//! * `ping`,
//! * malformed or oversized input yields an `error` response instead of a
//!   panic (oversized frames terminate the session because their boundary is
//!   unknown).

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::str::FromStr;

use asc_core::{AscError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::adblock::AdblockEngine;
use crate::phish::PhishDatabase;
use crate::settings::SPSettings;
use crate::url::UrlClassifier;
use crate::{
    CHROME_EXTENSION_IDS, EDGE_EXTENSION_ID, FIREFOX_EXTENSION_ID, NATIVE_HOST_DESCRIPTION,
    NATIVE_HOST_NAME,
};

/// Maximum native-messaging payload: 1 MiB, matching Chrome's documented
/// limit for messages sent from the browser to the host.
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

/// Read one native-messaging frame. `Ok(None)` means clean EOF before a
/// header; truncated headers/payloads are errors.
pub fn read_message<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut filled = 0usize;
    while filled < header.len() {
        match reader.read(&mut header[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(AscError::InvalidData(
                    "truncated native-messaging header".into(),
                ));
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(AscError::io("<native-messaging reader>", err)),
        }
    }
    let length = u32::from_le_bytes(header) as usize;
    if length > MAX_MESSAGE_SIZE {
        return Err(AscError::InvalidData(format!(
            "native-messaging message of {length} bytes exceeds the {MAX_MESSAGE_SIZE}-byte limit"
        )));
    }
    let mut payload = vec![0u8; length];
    reader
        .read_exact(&mut payload)
        .map_err(|err| AscError::io("<native-messaging reader>", err))?;
    Ok(Some(payload))
}

/// Write one native-messaging frame (4-byte little-endian length + payload).
pub fn write_message<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_MESSAGE_SIZE {
        return Err(AscError::InvalidData(format!(
            "native-messaging response of {} bytes exceeds the {MAX_MESSAGE_SIZE}-byte limit",
            payload.len()
        )));
    }
    let length = (payload.len() as u32).to_le_bytes();
    writer
        .write_all(&length)
        .and_then(|_| writer.write_all(payload))
        .map_err(|err| AscError::io("<native-messaging writer>", err))
}

// ---------------------------------------------------------------------------
// Protocol types
// ---------------------------------------------------------------------------

/// Requests accepted from the browser extension.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeRequest {
    #[serde(alias = "checkUrl", alias = "CheckUrl", alias = "CHECK_URL")]
    CheckUrl {
        url: String,
        #[serde(default)]
        host: Option<String>,
        /// Originating tab domain, used for Adblock Plus `$domain=` options.
        #[serde(default)]
        page_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<Value>,
    },
    #[serde(alias = "getSettings", alias = "GetSettings", alias = "GET_SETTINGS")]
    GetSettings {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<Value>,
    },
    #[serde(alias = "setEnabled", alias = "SetEnabled", alias = "SET_ENABLED")]
    SetEnabled {
        #[serde(alias = "enable")]
        enabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<Value>,
    },
    #[serde(alias = "Report")]
    Report {
        url: String,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        details: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<Value>,
    },
    #[serde(alias = "Ping")]
    Ping {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<Value>,
    },
    #[serde(other)]
    Unknown,
}

impl NativeRequest {
    pub fn id(&self) -> Option<&Value> {
        match self {
            NativeRequest::CheckUrl { id, .. }
            | NativeRequest::GetSettings { id }
            | NativeRequest::SetEnabled { id, .. }
            | NativeRequest::Report { id, .. }
            | NativeRequest::Ping { id } => id.as_ref(),
            NativeRequest::Unknown => None,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            NativeRequest::CheckUrl { .. } => "check_url",
            NativeRequest::GetSettings { .. } => "get_settings",
            NativeRequest::SetEnabled { .. } => "set_enabled",
            NativeRequest::Report { .. } => "report",
            NativeRequest::Ping { .. } => "ping",
            NativeRequest::Unknown => "unknown",
        }
    }
}

/// Response body. The wrapper [`NativeResponse`] adds the echoed request id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeResponseBody {
    CheckUrlResult {
        allowed: bool,
        blocked: bool,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        registrable_domain: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        category: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        matched_rule: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        listed: Option<String>,
    },
    Settings {
        enabled: bool,
        language: String,
        plugin_version: String,
        current_version: String,
        update_soft_expiration: Option<i64>,
        update_hard_expiration: Option<i64>,
        rules: usize,
        whitelist_domains: usize,
        checked: u64,
        blocked: u64,
    },
    SetEnabledResult {
        enabled: bool,
        previous: bool,
    },
    ReportResult {
        recorded: bool,
        reports: u64,
    },
    Pong,
    Error {
        code: String,
        message: String,
    },
}

impl NativeResponseBody {
    pub fn type_name(&self) -> &'static str {
        match self {
            NativeResponseBody::CheckUrlResult { .. } => "check_url_result",
            NativeResponseBody::Settings { .. } => "settings",
            NativeResponseBody::SetEnabledResult { .. } => "set_enabled_result",
            NativeResponseBody::ReportResult { .. } => "report_result",
            NativeResponseBody::Pong => "pong",
            NativeResponseBody::Error { .. } => "error",
        }
    }
}

/// Response envelope with `type` (flattened body) and optional echoed `id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(flatten)]
    pub body: NativeResponseBody,
}

impl NativeResponse {
    pub fn new(body: NativeResponseBody) -> Self {
        Self { id: None, body }
    }

    pub fn with_id(body: NativeResponseBody, id: Option<Value>) -> Self {
        Self { id, body }
    }

    pub fn error(id: Option<Value>, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            id,
            body: NativeResponseBody::Error {
                code: code.into(),
                message: message.into(),
            },
        }
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|err| AscError::InvalidData(format!("cannot serialise response: {err}")))
    }

    pub fn type_name(&self) -> &'static str {
        self.body.type_name()
    }
}

/// A recorded `report` request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeReport {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
    pub timestamp_ms: i64,
}

// ---------------------------------------------------------------------------
// Host
// ---------------------------------------------------------------------------

/// Stateful native-messaging host. A fresh instance is created by the CLI's
/// `surfing` subcommand or by the installed native-message executable.
#[derive(Debug)]
pub struct NativeMessagingHost {
    classifier: UrlClassifier,
    settings: SPSettings,
    enabled: bool,
    checked: u64,
    blocked: u64,
    report_count: u64,
    reports: Vec<NativeReport>,
}

impl Default for NativeMessagingHost {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeMessagingHost {
    pub fn new() -> Self {
        let settings = SPSettings::default();
        let enabled = settings.enabled;
        Self {
            classifier: UrlClassifier::new(),
            settings,
            enabled,
            checked: 0,
            blocked: 0,
            report_count: 0,
            reports: Vec::new(),
        }
    }

    pub fn with_engine(engine: AdblockEngine) -> Self {
        let mut host = Self::new();
        host.classifier.set_engine(engine);
        host
    }

    pub fn with_classifier(classifier: UrlClassifier) -> Self {
        let mut host = Self::new();
        host.classifier = classifier;
        host
    }

    pub fn with_phish_list(mut self, list: Box<dyn crate::phish::PhishList>) -> Self {
        self.classifier.set_phish_list(list);
        self
    }

    pub fn with_settings(mut self, settings: SPSettings) -> Self {
        self.set_settings(settings);
        self
    }

    /// Load the observed installation layout. Missing reputation databases
    /// are tolerated; a missing adblock directory is an error.
    pub fn from_installation(root: &Path) -> Result<Self> {
        let engine = AdblockEngine::load(&root.join("Adblock/db"))?;
        let mut host = Self::with_engine(engine);
        if let Ok(db) = PhishDatabase::load_dir(&root.join("Database")) {
            if db.stats().files > 0 {
                host.classifier.set_phish_list(Box::new(db));
            }
        }
        host.settings = SPSettings::load_from_root(root).unwrap_or_default();
        host.enabled = host.settings.enabled;
        Ok(host)
    }

    pub fn classifier(&self) -> &UrlClassifier {
        &self.classifier
    }

    pub fn classifier_mut(&mut self) -> &mut UrlClassifier {
        &mut self.classifier
    }

    pub fn settings(&self) -> &SPSettings {
        &self.settings
    }

    pub fn set_settings(&mut self, settings: SPSettings) {
        self.enabled = settings.enabled;
        self.settings = settings;
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        self.settings.set_enabled(enabled);
    }

    pub fn checked(&self) -> u64 {
        self.checked
    }

    pub fn blocked(&self) -> u64 {
        self.blocked
    }

    pub fn reports(&self) -> &[NativeReport] {
        &self.reports
    }

    /// Parse and handle one unframed JSON payload. Never panics; malformed
    /// input produces an `error` response.
    pub fn process_message(&mut self, bytes: &[u8]) -> NativeResponse {
        if bytes.len() > MAX_MESSAGE_SIZE {
            return NativeResponse::error(
                None,
                "message_too_large",
                format!("message exceeds {MAX_MESSAGE_SIZE} bytes"),
            );
        }
        let value: Value = match serde_json::from_slice(bytes) {
            Ok(value) => value,
            Err(err) => {
                return NativeResponse::error(None, "invalid_json", err.to_string());
            }
        };
        let id = value.get("id").cloned();
        let request: NativeRequest = match serde_json::from_value(value) {
            Ok(request) => request,
            Err(err) => {
                return NativeResponse::error(id, "invalid_request", err.to_string());
            }
        };
        if matches!(request, NativeRequest::Unknown) {
            return NativeResponse::error(id, "unknown_type", "unknown request type");
        }
        self.handle_request(request)
    }

    pub fn handle_request(&mut self, request: NativeRequest) -> NativeResponse {
        let id = request.id().cloned();
        match request {
            NativeRequest::CheckUrl {
                url,
                host,
                page_host,
                ..
            } => {
                let request_host = host
                    .as_deref()
                    .map(crate::url::normalize_host)
                    .filter(|host| !host.is_empty())
                    .or_else(|| crate::url::host_of(&url));
                let decision = if !self.enabled {
                    None
                } else if let Some(host) = request_host.as_deref() {
                    Some(
                        self.classifier
                            .classify_with_context(&url, host, page_host.as_deref()),
                    )
                } else {
                    Some(self.classifier.classify(&url))
                };
                self.checked = self.checked.saturating_add(1);
                let body = match decision {
                    None => NativeResponseBody::CheckUrlResult {
                        allowed: true,
                        blocked: false,
                        reason: "disabled".into(),
                        host: request_host,
                        registrable_domain: None,
                        category: None,
                        matched_rule: None,
                        listed: None,
                    },
                    Some(decision) => {
                        if decision.blocked {
                            self.blocked = self.blocked.saturating_add(1);
                        }
                        NativeResponseBody::CheckUrlResult {
                            allowed: decision.allowed,
                            blocked: decision.blocked,
                            reason: decision.reason.as_str().to_string(),
                            host: Some(decision.host).filter(|host| !host.is_empty()),
                            registrable_domain: decision.registrable_domain,
                            category: decision.category.map(|c| c.as_str().to_string()),
                            matched_rule: decision.matched_rule,
                            listed: decision.listed,
                        }
                    }
                };
                NativeResponse::with_id(body, id)
            }
            NativeRequest::GetSettings { .. } => {
                let stats = self.classifier.engine().stats();
                NativeResponse::with_id(
                    NativeResponseBody::Settings {
                        enabled: self.enabled,
                        language: self.settings.language.clone(),
                        plugin_version: self.settings.plugin_version.clone(),
                        current_version: self.settings.current_version().to_string(),
                        update_soft_expiration: self.settings.update_soft_expiration(),
                        update_hard_expiration: self.settings.update_hard_expiration(),
                        rules: stats.rules,
                        whitelist_domains: stats.whitelist_domains,
                        checked: self.checked,
                        blocked: self.blocked,
                    },
                    id,
                )
            }
            NativeRequest::SetEnabled { enabled, .. } => {
                let previous = self.enabled;
                self.set_enabled(enabled);
                NativeResponse::with_id(
                    NativeResponseBody::SetEnabledResult { enabled, previous },
                    id,
                )
            }
            NativeRequest::Report {
                url,
                reason,
                details,
                ..
            } => {
                if self.reports.len() >= 1024 {
                    self.reports.remove(0);
                }
                self.reports.push(NativeReport {
                    url,
                    reason,
                    details,
                    timestamp_ms: chrono::Utc::now().timestamp_millis(),
                });
                self.report_count = self.report_count.saturating_add(1);
                NativeResponse::with_id(
                    NativeResponseBody::ReportResult {
                        recorded: true,
                        reports: self.report_count,
                    },
                    id,
                )
            }
            NativeRequest::Ping { .. } => NativeResponse::with_id(NativeResponseBody::Pong, id),
            NativeRequest::Unknown => {
                NativeResponse::error(id, "unknown_type", "unknown request type")
            }
        }
    }

    /// Run the framing loop until the reader reaches EOF.
    pub fn run<R: Read, W: Write>(&mut self, mut reader: R, mut writer: W) -> Result<()> {
        loop {
            let Some(payload) = read_message(&mut reader)? else {
                return Ok(());
            };
            let response = self.process_message(&payload);
            let json = response.to_json()?;
            write_message(&mut writer, &json)?;
            writer
                .flush()
                .map_err(|err| AscError::io("<native-messaging writer>", err))?;
        }
    }
}

/// Convenience entry point used by the native-message executable and CLI.
pub fn run_native_messaging_host<R: Read, W: Write>(reader: R, writer: W) -> Result<()> {
    NativeMessagingHost::new().run(reader, writer)
}

// ---------------------------------------------------------------------------
// Manifests
// ---------------------------------------------------------------------------

/// Browser family for manifest/schema selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Browser {
    Chrome,
    Edge,
    Firefox,
}

impl Browser {
    pub fn as_str(self) -> &'static str {
        match self {
            Browser::Chrome => "chrome",
            Browser::Edge => "edge",
            Browser::Firefox => "firefox",
        }
    }

    /// Manifest filenames observed under `Surfing Protection/`.
    pub fn manifest_filename(self) -> &'static str {
        match self {
            Browser::Chrome => "NativeMsg.json",
            Browser::Edge => "NativeMsg_Edge.json",
            Browser::Firefox => "AppManifest.json",
        }
    }

    /// Executable names observed in the shipped manifests.
    pub fn default_executable(self) -> &'static str {
        match self {
            Browser::Chrome => "SPNativeMessage.exe",
            Browser::Edge => "SPNativeMessage_Edge.exe",
            Browser::Firefox => "FF_SPNativeMessage.exe",
        }
    }

    pub fn allowed_origins(self) -> Vec<String> {
        if self == Browser::Firefox {
            return Vec::new();
        }
        let mut ids: Vec<&str> = CHROME_EXTENSION_IDS.to_vec();
        if self == Browser::Edge {
            ids.push(EDGE_EXTENSION_ID);
        }
        ids.into_iter()
            .map(|id| format!("chrome-extension://{id}/"))
            .collect()
    }

    pub fn allowed_extensions(self) -> Vec<String> {
        match self {
            Browser::Firefox => vec![FIREFOX_EXTENSION_ID.to_string()],
            Browser::Chrome | Browser::Edge => Vec::new(),
        }
    }
}

impl FromStr for Browser {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "chrome" | "chromium" => Ok(Browser::Chrome),
            "edge" | "msedge" => Ok(Browser::Edge),
            "firefox" | "mozilla" => Ok(Browser::Firefox),
            other => Err(format!("unknown browser {other:?}")),
        }
    }
}

/// Native-messaging manifest. `type` and `allowed_origins`/`allowed_extensions`
/// mirror the shipped JSON files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeManifest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub path: String,
    #[serde(rename = "type")]
    pub manifest_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_extensions: Vec<String>,
}

impl NativeManifest {
    /// Generate a manifest for `browser`. `exe` overrides the observed
    /// relative executable path with an absolute installation path.
    pub fn for_browser(browser: Browser, exe: Option<&Path>) -> Self {
        Self {
            name: NATIVE_HOST_NAME.to_string(),
            description: match browser {
                Browser::Firefox => "Firefox Sp native message application".to_string(),
                Browser::Chrome | Browser::Edge => NATIVE_HOST_DESCRIPTION.to_string(),
            },
            path: exe
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|| browser.default_executable().to_string()),
            manifest_type: "stdio".to_string(),
            allowed_origins: browser.allowed_origins(),
            allowed_extensions: browser.allowed_extensions(),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path).map_err(|e| AscError::io(path, e))?;
        Self::from_json(&raw)
    }

    pub fn from_json(raw: &[u8]) -> Result<Self> {
        let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
        let manifest: Self = serde_json::from_slice(raw)
            .map_err(|e| AscError::InvalidData(format!("invalid native manifest: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(AscError::InvalidData(
                "native manifest has an empty name".into(),
            ));
        }
        if self.path.trim().is_empty() {
            return Err(AscError::InvalidData(
                "native manifest has an empty path".into(),
            ));
        }
        if !self.manifest_type.eq_ignore_ascii_case("stdio") {
            return Err(AscError::InvalidData(format!(
                "native manifest type must be stdio, got {:?}",
                self.manifest_type
            )));
        }
        for origin in &self.allowed_origins {
            if !origin.starts_with("chrome-extension://") {
                return Err(AscError::InvalidData(format!(
                    "invalid allowed_origins entry {origin:?}"
                )));
            }
        }
        for extension in &self.allowed_extensions {
            if extension.trim().is_empty() {
                return Err(AscError::InvalidData(
                    "empty allowed_extensions entry".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| AscError::InvalidData(format!("cannot serialise manifest: {e}")))
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
        }
        let mut json = self.to_json_pretty()?.into_bytes();
        json.push(b'\n');
        fs::write(path, json).map_err(|e| AscError::io(path, e))
    }

    /// Load `NativeMsg.json`/`NativeMsg_Edge.json`/`AppManifest.json` if it
    /// exists, otherwise generate the observed manifest, then optionally
    /// rebase the executable path.
    pub fn from_native_msg(dir: &Path, browser: Browser, exe: Option<&Path>) -> Result<Self> {
        load_browser_manifest(dir, browser, exe)
    }
}

/// Generate a manifest without touching disk.
pub fn generate_manifest(browser: Browser, exe: Option<&Path>) -> NativeManifest {
    NativeManifest::for_browser(browser, exe)
}

/// Generate a manifest as pretty JSON.
pub fn generate_manifest_json(browser: Browser, exe: Option<&Path>) -> Result<String> {
    generate_manifest(browser, exe).to_json_pretty()
}

/// Load an observed manifest from `dir` and optionally rebase its executable
/// path. Falls back to a generated manifest when the file is absent.
pub fn load_browser_manifest(
    dir: &Path,
    browser: Browser,
    exe: Option<&Path>,
) -> Result<NativeManifest> {
    let candidate = dir.join(browser.manifest_filename());
    let mut manifest = if candidate.is_file() {
        NativeManifest::load(&candidate)?
    } else {
        NativeManifest::for_browser(browser, exe)
    };
    if let Some(exe) = exe {
        manifest.path = exe.to_string_lossy().into_owned();
    }
    manifest.validate()?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn framed(requests: &[&str]) -> Vec<u8> {
        let mut buffer = Vec::new();
        for request in requests {
            write_message(&mut buffer, request.as_bytes()).unwrap();
        }
        buffer
    }

    fn read_responses(mut bytes: &[u8]) -> Vec<Value> {
        let mut responses = Vec::new();
        loop {
            match read_message(&mut bytes).unwrap() {
                Some(payload) => {
                    responses.push(serde_json::from_slice(&payload).unwrap());
                }
                None => break,
            }
        }
        responses
    }

    #[test]
    fn framing_uses_little_endian_length_and_round_trips() {
        let payload = br#"{"type":"ping"}"#;
        let mut buffer = Vec::new();
        write_message(&mut buffer, payload).unwrap();
        assert_eq!(
            u32::from_le_bytes(buffer[..4].try_into().unwrap()) as usize,
            payload.len()
        );
        assert_eq!(&buffer[4..], payload);
        let mut cursor = Cursor::new(buffer);
        assert_eq!(
            read_message(&mut cursor).unwrap().as_deref(),
            Some(&payload[..])
        );
        assert!(read_message(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn framing_rejects_truncation_and_oversize() {
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert!(read_message(&mut empty).unwrap().is_none());

        let mut short = Cursor::new(vec![1u8, 0]);
        assert!(read_message(&mut short).is_err());

        let mut short_payload = Vec::new();
        short_payload.extend_from_slice(&8u32.to_le_bytes());
        short_payload.extend_from_slice(b"abc");
        let mut short_payload = Cursor::new(short_payload);
        assert!(read_message(&mut short_payload).is_err());

        let mut huge = (MAX_MESSAGE_SIZE as u32 + 1).to_le_bytes().to_vec();
        huge.extend_from_slice(&[0, 0, 0, 0]);
        let mut huge = Cursor::new(huge);
        assert!(read_message(&mut huge).is_err());

        let mut writer = Vec::new();
        assert!(write_message(&mut writer, &vec![0u8; MAX_MESSAGE_SIZE + 1]).is_err());
    }

    #[test]
    fn host_round_trip_check_settings_toggle_report_and_recovery() {
        let mut engine = AdblockEngine::new();
        engine.add_rule("||ads.test^");
        let mut host = NativeMessagingHost::with_engine(engine);
        let requests = [
            r#"{"type":"check_url","url":"https://ads.test/banner.js","id":1}"#,
            r#"{"type":"get_settings","id":2}"#,
            r#"{"type":"set_enabled","enabled":false,"id":3}"#,
            r#"{"type":"check_url","url":"https://ads.test/banner.js","id":4}"#,
            r#"{"type":"report","url":"https://ads.test/","reason":"false positive","id":5}"#,
            r#"{"type":"ping","id":6}"#,
            r#"{"type": broken json"#,
            r#"{"type":"not_a_real_request"}"#,
            r#"{"type":"set_enabled","enabled":true,"id":7}"#,
        ];
        let input = framed(&requests);
        let mut output = Vec::new();
        host.run(Cursor::new(input), &mut output).unwrap();
        let responses = read_responses(&output);
        assert_eq!(responses.len(), requests.len(), "{responses:#?}");

        assert_eq!(responses[0]["type"], "check_url_result");
        assert_eq!(responses[0]["blocked"], true);
        assert_eq!(responses[0]["id"], 1);
        let decoded: NativeResponse = serde_json::from_value(responses[0].clone()).unwrap();
        assert_eq!(decoded.type_name(), "check_url_result");
        assert_eq!(decoded.id, Some(serde_json::json!(1)));

        assert_eq!(responses[1]["type"], "settings");
        assert_eq!(responses[1]["rules"], 1);
        assert_eq!(responses[1]["enabled"], true);

        assert_eq!(responses[2]["type"], "set_enabled_result");
        assert_eq!(responses[2]["enabled"], false);

        assert_eq!(responses[3]["type"], "check_url_result");
        assert_eq!(responses[3]["allowed"], true);
        assert_eq!(responses[3]["reason"], "disabled");

        assert_eq!(responses[4]["type"], "report_result");
        assert_eq!(responses[4]["recorded"], true);
        assert_eq!(responses[4]["reports"], 1);
        assert_eq!(host.reports().len(), 1);

        assert_eq!(responses[5]["type"], "pong");
        assert_eq!(responses[6]["type"], "error");
        assert_eq!(responses[6]["code"], "invalid_json");
        assert_eq!(responses[7]["type"], "error");
        assert_eq!(responses[7]["code"], "unknown_type");
        assert_eq!(responses[8]["type"], "set_enabled_result");
        assert!(host.enabled());
    }

    #[test]
    fn process_message_handles_oversize_and_unknown_fields() {
        let mut host = NativeMessagingHost::new();
        let too_big = vec![b'x'; MAX_MESSAGE_SIZE + 1];
        let response = host.process_message(&too_big);
        assert_eq!(response.type_name(), "error");
        match response.body {
            NativeResponseBody::Error { code, .. } => assert_eq!(code, "message_too_large"),
            other => panic!("unexpected response: {other:?}"),
        }

        let response = host.process_message(
            br#"{"type":"check_url","url":"https://example.com/","extra":"ignored"}"#,
        );
        assert_eq!(response.type_name(), "check_url_result");
        assert!(response.id.is_none());
    }

    #[test]
    fn fuzz_framing_and_json_never_panics() {
        let mut state = 0x5eed_1234u32;
        for _ in 0..600 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let length = (state as usize) % 96;
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..length {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                bytes.push((state >> 24) as u8);
            }
            let mut cursor = Cursor::new(bytes.clone());
            let _ = read_message(&mut cursor);
            let mut host = NativeMessagingHost::new();
            let response = host.process_message(&bytes);
            let _ = response.to_json().expect("responses always serialise");
        }
    }

    #[test]
    fn manifests_match_observed_chrome_edge_and_firefox_shapes() {
        let chrome = generate_manifest(Browser::Chrome, None);
        assert_eq!(chrome.name, NATIVE_HOST_NAME);
        assert_eq!(chrome.manifest_type, "stdio");
        assert_eq!(chrome.path, "SPNativeMessage.exe");
        assert_eq!(chrome.allowed_origins.len(), 2);
        assert!(chrome.allowed_extensions.is_empty());
        chrome.validate().unwrap();

        let edge = generate_manifest(Browser::Edge, None);
        assert_eq!(edge.path, "SPNativeMessage_Edge.exe");
        assert_eq!(edge.allowed_origins.len(), 3);
        edge.validate().unwrap();

        let firefox = generate_manifest(Browser::Firefox, None);
        assert_eq!(firefox.path, "FF_SPNativeMessage.exe");
        assert!(firefox.allowed_origins.is_empty());
        assert_eq!(firefox.allowed_extensions, vec![FIREFOX_EXTENSION_ID]);
        firefox.validate().unwrap();

        let json = generate_manifest_json(Browser::Chrome, Some(Path::new("/opt/asc/SP"))).unwrap();
        let parsed: NativeManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.path, "/opt/asc/SP");
    }

    #[test]
    fn loads_bom_crlf_manifest_and_rebases_path() {
        let dir = tempfile::tempdir().unwrap();
        let raw = b"\xEF\xBB\xBF{\r\n  \"name\": \"com.ascplugin.protect\",\r\n  \"description\": \"x\",\r\n  \"path\": \"SPNativeMessage.exe\",\r\n  \"type\": \"stdio\",\r\n  \"allowed_origins\": [\"chrome-extension://abc/\"]\r\n}\r\n";
        fs::write(dir.path().join("NativeMsg.json"), raw).unwrap();
        let loaded = load_browser_manifest(
            dir.path(),
            Browser::Chrome,
            Some(Path::new("/installed/SP")),
        )
        .unwrap();
        assert_eq!(loaded.path, "/installed/SP");
        assert_eq!(loaded.allowed_origins, vec!["chrome-extension://abc/"]);
        assert_eq!(loaded.manifest_type, "stdio");

        // Missing manifest falls back to the observed defaults.
        let generated = load_browser_manifest(dir.path(), Browser::Edge, None).unwrap();
        assert_eq!(generated.path, "SPNativeMessage_Edge.exe");
        assert_eq!(generated.allowed_origins.len(), 3);
    }
}
