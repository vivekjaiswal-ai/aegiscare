//! URL parsing, registrable-domain heuristics and the end-to-end block/allow
//! decision used by Surfing Protection.
//!
//! The product needs a small amount of "who is this URL" logic without
//! pulling in a full Public Suffix List dependency:
//!
//! * scheme handling (`http`/`https`/`ws`/`wss` are classified, `chrome-extension:`,
//!   `data:`, `file:` and friends are explicitly allowed),
//! * user-info, port, IPv4/IPv6 and localhost handling,
//! * a registrable-domain heuristic for common multi-label suffixes
//!   (`co.uk`, `com.au`, `github.io`, …),
//! * phishing-database lookup, adblock matching and the vendor whitelist.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

use asc_core::{AscError, Result};

use crate::adblock::{AdblockEngine, RuleId};
use crate::phish::{PhishCategory, PhishDatabase, PhishList, PhishVerdict};

/// Known private/multi-label suffixes. This is intentionally small and
/// heuristic; it covers the suffixes that actually appear in the shipped
/// whitelists and phishing database.
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "ac.uk",
    "co.uk",
    "gov.uk",
    "ltd.uk",
    "me.uk",
    "net.uk",
    "nhs.uk",
    "org.uk",
    "plc.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "id.au",
    "co.nz",
    "net.nz",
    "org.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "com.br",
    "net.br",
    "org.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "com.hk",
    "com.sg",
    "com.my",
    "com.tr",
    "com.mx",
    "com.ar",
    "com.co",
    "com.pe",
    "com.ve",
    "com.uy",
    "com.ec",
    "co.in",
    "net.in",
    "org.in",
    "co.za",
    "org.za",
    "co.kr",
    "or.kr",
    "co.il",
    "org.il",
    "com.tw",
    "com.ua",
    "com.pl",
    "com.ru",
    "com.es",
    "com.pt",
    "com.gr",
    "com.cz",
    "com.ro",
    "com.hr",
    "com.sk",
    // Common private suffixes used by hosting providers.
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "bitbucket.io",
    "appspot.com",
    "blogspot.com",
    "herokuapp.com",
    "cloudfront.net",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "cloudapp.net",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "glitch.me",
    "repl.co",
    "onrender.com",
];

/// Second-level labels used under a two-letter country code (`example.co.uk`).
const SECOND_LEVEL_LABELS: &[&str] = &[
    "ac", "co", "com", "edu", "go", "gob", "gov", "mil", "ne", "net", "nom", "or", "org", "sch",
    "web",
];

/// Parsed URL components. The parser accepts absolute URLs, scheme-relative
/// URLs and bare `host/path` input (treated as HTTP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl ParsedUrl {
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim_matches(|ch: char| ch.is_whitespace() || ch == '\0');
        if trimmed.is_empty() {
            return Err(AscError::InvalidData("empty URL".into()));
        }

        let mut scheme;
        let rest;
        if let Some(pos) = trimmed.find("://") {
            let raw_scheme = &trimmed[..pos];
            if !valid_scheme(raw_scheme) {
                return Err(AscError::InvalidData(format!(
                    "invalid URL scheme in {input:?}"
                )));
            }
            scheme = raw_scheme.to_ascii_lowercase();
            rest = &trimmed[pos + 3..];
        } else if let Some((prefix, after)) = trimmed.split_once(':') {
            if valid_scheme(prefix) && is_known_scheme(prefix) {
                scheme = prefix.to_ascii_lowercase();
                rest = after.strip_prefix("//").unwrap_or(after);
            } else {
                scheme = "http".to_string();
                rest = trimmed;
            }
        } else if let Some(after) = trimmed.strip_prefix("//") {
            scheme = "http".to_string();
            rest = after;
        } else {
            scheme = "http".to_string();
            rest = trimmed;
        }

        let hierarchical = matches!(
            scheme.as_str(),
            "http" | "https" | "ws" | "wss" | "ftp" | "file"
        );
        if !hierarchical && !trimmed.contains("://") {
            return Ok(ParsedUrl {
                scheme,
                host: String::new(),
                port: None,
                path: "/".to_string(),
                query: None,
                fragment: None,
            });
        }
        scheme.make_ascii_lowercase();

        let authority_end = rest
            .find(|ch| ch == '/' || ch == '?' || ch == '#')
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let tail = &rest[authority_end..];
        let authority = authority.rsplit('@').next().unwrap_or(authority);

        let (host, port) = if authority.is_empty() {
            if matches!(scheme.as_str(), "http" | "https" | "ws" | "wss" | "ftp") {
                return Err(AscError::InvalidData(format!("URL has no host: {input:?}")));
            }
            (String::new(), None)
        } else {
            parse_authority(authority)?
        };

        let path_end = tail.find(|ch| ch == '?' || ch == '#').unwrap_or(tail.len());
        let path = if path_end == 0 {
            "/".to_string()
        } else {
            tail[..path_end].to_string()
        };
        let after_path = &tail[path_end..];
        let (query, fragment) = split_query_fragment(after_path);

        Ok(ParsedUrl {
            scheme,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    pub fn host_kind(&self) -> HostKind {
        host_kind(&self.host)
    }

    pub fn registrable_domain(&self) -> Option<String> {
        registrable_domain(&self.host)
    }

    pub fn is_localhost(&self) -> bool {
        self.host_kind() == HostKind::Localhost
    }

    pub fn is_ip(&self) -> bool {
        matches!(self.host_kind(), HostKind::Ipv4 | HostKind::Ipv6)
    }

    pub fn is_local(&self) -> bool {
        self.is_localhost() || is_private_host(&self.host)
    }

    /// Path + query, matching the string a web request sends to a server.
    pub fn request_target(&self) -> String {
        let mut target = self.path.clone();
        if let Some(query) = &self.query {
            target.push('?');
            target.push_str(query);
        }
        target
    }

    pub fn origin(&self) -> String {
        let mut origin = format!("{}://{}", self.scheme, self.host);
        if let Some(port) = self.port {
            origin.push(':');
            origin.push_str(&port.to_string());
        }
        origin
    }
}

/// Classification of a hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostKind {
    Domain,
    Ipv4,
    Ipv6,
    Localhost,
    Empty,
}

impl HostKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HostKind::Domain => "domain",
            HostKind::Ipv4 => "ipv4",
            HostKind::Ipv6 => "ipv6",
            HostKind::Localhost => "localhost",
            HostKind::Empty => "empty",
        }
    }
}

/// Why a URL was allowed or blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecisionReason {
    Allowed,
    UnsupportedScheme,
    Localhost,
    IpLiteral,
    Whitelisted,
    Adblock,
    Phishing,
    Suspicious,
    PhishAllowlist,
    InvalidUrl,
}

impl DecisionReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DecisionReason::Allowed => "allowed",
            DecisionReason::UnsupportedScheme => "unsupported_scheme",
            DecisionReason::Localhost => "localhost",
            DecisionReason::IpLiteral => "ip_literal",
            DecisionReason::Whitelisted => "whitelisted",
            DecisionReason::Adblock => "adblock",
            DecisionReason::Phishing => "phishing",
            DecisionReason::Suspicious => "suspicious",
            DecisionReason::PhishAllowlist => "phish_allowlist",
            DecisionReason::InvalidUrl => "invalid_url",
        }
    }
}

/// Full classification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlDecision {
    pub allowed: bool,
    pub blocked: bool,
    pub reason: DecisionReason,
    pub host: String,
    pub registrable_domain: Option<String>,
    pub matched_rule: Option<String>,
    pub rule_id: Option<RuleId>,
    pub category: Option<PhishCategory>,
    pub listed: Option<String>,
}

impl UrlDecision {
    fn base(parsed: &ParsedUrl, reason: DecisionReason) -> Self {
        let allowed = matches!(
            reason,
            DecisionReason::Allowed
                | DecisionReason::UnsupportedScheme
                | DecisionReason::Localhost
                | DecisionReason::IpLiteral
                | DecisionReason::Whitelisted
                | DecisionReason::PhishAllowlist
                | DecisionReason::InvalidUrl
        );
        Self {
            allowed,
            blocked: !allowed,
            reason,
            host: parsed.host.clone(),
            registrable_domain: parsed.registrable_domain(),
            matched_rule: None,
            rule_id: None,
            category: None,
            listed: None,
        }
    }
}

/// Combined adblock + phishing + whitelist classifier.
pub struct UrlClassifier {
    engine: AdblockEngine,
    phish: Option<Box<dyn PhishList>>,
    block_ip_literals: bool,
}

impl Default for UrlClassifier {
    fn default() -> Self {
        Self {
            engine: AdblockEngine::new(),
            phish: None,
            block_ip_literals: false,
        }
    }
}

impl fmt::Debug for UrlClassifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UrlClassifier")
            .field("engine", &self.engine.stats())
            .field("has_phish_list", &self.phish.is_some())
            .field("block_ip_literals", &self.block_ip_literals)
            .finish()
    }
}

impl From<AdblockEngine> for UrlClassifier {
    fn from(engine: AdblockEngine) -> Self {
        Self {
            engine,
            ..Self::default()
        }
    }
}

impl UrlClassifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_engine(engine: AdblockEngine) -> Self {
        Self::from(engine)
    }

    /// Load the observed installation layout:
    /// `<root>/Adblock/db` and `<root>/Database`.
    pub fn from_installation(root: &Path) -> Result<Self> {
        let engine = AdblockEngine::load(&root.join("Adblock/db"))?;
        let mut classifier = Self::with_engine(engine);
        if let Ok(db) = PhishDatabase::load_dir(&root.join("Database")) {
            if db.stats().files > 0 {
                classifier.set_phish_list(Box::new(db));
            }
        }
        Ok(classifier)
    }

    /// Alias for [`from_installation`](Self::from_installation).
    pub fn load(root: &Path) -> Result<Self> {
        Self::from_installation(root)
    }

    pub fn engine(&self) -> &AdblockEngine {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut AdblockEngine {
        &mut self.engine
    }

    pub fn set_engine(&mut self, engine: AdblockEngine) {
        self.engine = engine;
    }

    pub fn with_phish_list(mut self, list: Box<dyn PhishList>) -> Self {
        self.phish = Some(list);
        self
    }

    pub fn set_phish_list(&mut self, list: Box<dyn PhishList>) {
        self.phish = Some(list);
    }

    pub fn has_phish_list(&self) -> bool {
        self.phish.is_some()
    }

    pub fn set_block_ip_literals(&mut self, block: bool) {
        self.block_ip_literals = block;
    }

    pub fn classify(&self, url: &str) -> UrlDecision {
        match ParsedUrl::parse(url) {
            Ok(parsed) => self.classify_parsed(&parsed, url),
            Err(_) => UrlDecision {
                allowed: true,
                blocked: false,
                reason: DecisionReason::InvalidUrl,
                host: String::new(),
                registrable_domain: None,
                matched_rule: None,
                rule_id: None,
                category: None,
                listed: None,
            },
        }
    }

    /// Classify with an explicit host override (for callers that already
    /// parsed the browser request). The URL is still parsed for scheme and
    /// path; if parsing fails the override is used only for diagnostics.
    pub fn classify_with_host(&self, url: &str, host: &str) -> UrlDecision {
        self.classify_with_context(url, host, None)
    }

    /// Classify a subresource with both the request host and the originating
    /// page/tab host (used for Adblock Plus `$domain=` options).
    pub fn classify_with_context(
        &self,
        url: &str,
        host: &str,
        page_host: Option<&str>,
    ) -> UrlDecision {
        let page_host = page_host
            .map(normalize_host)
            .filter(|host| !host.is_empty());
        let host_override = normalize_host(host);
        match ParsedUrl::parse(url) {
            Ok(mut parsed) => {
                let original_host = parsed.host.clone();
                if !host_override.is_empty() {
                    parsed.host = host_override;
                }
                let effective_url = if parsed.host != original_host {
                    format!("{}{}", parsed.origin(), parsed.request_target())
                } else {
                    url.to_string()
                };
                self.classify_parsed_with_page(&parsed, &effective_url, page_host.as_deref())
            }
            Err(_) if !host_override.is_empty() => {
                let mut decision = UrlDecision {
                    allowed: true,
                    blocked: false,
                    reason: DecisionReason::InvalidUrl,
                    host: host_override,
                    registrable_domain: None,
                    matched_rule: None,
                    rule_id: None,
                    category: None,
                    listed: None,
                };
                decision.registrable_domain = registrable_domain(&decision.host);
                decision
            }
            Err(_) => self.classify(url),
        }
    }

    pub fn should_block(&self, url: &str) -> bool {
        self.classify(url).blocked
    }

    pub fn should_block_with_host(&self, url: &str, host: &str) -> bool {
        self.classify_with_host(url, host).blocked
    }

    fn classify_parsed(&self, parsed: &ParsedUrl, url: &str) -> UrlDecision {
        self.classify_parsed_with_page(parsed, url, None)
    }

    fn classify_parsed_with_page(
        &self,
        parsed: &ParsedUrl,
        url: &str,
        page_host: Option<&str>,
    ) -> UrlDecision {
        if !matches!(parsed.scheme.as_str(), "http" | "https" | "ws" | "wss") {
            return UrlDecision::base(parsed, DecisionReason::UnsupportedScheme);
        }
        if parsed.host.is_empty() {
            return UrlDecision::base(parsed, DecisionReason::InvalidUrl);
        }
        if parsed.is_localhost() {
            return UrlDecision::base(parsed, DecisionReason::Localhost);
        }

        if let Some(list) = &self.phish {
            if let Some(found) = list.lookup(&parsed.host, url) {
                let mut decision = match found.verdict {
                    PhishVerdict::Safe => UrlDecision::base(parsed, DecisionReason::PhishAllowlist),
                    PhishVerdict::Suspicious => {
                        UrlDecision::base(parsed, DecisionReason::Suspicious)
                    }
                    PhishVerdict::Malicious => UrlDecision::base(parsed, DecisionReason::Phishing),
                };
                decision.category = Some(found.category);
                decision.listed = Some(found.listed);
                return decision;
            }
        }

        if parsed.is_ip() {
            let mut decision = UrlDecision::base(parsed, DecisionReason::IpLiteral);
            if self.block_ip_literals {
                decision.allowed = false;
                decision.blocked = true;
            }
            return decision;
        }

        if self.engine.is_whitelisted(&parsed.host) {
            return UrlDecision::base(parsed, DecisionReason::Whitelisted);
        }

        if let Some(rule) = self
            .engine
            .matching_rule_with_page(url, &parsed.host, page_host)
        {
            let mut decision = UrlDecision::base(parsed, DecisionReason::Adblock);
            decision.matched_rule = Some(rule.raw.clone());
            decision.rule_id = Some(rule.id);
            return decision;
        }

        UrlDecision::base(parsed, DecisionReason::Allowed)
    }
}

/// Normalise a host: lower-case, strip user-info/port/brackets and a trailing
/// dot. Accepts bare hosts as well as `scheme://host/path` input.
pub fn normalize_host(input: &str) -> String {
    let mut text = input.trim().to_ascii_lowercase();
    if let Some(pos) = text.find("://") {
        text = text[pos + 3..].to_string();
    }
    while let Some(rest) = text.strip_prefix("//") {
        text = rest.to_string();
    }
    let end = text
        .find(|ch| ch == '/' || ch == '?' || ch == '#' || ch == '\\')
        .unwrap_or(text.len());
    text.truncate(end);
    if let Some(pos) = text.rfind('@') {
        text = text[pos + 1..].to_string();
    }
    if text.starts_with('[') {
        if let Some(close) = text.find(']') {
            text = text[1..close].to_string();
        }
    } else if let Some((name, port)) = text.rsplit_once(':') {
        if !name.contains(':') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            text = name.to_string();
        }
    }
    text = text.trim_start_matches('.').to_string();
    text.trim_end_matches('.').to_string()
}

/// Parse just the host from a URL.
pub fn host_of(url: &str) -> Option<String> {
    ParsedUrl::parse(url)
        .ok()
        .map(|parsed| parsed.host)
        .filter(|host| !host.is_empty())
}

/// Classify a hostname as a domain, IPv4/IPv6 literal, localhost or empty.
pub fn host_kind(host: &str) -> HostKind {
    let host = normalize_host(host);
    if host.is_empty() {
        return HostKind::Empty;
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return HostKind::Localhost;
    }
    if Ipv4Addr::from_str(&host).is_ok() {
        return HostKind::Ipv4;
    }
    if Ipv6Addr::from_str(&host).is_ok() {
        return HostKind::Ipv6;
    }
    HostKind::Domain
}

/// Heuristic registrable domain without a Public Suffix List dependency.
///
/// * IP literals and localhost return `None`.
/// * `a.b.example.co.uk` → `example.co.uk`.
/// * `user.github.io` → `user.github.io` (private suffix).
/// * `www.example.com` → `example.com`.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = normalize_host(host);
    if host.is_empty()
        || matches!(
            host_kind(&host),
            HostKind::Ipv4 | HostKind::Ipv6 | HostKind::Localhost
        )
    {
        return None;
    }
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    if labels.len() <= 1 {
        return Some(host);
    }
    if labels.len() == 2 {
        return Some(host);
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTI_LABEL_SUFFIXES.contains(&last_two.as_str()) {
        return Some(format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ));
    }
    let tld = labels[labels.len() - 1];
    if tld.len() == 2 && SECOND_LEVEL_LABELS.contains(&labels[labels.len() - 2]) {
        return Some(format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ));
    }
    Some(last_two)
}

/// Whether an address is loopback/private/link-local.
pub fn is_private_host(host: &str) -> bool {
    let host = normalize_host(host);
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = Ipv4Addr::from_str(&host) {
        return ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_broadcast()
            || ip.is_unspecified();
    }
    if let Ok(ip) = Ipv6Addr::from_str(&host) {
        let segments = ip.segments();
        return ip.is_loopback()
            || ip.is_unspecified()
            || (segments[0] & 0xfe00) == 0xfc00
            || (segments[0] & 0xffc0) == 0xfe80;
    }
    false
}

fn valid_scheme(scheme: &str) -> bool {
    !scheme.is_empty()
        && scheme
            .chars()
            .next()
            .map(|ch| ch.is_ascii_alphabetic())
            .unwrap_or(false)
        && scheme
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
}

fn is_known_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "ws"
            | "wss"
            | "ftp"
            | "file"
            | "data"
            | "mailto"
            | "javascript"
            | "about"
            | "chrome"
            | "chrome-extension"
            | "edge"
            | "moz-extension"
            | "view-source"
    )
}

fn parse_authority(authority: &str) -> Result<(String, Option<u16>)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(|| {
            AscError::InvalidData(format!("unterminated IPv6 literal in {authority:?}"))
        })?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(port) = after.strip_prefix(':') {
            parse_port(port)
        } else {
            return Err(AscError::InvalidData(format!(
                "invalid authority after IPv6 literal: {authority:?}"
            )));
        };
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) {
            (host.to_string(), parse_port(port))
        } else if Ipv6Addr::from_str(authority).is_ok() {
            (authority.to_string(), None)
        } else if port.is_empty() || port.chars().all(|ch| ch.is_ascii_digit()) {
            (host.to_string(), None)
        } else {
            return Err(AscError::InvalidData(format!(
                "invalid URL authority: {authority:?}"
            )));
        }
    } else {
        (authority.to_string(), None)
    };

    let host = normalize_host(&host);
    if host.is_empty() || host.contains(' ') || host.contains('/') || host.contains('\\') {
        return Err(AscError::InvalidData(format!(
            "invalid URL host: {authority:?}"
        )));
    }
    Ok((host, port))
}

fn parse_port(port: &str) -> Option<u16> {
    if port.is_empty() {
        None
    } else {
        port.parse::<u16>().ok()
    }
}

fn split_query_fragment(after_path: &str) -> (Option<String>, Option<String>) {
    let mut rest = after_path;
    let mut fragment = None;
    if let Some(pos) = rest.find('#') {
        fragment = Some(rest[pos + 1..].to_string());
        rest = &rest[..pos];
    }
    let query = rest.strip_prefix('?').map(str::to_string);
    (query, fragment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adblock::AdblockEngine;
    use crate::phish::JsonPhishList;
    use std::fs;

    #[test]
    fn parses_absolute_urls_with_userinfo_and_port() {
        let parsed =
            ParsedUrl::parse("https://user:pass@Sub.Example.COM:8443/a/b?x=1&y=2#frag").unwrap();
        assert_eq!(parsed.scheme, "https");
        assert_eq!(parsed.host, "sub.example.com");
        assert_eq!(parsed.port, Some(8443));
        assert_eq!(parsed.path, "/a/b");
        assert_eq!(parsed.query.as_deref(), Some("x=1&y=2"));
        assert_eq!(parsed.fragment.as_deref(), Some("frag"));
        assert_eq!(parsed.request_target(), "/a/b?x=1&y=2");
        assert_eq!(parsed.origin(), "https://sub.example.com:8443");
    }

    #[test]
    fn parses_schemeless_scheme_relative_ipv6_and_localhost() {
        let bare = ParsedUrl::parse("example.com/ads?a=1").unwrap();
        assert_eq!(bare.scheme, "http");
        assert_eq!(bare.host, "example.com");
        assert_eq!(bare.path, "/ads");

        let relative = ParsedUrl::parse("//cdn.example.com/x").unwrap();
        assert_eq!(relative.scheme, "http");
        assert_eq!(relative.host, "cdn.example.com");

        let ipv6 = ParsedUrl::parse("[::1]:8080/x").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, Some(8080));
        assert_eq!(ipv6.host_kind(), HostKind::Ipv6);

        let local = ParsedUrl::parse("localhost:3000/x").unwrap();
        assert_eq!(local.host, "localhost");
        assert_eq!(local.port, Some(3000));
        assert_eq!(local.host_kind(), HostKind::Localhost);

        let data = ParsedUrl::parse("data:text/plain,hello").unwrap();
        assert_eq!(data.scheme, "data");
        assert!(data.host.is_empty());
        let file = ParsedUrl::parse("file:///tmp/x").unwrap();
        assert_eq!(file.scheme, "file");
        assert!(file.host.is_empty());
        assert_eq!(file.path, "/tmp/x");
    }

    #[test]
    fn registrable_domain_heuristics() {
        assert_eq!(
            registrable_domain("a.b.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_domain("www.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("user.github.io").as_deref(),
            Some("user.github.io")
        );
        assert_eq!(registrable_domain("192.168.1.1"), None);
        assert_eq!(registrable_domain("::1"), None);
        assert_eq!(registrable_domain("localhost"), None);
        assert_eq!(
            registrable_domain("shop.example.com.au").as_deref(),
            Some("example.com.au")
        );
    }

    fn classifier() -> UrlClassifier {
        let mut engine = AdblockEngine::new();
        engine.add_rule("||ads.test^");
        engine.add_whitelist_domain("safe.ads.test,1");
        let phish = JsonPhishList::from_json_str(
            r#"[
                {"host":"evil.test","verdict":"malicious","category":"phishing"},
                {"host":"bank.test","path":"/login","verdict":"suspicious"},
                {"host":"iobit.test","verdict":"safe"}
            ]"#,
        )
        .unwrap();
        UrlClassifier::with_engine(engine).with_phish_list(Box::new(phish))
    }

    #[test]
    fn classifier_applies_scheme_localhost_whitelist_adblock_and_phish() {
        let classifier = classifier();

        let js = classifier.classify("javascript:alert(1)");
        assert_eq!(js.reason, DecisionReason::UnsupportedScheme);
        assert!(js.allowed);

        let local = classifier.classify("http://localhost:8080/admin");
        assert_eq!(local.reason, DecisionReason::Localhost);
        assert!(local.allowed);

        let blocked = classifier.classify("https://ads.test/banner.js");
        assert!(blocked.blocked);
        assert_eq!(blocked.reason, DecisionReason::Adblock);
        assert!(blocked.matched_rule.is_some());

        let whitelisted = classifier.classify("https://cdn.safe.ads.test/banner.js");
        assert_eq!(whitelisted.reason, DecisionReason::Whitelisted);
        assert!(whitelisted.allowed);

        let phish = classifier.classify("https://www.evil.test/login");
        assert!(phish.blocked);
        assert_eq!(phish.reason, DecisionReason::Phishing);
        assert_eq!(phish.category, Some(PhishCategory::Phishing));

        let suspicious = classifier.classify("https://bank.test/login?next=1");
        assert_eq!(suspicious.reason, DecisionReason::Suspicious);

        let allowed = classifier.classify("https://iobit.test/");
        assert_eq!(allowed.reason, DecisionReason::PhishAllowlist);
        assert!(allowed.allowed);

        let ordinary = classifier.classify("https://www.example.com/");
        assert_eq!(ordinary.reason, DecisionReason::Allowed);
        assert!(ordinary.allowed);
    }

    #[test]
    fn classifier_handles_ip_literals_and_explicit_host_override() {
        let mut classifier = classifier();
        let ip = classifier.classify("http://192.168.1.10/x");
        assert_eq!(ip.reason, DecisionReason::IpLiteral);
        assert!(ip.allowed);
        classifier.set_block_ip_literals(true);
        assert!(classifier.classify("http://203.0.113.5/x").blocked);

        let decision = classifier.classify_with_host("https://example.com/ads.test", "ads.test");
        assert!(decision.blocked);
        assert_eq!(decision.host, "ads.test");
    }

    #[test]
    fn invalid_urls_are_allowed_but_marked() {
        assert_eq!(
            UrlClassifier::new().classify("not a url at all").reason,
            DecisionReason::InvalidUrl
        );
        assert_eq!(
            UrlClassifier::new().classify("").reason,
            DecisionReason::InvalidUrl
        );
    }

    #[test]
    fn classifier_loads_the_installation_layout() {
        let dir = tempfile::tempdir().unwrap();
        let adblock = dir.path().join("Adblock/db");
        let database = dir.path().join("Database");
        fs::create_dir_all(&adblock).unwrap();
        fs::create_dir_all(&database).unwrap();
        fs::write(adblock.join("easylist.txt"), "||ads.layout.test^\n").unwrap();
        fs::write(adblock.join("WhiteList.txt"), "trusted.layout.test,1\n").unwrap();
        fs::write(
            database.join("ASCSpecialUrl.db"),
            "safe.ads.layout.test,0\nbad.layout.test,1\n",
        )
        .unwrap();

        let classifier = UrlClassifier::from_installation(dir.path()).unwrap();
        assert!(classifier.has_phish_list());
        assert!(classifier.should_block("https://ads.layout.test/a"));
        assert_eq!(
            classifier.classify("https://trusted.layout.test/").reason,
            DecisionReason::Whitelisted
        );
        assert_eq!(
            classifier.classify("https://safe.ads.layout.test/").reason,
            DecisionReason::PhishAllowlist
        );
        assert_eq!(
            classifier.classify("https://bad.layout.test/").reason,
            DecisionReason::Phishing
        );
    }
}
