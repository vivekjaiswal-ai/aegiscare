//! EasyList / Adblock Plus filter parser and matcher.
//!
//! The shipped `Adblock/db` directory contains an EasyList snapshot
//! (`easylist.txt`, `ch_easylist.txt`), an exception list
//! (`exceptionrules.txt`) and the vendor whitelist (`WhiteList.txt`). The
//! parser understands the network-filter subset that matters for a browser
//! native host:
//!
//! * domain anchors `||example.com^`
//! * start/end anchors `|https://...`, `...swf|`
//! * wildcards `*`
//! * separator tokens `^`
//! * exceptions `@@...`
//! * options (`$script,third-party,domain=a.com|~b.a.com`) — unsupported
//!   options are ignored without discarding the filter
//! * regular-expression filters `/.../`
//! * comments (`!`, `#`) and cosmetic filters (`##`, `#@#`, …)
//!
//! Matching is case-insensitive unless the `match-case` option is present,
//! mirroring Adblock Plus. Filter length, wildcard count, regex program size
//! and total regex count are capped so a hostile list cannot exhaust memory or
//! CPU.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use asc_core::{AscError, Result};
use regex::{Regex, RegexBuilder};

use crate::url::normalize_host;

/// Stable identifier assigned to a loaded filter. Ids are never reused.
pub type RuleId = u64;

/// Maximum accepted length of a single filter line.
pub const MAX_FILTER_LENGTH: usize = 8 * 1024;
/// Maximum accepted length of the URL pattern inside a filter.
pub const MAX_PATTERN_LENGTH: usize = 4 * 1024;
/// Maximum compiled regex program size.
pub const MAX_REGEX_SIZE: usize = 1024 * 1024;
/// Maximum number of compiled regex/wildcard filters.
pub const MAX_REGEX_RULES: usize = 4096;
/// Maximum accepted filter file size.
pub const MAX_LIST_FILE_SIZE: u64 = 64 * 1024 * 1024;

/// Filter categories exposed for statistics and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    /// `||domain^` style host anchor.
    Domain,
    /// Plain substring or anchored literal.
    Substring,
    /// A pattern containing `*` or `^` that is compiled to a regex.
    Wildcard,
    /// An explicit `/regular expression/` filter.
    Regex,
}

impl RuleKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleKind::Domain => "domain",
            RuleKind::Substring => "substring",
            RuleKind::Wildcard => "wildcard",
            RuleKind::Regex => "regex",
        }
    }
}

/// `$domain=` restriction attached to a filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainConstraint {
    /// Domains on which the filter applies. Empty means "any domain".
    pub include: Vec<String>,
    /// Domains on which the filter must not apply.
    pub exclude: Vec<String>,
}

impl DomainConstraint {
    /// Parse the value of a `domain=` option. `~` marks exclusions and a
    /// leading `*`/`.` makes the entry match subdomains (which is already the
    /// default for ordinary domains).
    pub fn parse(value: &str) -> Self {
        let mut constraint = DomainConstraint::default();
        for raw in value.split('|') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let (exclude, domain) = match raw.strip_prefix('~') {
                Some(rest) => (true, rest),
                None => (false, raw),
            };
            let domain = normalize_domain_option(domain);
            if domain.is_empty() {
                continue;
            }
            if exclude {
                constraint.exclude.push(domain);
            } else {
                constraint.include.push(domain);
            }
        }
        constraint
    }

    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    /// Whether the filter may apply to `host`.
    pub fn matches(&self, host: &str) -> bool {
        if self.is_empty() {
            return true;
        }
        let host = normalize_host(host);
        if host.is_empty() {
            return self.include.is_empty();
        }
        if self.exclude.iter().any(|d| domain_option_matches(d, &host)) {
            return false;
        }
        if self.include.is_empty() {
            return true;
        }
        self.include.iter().any(|d| domain_option_matches(d, &host))
    }
}

/// A parsed filter. The compiled matcher is private; the remaining fields are
/// available for diagnostics and tests.
#[derive(Debug)]
pub struct AdblockRule {
    pub id: RuleId,
    /// Original filter text as loaded (without the trailing newline).
    pub raw: String,
    pub kind: RuleKind,
    pub exception: bool,
    /// Pattern portion, without `@@` and without `$options`.
    pub pattern: String,
    pub domains: Option<DomainConstraint>,
    pub match_case: bool,
    matcher: Matcher,
    /// Host key used for the domain index, when applicable.
    domain: Option<String>,
}

impl AdblockRule {
    pub fn is_exception(&self) -> bool {
        self.exception
    }

    /// Host key for a `||domain^` filter, if the filter was domain-indexed.
    pub fn domain_key(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    /// Match using `host` both as the request host and (best effort) as the
    /// page domain for `$domain=` options.
    pub fn matches(&self, url: &str, host: &str) -> bool {
        self.matches_with_page(url, host, None)
    }

    /// Match with an explicit page domain for `$domain=` options. The native
    /// host can supply the tab's domain through `check_url.page_host`.
    pub fn matches_with_page(&self, url: &str, host: &str, page_host: Option<&str>) -> bool {
        let host = normalize_host(host);
        if let Some(domains) = &self.domains {
            let page = page_host.unwrap_or(&host);
            if !domains.matches(page) {
                return false;
            }
        }
        let lower = url.to_ascii_lowercase();
        self.matcher.matches(self.match_case, url, &lower, &host)
    }
}

/// Aggregate parser statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdblockStats {
    pub files: usize,
    pub lines: usize,
    pub rules: usize,
    pub domain_rules: usize,
    pub substring_rules: usize,
    pub wildcard_rules: usize,
    pub regex_rules: usize,
    pub exception_rules: usize,
    pub whitelist_domains: usize,
    pub skipped: usize,
    pub too_complex: usize,
}

impl AdblockStats {
    pub fn total_rules(&self) -> usize {
        self.rules
    }

    pub fn total_filters(&self) -> usize {
        self.rules + self.whitelist_domains
    }
}

/// Adblock Plus filter engine backed by the shipped EasyList-derived lists.
#[derive(Debug, Default)]
pub struct AdblockEngine {
    rules: Vec<Option<AdblockRule>>,
    /// Domain-indexed blocking filters (`||example.com^`).
    domain_block: HashMap<String, Vec<usize>>,
    /// Non-domain blocking filters (substring, wildcard, regex).
    general_block: Vec<usize>,
    /// Domain-indexed exception filters.
    domain_exception: HashMap<String, Vec<usize>>,
    /// Non-domain exception filters.
    general_exception: Vec<usize>,
    whitelist: HashSet<String>,
    next_id: RuleId,
    /// Number of compiled wildcard/regex matchers, used to cap complexity.
    compiled_regexes: usize,
    stats: AdblockStats,
}

#[derive(Debug)]
enum Matcher {
    Domain {
        domain: String,
        tail: TailMatcher,
    },
    Literal {
        needle: String,
        anchor_start: bool,
        anchor_end: bool,
    },
    Regex(Regex),
    Never,
}

#[derive(Debug)]
enum TailMatcher {
    /// `||example.com` and `||example.com^` (the host boundary is implicit).
    Any,
    Literal {
        needle: String,
        anchor_end: bool,
    },
    Regex(Regex),
}

#[derive(Debug, Default)]
struct ParsedOptions {
    domains: Option<DomainConstraint>,
    match_case: bool,
    skip: bool,
}

impl AdblockEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load the four lists observed in `Surfing Protection/Adblock/db`.
    ///
    /// Missing individual list files are tolerated; a missing directory is an
    /// error. `WhiteList.txt` is interpreted as a vendor whitelist rather than
    /// as EasyList syntax.
    pub fn load(dir: &Path) -> Result<Self> {
        if !dir.is_dir() {
            return Err(AscError::NotFound(format!(
                "adblock list directory not found: {}",
                dir.display()
            )));
        }
        let mut engine = Self::new();
        for name in ["easylist.txt", "exceptionrules.txt", "ch_easylist.txt"] {
            let path = dir.join(name);
            if path.is_file() {
                engine.load_file(&path)?;
            }
        }
        let whitelist = dir.join("WhiteList.txt");
        if whitelist.is_file() {
            engine.load_whitelist_file(&whitelist)?;
        }

        // Additional `.txt` lists supplied by the caller (for example a test
        // fixture named `ads.txt`). The shipped EasyList files above are read
        // as-is and never rewritten or replaced.
        let mut extra: Vec<std::path::PathBuf> = fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| entry.path())
                    .filter(|path| path.is_file())
                    .filter(|path| {
                        path.extension()
                            .map(|ext| ext.eq_ignore_ascii_case("txt"))
                            .unwrap_or(false)
                    })
                    .filter(|path| {
                        !matches!(
                            path.file_name()
                                .map(|name| name.to_string_lossy().to_ascii_lowercase())
                                .as_deref(),
                            Some("easylist.txt")
                                | Some("exceptionrules.txt")
                                | Some("ch_easylist.txt")
                                | Some("whitelist.txt")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        extra.sort();
        for path in extra {
            engine.load_file(&path)?;
        }
        Ok(engine)
    }

    /// Parse one filter file. Returns the number of filters added.
    pub fn load_file(&mut self, path: &Path) -> Result<usize> {
        let text = read_list_text(path)?;
        let mut added = 0usize;
        for line in text.lines() {
            if self.add_rule(line).is_some() {
                added += 1;
            }
        }
        self.stats.files += 1;
        Ok(added)
    }

    /// Parse `WhiteList.txt` (`domain,1` lines). Returns the number of domains
    /// newly added.
    pub fn load_whitelist_file(&mut self, path: &Path) -> Result<usize> {
        let text = read_list_text(path)?;
        let mut added = 0usize;
        for line in text.lines() {
            self.stats.lines += 1;
            if self.add_whitelist_line(line) {
                added += 1;
            }
        }
        self.stats.files += 1;
        self.stats.whitelist_domains = self.whitelist.len();
        Ok(added)
    }

    /// Add a single filter. Returns `None` for comments, cosmetic filters and
    /// filters that cannot be represented safely.
    pub fn add_rule(&mut self, filter: &str) -> Option<RuleId> {
        let raw = filter.trim_matches('\u{feff}').trim();
        if raw.is_empty() {
            return None;
        }
        self.stats.lines += 1;
        if raw.starts_with('[') || raw.starts_with('!') || raw.starts_with('#') {
            return None;
        }
        if is_cosmetic_filter(raw) {
            self.stats.skipped += 1;
            return None;
        }
        if raw.len() > MAX_FILTER_LENGTH {
            self.stats.skipped += 1;
            self.stats.too_complex += 1;
            return None;
        }

        let (exception, body) = match raw.strip_prefix("@@") {
            Some(rest) => (true, rest),
            None => (false, raw),
        };

        // A leading `/` is an explicit regular expression only when it has a
        // closing slash (and optional `$options`). EasyList also contains
        // plain substring filters such as `/!advert_`, which must not be
        // discarded as malformed regexes.
        let (pattern_text, options_text, explicit_regex) = if body.starts_with('/') {
            match split_regex_filter(body) {
                Some((pattern, options)) => (pattern, options, true),
                None => {
                    let (pattern, options) = split_filter_options(body);
                    (pattern, options, false)
                }
            }
        } else {
            let (pattern, options) = split_filter_options(body);
            (pattern, options, false)
        };
        if pattern_text.is_empty() || pattern_text.len() > MAX_PATTERN_LENGTH {
            self.stats.skipped += 1;
            if pattern_text.len() > MAX_PATTERN_LENGTH {
                self.stats.too_complex += 1;
            }
            return None;
        }

        let options = match options_text {
            Some(text) => parse_options(text),
            None => ParsedOptions::default(),
        };
        if options.skip {
            self.stats.skipped += 1;
            return None;
        }

        let mut rule = AdblockRule {
            id: self.next_id,
            raw: raw.to_string(),
            kind: RuleKind::Substring,
            exception,
            pattern: pattern_text.to_string(),
            domains: options.domains,
            match_case: options.match_case,
            matcher: Matcher::Never,
            domain: None,
        };

        let built = if explicit_regex {
            let Some(regex) = self.compile_regex(pattern_text, rule.match_case, false) else {
                return None;
            };
            Some((RuleKind::Regex, Matcher::Regex(regex), None))
        } else if let Some(rest) = pattern_text.strip_prefix("||") {
            self.build_domain_rule(rest, &rule)
        } else {
            self.build_general_rule(pattern_text, &rule)
        };
        let Some((kind, matcher, domain)) = built else {
            self.stats.skipped += 1;
            return None;
        };
        rule.kind = kind;
        rule.matcher = matcher;
        rule.domain = domain;

        let id = rule.id;
        let index = self.rules.len();
        let exception = rule.exception;
        let kind = rule.kind;
        let domain = rule.domain.clone();
        self.rules.push(Some(rule));
        self.next_id = self.next_id.wrapping_add(1);

        if exception {
            self.stats.exception_rules += 1;
            if let Some(domain) = domain {
                self.domain_exception.entry(domain).or_default().push(index);
            } else {
                self.general_exception.push(index);
            }
        } else if let Some(domain) = domain {
            self.domain_block.entry(domain).or_default().push(index);
        } else {
            self.general_block.push(index);
        }

        self.stats.rules += 1;
        match kind {
            RuleKind::Domain => self.stats.domain_rules += 1,
            RuleKind::Substring => self.stats.substring_rules += 1,
            RuleKind::Wildcard => self.stats.wildcard_rules += 1,
            RuleKind::Regex => self.stats.regex_rules += 1,
        }
        Some(id)
    }

    /// Remove a filter by id. Domain and general indexes are updated; the
    /// remaining filters keep their ids.
    pub fn remove_rule(&mut self, id: RuleId) -> bool {
        let Some(index) = self
            .rules
            .iter()
            .position(|r| r.as_ref().map(|r| r.id) == Some(id))
        else {
            return false;
        };
        self.rules[index] = None;
        for list in self.domain_block.values_mut() {
            list.retain(|&i| i != index);
        }
        self.domain_block.retain(|_, list| !list.is_empty());
        for list in self.domain_exception.values_mut() {
            list.retain(|&i| i != index);
        }
        self.domain_exception.retain(|_, list| !list.is_empty());
        self.general_block.retain(|&i| i != index);
        self.general_exception.retain(|&i| i != index);
        self.refresh_stats();
        true
    }

    /// Decide whether `url` (with the already-parsed `host`) should be blocked.
    pub fn should_block(&self, url: &str, host: &str) -> bool {
        self.matching_rule(url, host).is_some()
    }

    /// Like [`should_block`](Self::should_block) but with the originating
    /// page/tab domain available for `$domain=` options. This is how a browser
    /// extension evaluates a subresource request.
    pub fn should_block_with_page(&self, url: &str, host: &str, page_host: &str) -> bool {
        self.matching_rule_with_page(url, host, Some(page_host))
            .is_some()
    }

    /// Return the first blocking filter that matched, or `None`.
    ///
    /// Exceptions are evaluated only after a block candidate exists, which is
    /// both cheaper and semantically correct for Adblock Plus: an exception
    /// cannot "block" anything by itself.
    pub fn matching_rule<'a>(&'a self, url: &str, host: &str) -> Option<&'a AdblockRule> {
        self.matching_rule_with_page(url, host, None)
    }

    /// Return the first blocking filter, evaluating `$domain=` options against
    /// `page_host`.
    pub fn matching_rule_with_page<'a>(
        &'a self,
        url: &str,
        host: &str,
        page_host: Option<&str>,
    ) -> Option<&'a AdblockRule> {
        let url = url.trim();
        if url.is_empty() {
            return None;
        }
        let provided_host = normalize_host(host);
        let url_host = crate::url::host_of(url)
            .map(|host| normalize_host(&host))
            .filter(|host| !host.is_empty());
        let match_host = url_host.clone().unwrap_or_else(|| provided_host.clone());
        if match_host.is_empty() {
            return None;
        }
        // A caller may pass the tab/page host instead of the request host;
        // when it differs from the URL's authority, use it for `$domain=`.
        let explicit_page = page_host
            .map(normalize_host)
            .filter(|host| !host.is_empty());
        let page = explicit_page.or_else(|| {
            if !provided_host.is_empty() && provided_host != match_host {
                Some(provided_host.clone())
            } else {
                None
            }
        });
        if self.is_whitelisted(&match_host) {
            return None;
        }
        let lower = url.to_ascii_lowercase();
        let page = page.as_deref();

        let mut found = self.match_domain(&self.domain_block, &match_host, url, &lower, page);
        if found.is_none() {
            found = self.match_indices(&self.general_block, &match_host, url, &lower, page);
        }
        let found = found?;

        if self
            .match_domain(&self.domain_exception, &match_host, url, &lower, page)
            .is_some()
            || self
                .match_indices(&self.general_exception, &match_host, url, &lower, page)
                .is_some()
        {
            return None;
        }
        Some(found)
    }

    /// Whether the host is covered by `WhiteList.txt`.
    pub fn is_whitelisted(&self, host: &str) -> bool {
        let host = normalize_host(host);
        if host.is_empty() {
            return false;
        }
        if self.whitelist.contains(&host) {
            return true;
        }
        let mut node = host.as_str();
        while let Some(pos) = node.find('.') {
            node = &node[pos + 1..];
            if self.whitelist.contains(node) {
                return true;
            }
        }
        false
    }

    /// Add a whitelist entry (accepts `example.com` or `example.com,1`).
    pub fn add_whitelist_domain(&mut self, line: &str) -> bool {
        self.add_whitelist_line(line)
    }

    pub fn remove_whitelist_domain(&mut self, domain: &str) -> bool {
        let domain = normalize_host(domain);
        let removed = self.whitelist.remove(&domain);
        if removed {
            self.stats.whitelist_domains = self.whitelist.len();
        }
        removed
    }

    pub fn stats(&self) -> AdblockStats {
        self.stats.clone()
    }

    pub fn rule(&self, id: RuleId) -> Option<&AdblockRule> {
        self.rules.iter().flatten().find(|rule| rule.id == id)
    }

    pub fn rules(&self) -> impl Iterator<Item = &AdblockRule> {
        self.rules.iter().flatten()
    }

    pub fn len(&self) -> usize {
        self.rules.iter().flatten().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0 && self.whitelist.is_empty()
    }

    fn add_whitelist_line(&mut self, line: &str) -> bool {
        let line = line.trim_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            return false;
        }
        let mut fields = line.split(',');
        let host = fields.next().unwrap_or("").trim();
        let enabled = fields
            .next()
            .map(|v| v.trim() != "0" && !v.trim().eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        if !enabled {
            return false;
        }
        let host = normalize_host(host);
        if host.is_empty() {
            return false;
        }
        self.whitelist.insert(host)
    }

    fn refresh_stats(&mut self) {
        let mut stats = AdblockStats {
            files: self.stats.files,
            lines: self.stats.lines,
            skipped: self.stats.skipped,
            too_complex: self.stats.too_complex,
            ..AdblockStats::default()
        };
        let mut compiled = 0usize;
        for rule in self.rules.iter().flatten() {
            stats.rules += 1;
            if rule.exception {
                stats.exception_rules += 1;
            }
            match rule.kind {
                RuleKind::Domain => stats.domain_rules += 1,
                RuleKind::Substring => stats.substring_rules += 1,
                RuleKind::Wildcard => {
                    stats.wildcard_rules += 1;
                    compiled += 1;
                }
                RuleKind::Regex => {
                    stats.regex_rules += 1;
                    compiled += 1;
                }
            }
        }
        stats.whitelist_domains = self.whitelist.len();
        self.stats = stats;
        self.compiled_regexes = compiled;
    }

    fn match_domain<'a>(
        &'a self,
        index: &HashMap<String, Vec<usize>>,
        host: &str,
        url: &str,
        url_lower: &str,
        page_host: Option<&str>,
    ) -> Option<&'a AdblockRule> {
        if host.is_empty() {
            return None;
        }
        let mut node = host;
        loop {
            if let Some(ids) = index.get(node) {
                for &id in ids {
                    if let Some(rule) = self.rules.get(id).and_then(Option::as_ref) {
                        if rule.matches_with_page(url, host, page_host) {
                            return Some(rule);
                        }
                    }
                }
            }
            match node.find('.') {
                Some(pos) => node = &node[pos + 1..],
                None => break,
            }
        }
        let _ = url_lower;
        None
    }

    fn match_indices<'a>(
        &'a self,
        indices: &[usize],
        host: &str,
        url: &str,
        _url_lower: &str,
        page_host: Option<&str>,
    ) -> Option<&'a AdblockRule> {
        for &id in indices {
            if let Some(rule) = self.rules.get(id).and_then(Option::as_ref) {
                if rule.matches_with_page(url, host, page_host) {
                    return Some(rule);
                }
            }
        }
        None
    }

    fn build_domain_rule(
        &mut self,
        rest: &str,
        rule: &AdblockRule,
    ) -> Option<(RuleKind, Matcher, Option<String>)> {
        let body = rest.trim();
        if body.is_empty() {
            return None;
        }
        // Find the end of the authority part. `*` is kept inside the host
        // portion so wildcard hosts can be compiled as full-URL regexes.
        let host_end = body
            .find(|c| matches!(c, '/' | '^' | '?' | '#' | '|' | ':'))
            .unwrap_or(body.len());
        let host_part = &body[..host_end];
        let tail = &body[host_end..];
        if host_part.is_empty() {
            return None;
        }

        let wildcard_host = host_part.contains('*');
        let bare_label = !host_part.contains('.') && !host_part.eq_ignore_ascii_case("localhost");
        if wildcard_host || bare_label {
            let mut pattern = String::from(r"^(?:[a-z][a-z0-9+.\-]*:)?//(?:[^/?#@]*@)?");
            pattern.push_str(&glob_to_regex(host_part, false, false));
            if tail.is_empty() {
                pattern.push_str(r"(?::\d+)?(?:[/?#]|$)");
            } else {
                let (tail_body, anchor_end) = strip_trailing_anchor(tail);
                pattern.push_str(&glob_to_regex(tail_body, false, anchor_end));
            }
            let regex = self.compile_regex(&pattern, rule.match_case, true)?;
            return Some((RuleKind::Wildcard, Matcher::Regex(regex), None));
        }

        let domain = normalize_host(host_part);
        if domain.is_empty() {
            return None;
        }

        let tail_matcher = if tail.is_empty() || tail == "^" {
            TailMatcher::Any
        } else {
            let (tail_body, anchor_end) = strip_trailing_anchor(tail);
            if tail_body.is_empty() {
                TailMatcher::Literal {
                    needle: String::new(),
                    anchor_end,
                }
            } else if tail_body.contains('*') || tail_body.contains('^') || tail_body.contains('\\')
            {
                let regex = self.compile_regex(
                    &glob_to_regex(tail_body, true, anchor_end),
                    rule.match_case,
                    true,
                )?;
                TailMatcher::Regex(regex)
            } else {
                TailMatcher::Literal {
                    needle: if rule.match_case {
                        tail_body.to_string()
                    } else {
                        tail_body.to_ascii_lowercase()
                    },
                    anchor_end,
                }
            }
        };
        Some((
            RuleKind::Domain,
            Matcher::Domain {
                domain: domain.clone(),
                tail: tail_matcher,
            },
            Some(domain),
        ))
    }

    fn build_general_rule(
        &mut self,
        pattern: &str,
        rule: &AdblockRule,
    ) -> Option<(RuleKind, Matcher, Option<String>)> {
        let mut body = pattern;
        let anchor_start = body.starts_with('|');
        if anchor_start {
            body = &body[1..];
        }
        let (body, anchor_end) = strip_trailing_anchor(body);
        if body.is_empty() {
            return None;
        }
        if !body.contains('*') && !body.contains('^') && !body.contains('\\') {
            let needle = if rule.match_case {
                body.to_string()
            } else {
                body.to_ascii_lowercase()
            };
            return Some((
                RuleKind::Substring,
                Matcher::Literal {
                    needle,
                    anchor_start,
                    anchor_end,
                },
                None,
            ));
        }
        let regex = self.compile_regex(
            &glob_to_regex(body, anchor_start, anchor_end),
            rule.match_case,
            true,
        )?;
        Some((RuleKind::Wildcard, Matcher::Regex(regex), None))
    }

    fn compile_regex(&mut self, pattern: &str, match_case: bool, wildcard: bool) -> Option<Regex> {
        if pattern.len() > MAX_PATTERN_LENGTH {
            self.stats.skipped += 1;
            self.stats.too_complex += 1;
            return None;
        }
        if self.compiled_regexes >= MAX_REGEX_RULES {
            self.stats.skipped += 1;
            self.stats.too_complex += 1;
            return None;
        }
        let compiled = RegexBuilder::new(pattern)
            .case_insensitive(!match_case)
            .size_limit(MAX_REGEX_SIZE)
            .dfa_size_limit(MAX_REGEX_SIZE)
            .build();
        match compiled {
            Ok(regex) => {
                self.compiled_regexes += 1;
                Some(regex)
            }
            Err(_) => {
                self.stats.skipped += 1;
                if wildcard {
                    self.stats.too_complex += 1;
                }
                None
            }
        }
    }
}

impl Matcher {
    fn matches(&self, match_case: bool, url: &str, url_lower: &str, host: &str) -> bool {
        match self {
            Matcher::Never => false,
            Matcher::Regex(regex) => regex.is_match(url),
            Matcher::Literal {
                needle,
                anchor_start,
                anchor_end,
            } => {
                let haystack = if match_case { url } else { url_lower };
                if *anchor_start && *anchor_end {
                    haystack == needle
                } else if *anchor_start {
                    haystack.starts_with(needle)
                } else if *anchor_end {
                    haystack.ends_with(needle)
                } else {
                    haystack.contains(needle)
                }
            }
            Matcher::Domain { domain, tail } => {
                if !host_matches_domain(host, domain) {
                    return false;
                }
                let Some(rest) = url_after_host(url, host) else {
                    return false;
                };
                match tail {
                    TailMatcher::Any => true,
                    TailMatcher::Literal { needle, anchor_end } => {
                        let rest = if match_case {
                            rest.to_string()
                        } else {
                            rest.to_ascii_lowercase()
                        };
                        if needle.is_empty() {
                            if *anchor_end {
                                rest.is_empty()
                            } else {
                                true
                            }
                        } else if *anchor_end {
                            rest.ends_with(needle)
                        } else {
                            rest.starts_with(needle)
                        }
                    }
                    TailMatcher::Regex(regex) => regex.is_match(rest),
                }
            }
        }
    }
}

fn read_list_text(path: &Path) -> Result<String> {
    let metadata = fs::metadata(path).map_err(|e| AscError::io(path, e))?;
    if metadata.len() > MAX_LIST_FILE_SIZE {
        return Err(AscError::InvalidData(format!(
            "filter list {} is too large ({} bytes)",
            path.display(),
            metadata.len()
        )));
    }
    let raw = fs::read(path).map_err(|e| AscError::io(path, e))?;
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    Ok(String::from_utf8_lossy(raw).into_owned())
}

fn is_cosmetic_filter(raw: &str) -> bool {
    raw.contains("##")
        || raw.contains("#@#")
        || raw.contains("#?#")
        || raw.contains("#$#")
        || raw.contains("#%#")
        || raw.contains("#^#")
}

fn split_filter_options(filter: &str) -> (&str, Option<&str>) {
    let bytes = filter.as_bytes();
    let mut escaped = false;
    let mut option_at = None;
    for (i, &byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' => escaped = true,
            b'$' => option_at = Some(i),
            _ => {}
        }
    }
    match option_at {
        Some(i) if i > 0 => (&filter[..i], Some(&filter[i + 1..])),
        _ => (filter, None),
    }
}

fn split_regex_filter(filter: &str) -> Option<(&str, Option<&str>)> {
    if !filter.starts_with('/') {
        return None;
    }
    let bytes = filter.as_bytes();
    let mut escaped = false;
    let mut end = None;
    for (i, &byte) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' => escaped = true,
            b'/' => end = Some(i),
            _ => {}
        }
    }
    let end = end?;
    let after = &filter[end + 1..];
    if after.is_empty() {
        Some((&filter[1..end], None))
    } else {
        after
            .strip_prefix('$')
            .map(|options| (&filter[1..end], Some(options)))
    }
}

fn parse_options(text: &str) -> ParsedOptions {
    let mut parsed = ParsedOptions::default();
    let mut cosmetic_only = true;
    for token in text.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let (negated, body) = match token.strip_prefix('~') {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        let lower = body.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("domain=") {
            // Preserve the original case of the value (domains are normalised
            // by DomainConstraint::parse). The lowercase prefix has the same
            // byte length as the original ASCII `domain=`.
            let value = &body[body.len() - value.len()..];
            let constraint = DomainConstraint::parse(value);
            if !constraint.is_empty() {
                parsed.domains = Some(constraint);
            }
            cosmetic_only = false;
            continue;
        }
        match lower.as_str() {
            "match-case" => {
                parsed.match_case = !negated;
                cosmetic_only = false;
            }
            "elemhide" | "generichide" | "specifichide" | "genericblock" | "csp" => {}
            "badfilter" => parsed.skip = true,
            _ => cosmetic_only = false,
        }
    }
    if cosmetic_only {
        // Rules whose only options are cosmetic do not affect network
        // requests; applying them to URLs would over-block.
        parsed.skip = true;
    }
    parsed
}

fn normalize_domain_option(domain: &str) -> String {
    let domain = domain
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.');
    normalize_host(domain)
}

fn domain_option_matches(pattern: &str, host: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let pattern = pattern.trim_start_matches("*.").trim_start_matches('.');
    if pattern.is_empty() {
        return false;
    }
    host == pattern
        || (host.len() > pattern.len()
            && host.ends_with(pattern)
            && host.as_bytes()[host.len() - pattern.len() - 1] == b'.')
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    host.len() > domain.len()
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// Return the URL text after the host (port/path/query/fragment), preserving
/// the case of the original string.
fn url_after_host<'a>(url: &'a str, host: &str) -> Option<&'a str> {
    let lower = url.to_ascii_lowercase();
    let authority_start = lower.find("://").map(|i| i + 3).unwrap_or(0);
    let rest = &url[authority_start..];
    let authority_end = rest
        .find(|c| matches!(c, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let userinfo = authority.rfind('@').map(|i| i + 1).unwrap_or(0);
    let host_part = &authority[userinfo..];
    if host_part.len() < host.len() {
        return None;
    }
    let candidate = host_part.get(..host.len())?;
    if !candidate.eq_ignore_ascii_case(host) {
        return None;
    }
    let after = &host_part[host.len()..];
    if !after.is_empty() && !after.starts_with(':') && !after.starts_with('/') {
        return None;
    }
    let offset = authority_start + userinfo + host.len();
    url.get(offset..)
}

fn strip_trailing_anchor(pattern: &str) -> (&str, bool) {
    // A trailing unescaped `|` anchors the filter at the end of the URL.
    if pattern.ends_with('|') {
        let bytes = pattern.as_bytes();
        let mut backslashes = 0usize;
        let mut i = bytes.len().saturating_sub(1);
        while i > 0 && bytes[i - 1] == b'\\' {
            backslashes += 1;
            i -= 1;
        }
        if backslashes % 2 == 0 {
            return (&pattern[..pattern.len() - 1], true);
        }
    }
    (pattern, false)
}

/// Convert an Adblock Plus wildcard pattern to a Rust regex source string.
fn glob_to_regex(pattern: &str, anchor_start: bool, anchor_end: bool) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    if anchor_start {
        out.push('^');
    }
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' => out.push_str(".*"),
            '^' => out.push_str(r"(?:[^A-Za-z0-9_\-.%]|$)"),
            '\\' => {
                if let Some(next) = chars.next() {
                    out.push_str(&regex::escape(&next.to_string()));
                }
            }
            _ => out.push_str(&regex::escape(&ch.to_string())),
        }
    }
    if anchor_end {
        out.push('$');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn sample_engine() -> AdblockEngine {
        let mut engine = AdblockEngine::new();
        let filters = [
            "! comment",
            "[Adblock Plus 2.0]",
            "||ads.example.com^",
            "||example.com/track/",
            "||tracker.test^$script,domain=site.test",
            "||restricted.test^$domain=site.test|~safe.site.test",
            "||wild.test/ad/*/banner",
            "|https://cdn.test/prefix",
            "swf|",
            "&ad_slot=",
            "/banner[0-9]+\\.gif/",
            "example",
            "@@||example.com^$domain=good.test",
            "##.ad-banner",
            "||case.test^$match-case",
            "||badfilter.test^$badfilter",
        ];
        for filter in filters {
            engine.add_rule(filter);
        }
        engine.add_whitelist_domain("trusted.test,1");
        engine
    }

    #[test]
    fn domain_anchor_matches_host_and_subdomains_only() {
        let engine = sample_engine();
        assert!(engine.should_block("https://ads.example.com/banner.js", "ads.example.com"));
        assert!(engine.should_block(
            "https://cdn.ads.example.com/banner.js",
            "cdn.ads.example.com"
        ));
        assert!(!engine.should_block("https://notads.test/", "notads.test"));
        assert!(engine.should_block("https://example.com/track/pixel.gif", "example.com"));
    }

    #[test]
    fn exceptions_override_matching_blocks() {
        let engine = sample_engine();
        // "example" is a plain substring block, but the @@ exception applies
        // only on good.test.
        assert!(engine.should_block("https://example.net/x", "example.net"));
        assert!(engine.should_block("https://example.com/x", "example.com"));
        assert!(!engine.should_block("https://example.com/x", "good.test"));
        assert!(!engine.should_block_with_page(
            "https://example.com/x",
            "example.com",
            "good.test"
        ));
        assert!(engine.should_block("https://example.org/ad", "example.org"));
    }

    #[test]
    fn wildcard_and_anchors_match() {
        let engine = sample_engine();
        assert!(engine.should_block("https://wild.test/ad/123/banner.js", "wild.test"));
        assert!(!engine.should_block("https://wild.test/ad/123/other.js", "wild.test"));
        assert!(engine.should_block("https://cdn.test/prefix/app.js", "cdn.test"));
        assert!(!engine.should_block("https://cdn.test/other", "cdn.test"));
        assert!(engine.should_block("https://files.test/movie.swf", "files.test"));
        assert!(!engine.should_block("https://files.test/movie.swf?x=1", "files.test"));
    }

    #[test]
    fn options_domain_and_match_case_are_honoured() {
        let engine = sample_engine();
        assert!(engine.should_block_with_page(
            "https://tracker.test/a.js",
            "tracker.test",
            "site.test"
        ));
        assert!(engine.should_block("https://tracker.test/a.js", "site.test"));
        assert!(!engine.should_block_with_page(
            "https://tracker.test/a.js",
            "tracker.test",
            "other.test"
        ));
        assert!(engine.should_block_with_page(
            "https://restricted.test/x",
            "restricted.test",
            "site.test"
        ));
        assert!(!engine.should_block_with_page(
            "https://restricted.test/x",
            "restricted.test",
            "safe.site.test"
        ));
        // $badfilter is skipped, not applied.
        assert!(!engine.should_block("https://badfilter.test/x", "badfilter.test"));
        let case_rule = engine
            .rules()
            .find(|r| r.pattern.contains("case.test"))
            .expect("case rule loaded");
        assert!(case_rule.match_case);
    }

    #[test]
    fn regex_and_substring_filters_work() {
        let engine = sample_engine();
        assert!(engine.should_block("https://img.test/banner42.gif", "img.test"));
        assert!(!engine.should_block("https://img.test/banner.gif", "img.test"));
        assert!(engine.should_block("https://shop.test/?x=1&ad_slot=top", "shop.test"));
    }

    #[test]
    fn whitelist_blocks_nothing_for_listed_hosts() {
        let engine = sample_engine();
        assert!(engine.is_whitelisted("trusted.test"));
        assert!(engine.is_whitelisted("cdn.trusted.test"));
        assert!(!engine.should_block(
            "https://cdn.trusted.test/example/tracker",
            "cdn.trusted.test"
        ));
    }

    #[test]
    fn comments_and_cosmetic_filters_are_ignored() {
        let engine = sample_engine();
        assert!(!engine.rules().any(|r| r.raw == "##.ad-banner"));
        assert!(engine.stats().skipped >= 1);
        assert!(engine.stats().exception_rules >= 1);
    }

    #[test]
    fn add_and_remove_rule_keep_stats_consistent() {
        let mut engine = AdblockEngine::new();
        let id = engine
            .add_rule("||remove-me.test^")
            .expect("domain rule parsed");
        assert!(engine.should_block("https://remove-me.test/a", "remove-me.test"));
        assert_eq!(engine.stats().domain_rules, 1);
        assert!(engine.remove_rule(id));
        assert!(!engine.should_block("https://remove-me.test/a", "remove-me.test"));
        assert_eq!(engine.stats().domain_rules, 0);
        assert!(!engine.remove_rule(id));
    }

    #[test]
    fn load_reads_the_four_shipped_list_names() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("easylist.txt"),
            "! header\n||ads.load.test^\n&adslot=\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("exceptionrules.txt"),
            "[Adblock Plus 2.0]\n@@||ads.load.test^\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("ch_easylist.txt"),
            "! cosmetic only\n###ad-box\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("WhiteList.txt"),
            "\u{feff}allowed.load.test,1\n",
        )
        .unwrap();
        let engine = AdblockEngine::load(dir.path()).unwrap();
        assert_eq!(engine.stats().files, 4);
        assert_eq!(engine.stats().whitelist_domains, 1);
        assert!(engine.is_whitelisted("allowed.load.test"));
        assert!(!engine.should_block("https://ads.load.test/x", "ads.load.test"));
        assert!(engine.should_block("https://other.test/?x=1&adslot=1", "other.test"));
    }

    #[test]
    fn relative_pattern_does_not_match_a_different_host_tail() {
        let mut engine = AdblockEngine::new();
        engine.add_rule("||example.com/ads");
        assert!(engine.should_block("http://example.com/ads/x", "example.com"));
        assert!(!engine.should_block("http://example.com/blog/ads", "example.com"));
        assert!(!engine.should_block("http://notexample.com/ads", "notexample.com"));
    }

    #[test]
    fn easylist_fixture_parses_anchors_wildcards_exceptions_and_options() {
        let mut engine = AdblockEngine::new();
        let added = engine.load_file(&fixture_path()).unwrap();
        assert!(added >= 10, "fixture rules added: {added}");
        let stats = engine.stats();
        assert_eq!(stats.files, 1);
        assert!(stats.domain_rules >= 8, "stats: {stats:?}");
        assert!(stats.wildcard_rules >= 2, "stats: {stats:?}");
        assert!(stats.exception_rules >= 3, "stats: {stats:?}");
        assert!(stats.regex_rules >= 1, "stats: {stats:?}");

        // Domain anchor: host itself and subdomains, not a look-alike.
        assert!(engine.should_block(
            "https://adserver.example.invalid/banner.js",
            "adserver.example.invalid"
        ));
        assert!(engine.should_block(
            "https://sub.adserver.example.invalid/banner.js",
            "sub.adserver.example.invalid"
        ));
        assert!(!engine.should_block(
            "https://notadserver.example.invalid/banner.js",
            "notadserver.example.invalid"
        ));

        // Start anchor is scheme-sensitive.
        assert!(engine.should_block("http://banner.example.invalid/x", "banner.example.invalid"));
        assert!(!engine.should_block("https://banner.example.invalid/x", "banner.example.invalid"));

        // Wildcards and end anchors.
        let banner = engine
            .rules()
            .find(|rule| rule.raw == "/promo/banner_*.gif|")
            .expect("wildcard end-anchor rule");
        assert!(banner.matches(
            "https://img.example.invalid/promo/banner_hero.gif",
            "img.example.invalid"
        ));
        assert!(!banner.matches(
            "https://img.example.invalid/promo/banner_hero.gif?x=1",
            "img.example.invalid"
        ));
        assert!(engine.should_block(
            "https://ads.example.invalid/pixel.gif",
            "ads.example.invalid"
        ));
        assert!(!engine.should_block(
            "https://ads.example.invalid/banner.gif",
            "ads.example.invalid"
        ));
        assert!(engine.should_block(
            "https://shop.example.invalid/?x=1&ad_slot=top&y=2",
            "shop.example.invalid"
        ));
        assert!(!engine.should_block(
            "https://shop.example.invalid/?x=1&ad_slot=top",
            "shop.example.invalid"
        ));

        // Regex rule from the fixture.
        assert!(engine.should_block(
            "https://metrics.example.invalid/v12/beacon",
            "metrics.example.invalid"
        ));
        assert!(!engine.should_block(
            "https://metrics.example.invalid/v12/beacon?x=1",
            "metrics.example.invalid"
        ));
    }

    #[test]
    fn fixture_exceptions_take_precedence_over_matching_blocks() {
        let mut engine = AdblockEngine::new();
        engine.load_file(&fixture_path()).unwrap();

        // @@||ads.example.invalid/allowed/* covers the blocking domain rule.
        assert!(engine.should_block(
            "https://ads.example.invalid/pixel.gif",
            "ads.example.invalid"
        ));
        assert!(!engine.should_block(
            "https://ads.example.invalid/allowed/pixel.gif",
            "ads.example.invalid"
        ));

        // @@/banner_*.gif|$image takes precedence over the wildcard block.
        let banner = engine
            .rules()
            .find(|rule| rule.raw == "/promo/banner_*.gif|")
            .expect("wildcard rule");
        assert!(banner.matches(
            "https://img.example.invalid/promo/banner_hero.gif",
            "img.example.invalid"
        ));
        assert!(!engine.should_block(
            "https://img.example.invalid/promo/banner_hero.gif",
            "img.example.invalid"
        ));
    }

    #[test]
    fn fixture_domain_options_scope_rules_to_the_page_domain() {
        let mut engine = AdblockEngine::new();
        engine.load_file(&fixture_path()).unwrap();

        assert!(engine.should_block_with_page(
            "https://news.example.invalid/article",
            "news.example.invalid",
            "news.example.invalid"
        ));
        assert!(!engine.should_block_with_page(
            "https://news.example.invalid/article",
            "news.example.invalid",
            "other.example.invalid"
        ));
        assert!(engine.should_block_with_page(
            "https://safe.example.invalid/x",
            "safe.example.invalid",
            "news.example.invalid"
        ));
        assert!(!engine.should_block_with_page(
            "https://safe.example.invalid/x",
            "safe.example.invalid",
            "shop.example.invalid"
        ));

        // The CDN exception only applies on partner.example.invalid.
        assert!(engine.should_block_with_page(
            "https://cdn.example.invalid/app.js",
            "cdn.example.invalid",
            "other.example.invalid"
        ));
        assert!(!engine.should_block_with_page(
            "https://cdn.example.invalid/app.js",
            "cdn.example.invalid",
            "partner.example.invalid"
        ));
    }

    #[test]
    fn fixture_unknown_options_do_not_discard_the_filter() {
        let mut engine = AdblockEngine::new();
        engine.load_file(&fixture_path()).unwrap();
        assert!(engine.should_block("https://strict.example.invalid/x", "strict.example.invalid"));
        let strict = engine
            .rules()
            .find(|rule| rule.pattern.contains("strict.example.invalid"))
            .expect("match-case/important filter");
        assert!(strict.match_case);
    }

    fn fixture_path() -> std::path::PathBuf {
        let repository = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources")
            .join("rules")
            .join("easylist_fixture.txt");
        if repository.is_file() {
            return repository;
        }
        // The deterministic fixture also lives in the crate so `cargo test`
        // remains hermetic when the rule-pack directory is staged elsewhere.
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("easylist_fixture.txt")
    }
}
