//! Browser extension permission scanner and `ModuleId::PluginClean` module.
//!
//! Inspects installed Chromium-family extensions
//! (`<profile>/Extensions/<id>/<version>/manifest.json`) and Firefox add-ons
//! (`<profile>/extensions.json`) against the 12 `browser_extension_red_flags`
//! heuristics in `resources/rules/malware_heuristics.json`, emitting
//! risk-scored [`ProblemItem`] findings for `ModuleId::PluginClean`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};
use asc_core::{AppPaths, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::browser::{BrowserKind, BrowserProfile};
use crate::profiles::BrowserProfileDetector;
use crate::rules::{parse_risk, rules_dir};
use crate::scanner::{PrivacyOptions, PrivacyScanner};
use crate::util;

pub const MALWARE_HEURISTICS_FILE: &str = "malware_heuristics.json";

/// One declarative browser-extension red-flag heuristic from
/// `resources/rules/malware_heuristics.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExtensionRedFlagRule {
    pub id: String,
    pub title: String,
    pub risk: String,
    pub all_permissions: Vec<String>,
    pub any_permissions: Vec<String>,
    pub all_host_permissions: Vec<String>,
    pub any_host_permissions: Vec<String>,
    pub manifest_path: Option<String>,
    pub contains_any: Vec<String>,
    pub absent: bool,
    pub description: String,
}

impl ExtensionRedFlagRule {
    pub fn parsed_risk(&self) -> Risk {
        parse_risk(&self.risk).unwrap_or(Risk::Medium)
    }

    pub fn matches(
        &self,
        manifest: &Value,
        permissions: &[String],
        host_permissions: &[String],
    ) -> bool {
        let has_constraints = !self.all_permissions.is_empty()
            || !self.any_permissions.is_empty()
            || !self.all_host_permissions.is_empty()
            || !self.any_host_permissions.is_empty()
            || self.manifest_path.is_some();
        if !has_constraints {
            return false;
        }

        if !self.all_permissions.is_empty()
            && !self
                .all_permissions
                .iter()
                .all(|req| contains_ci(permissions, req))
        {
            return false;
        }

        if !self.any_permissions.is_empty()
            && !self
                .any_permissions
                .iter()
                .any(|req| contains_ci(permissions, req))
        {
            return false;
        }

        // `all_host_permissions` in `malware_heuristics.json` enumerates
        // equivalent all-site match patterns (`<all_urls>`, `*://*/*`, ...).
        // Satisfying any one of them grants all-site host access.
        if !self.all_host_permissions.is_empty()
            && !self
                .all_host_permissions
                .iter()
                .any(|req| contains_ci(host_permissions, req))
        {
            return false;
        }

        if !self.any_host_permissions.is_empty()
            && !self
                .any_host_permissions
                .iter()
                .any(|req| contains_ci(host_permissions, req))
        {
            return false;
        }

        if let Some(path) = self.manifest_path.as_deref() {
            let value = lookup_manifest_path(manifest, path);
            if self.absent {
                let is_absent = match value {
                    None | Some(Value::Null) => true,
                    Some(Value::String(s)) => s.trim().is_empty(),
                    _ => false,
                };
                if !is_absent {
                    return false;
                }
            } else if !self.contains_any.is_empty() {
                let Some(val) = value else {
                    return false;
                };
                let mut texts = Vec::new();
                collect_json_strings(val, &mut texts);
                let matched = self.contains_any.iter().any(|needle| {
                    let needle_lower = needle.to_ascii_lowercase();
                    texts
                        .iter()
                        .any(|text| text.to_ascii_lowercase().contains(&needle_lower))
                });
                if !matched {
                    return false;
                }
            } else if value.is_none() {
                return false;
            }
        }

        true
    }
}

/// One matched red-flag heuristic on an inspected browser extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionRedFlagMatch {
    pub rule_id: String,
    pub title: String,
    pub risk: Risk,
    pub description: String,
}

/// Metadata and risk assessment for one installed browser extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserExtensionInfo {
    pub browser: BrowserKind,
    pub browser_name: String,
    pub profile_name: String,
    pub extension_id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub path: PathBuf,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub update_url: Option<String>,
    pub red_flags: Vec<ExtensionRedFlagMatch>,
    pub risk: Risk,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct MalwareHeuristicsPack {
    browser_extension_red_flags: Vec<ExtensionRedFlagRule>,
}

/// Load `browser_extension_red_flags` from `dir/malware_heuristics.json`,
/// falling back to the built-in 12 rules if absent or malformed.
pub fn load_extension_rules_from_dir(dir: &Path) -> Vec<ExtensionRedFlagRule> {
    let path = dir.join(MALWARE_HEURISTICS_FILE);
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(pack) = serde_json::from_str::<MalwareHeuristicsPack>(&text) {
            if !pack.browser_extension_red_flags.is_empty() {
                return pack.browser_extension_red_flags;
            }
        }
    }
    default_extension_rules()
}

/// Load `browser_extension_red_flags` for `paths` (honoring `ASC_RULES_DIR`).
pub fn load_extension_rules(paths: &AppPaths) -> Vec<ExtensionRedFlagRule> {
    load_extension_rules_from_dir(&rules_dir(paths))
}

/// Built-in fallback matching the 12 `browser_extension_red_flags` rules in
/// `resources/rules/malware_heuristics.json`.
pub fn default_extension_rules() -> Vec<ExtensionRedFlagRule> {
    vec![
        ExtensionRedFlagRule {
            id: "ext.all_urls_webrequest".into(),
            title: "All-site host access combined with request interception".into(),
            risk: "High".into(),
            all_host_permissions: vec![
                "<all_urls>".into(),
                "*://*/*".into(),
                "http://*/*".into(),
                "https://*/*".into(),
            ],
            all_permissions: vec!["webRequest".into()],
            description: "Reading and modifying every request on every site is the capability set of an ad injector or traffic monitor.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.cookies_tabs".into(),
            title: "Cookie and tab access".into(),
            risk: "High".into(),
            all_permissions: vec!["cookies".into(), "tabs".into()],
            description: "Cookie access combined with tab enumeration can exfiltrate authenticated sessions.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.native_messaging_all_hosts".into(),
            title: "Native messaging with all-site access".into(),
            risk: "Critical".into(),
            all_permissions: vec!["nativeMessaging".into()],
            any_host_permissions: vec!["<all_urls>".into(), "*://*/*".into()],
            description: "Native messaging can launch a local helper process; combined with all-site access it is a strong escalation path.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.debugger".into(),
            title: "Debugger permission".into(),
            risk: "High".into(),
            all_permissions: vec!["debugger".into()],
            description: "The debugger API can inspect and alter page state and network traffic. Few legitimate extensions need it.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.clipboard_all_hosts".into(),
            title: "Clipboard read on all sites".into(),
            risk: "High".into(),
            all_permissions: vec!["clipboardRead".into()],
            any_host_permissions: vec!["<all_urls>".into(), "*://*/*".into()],
            description: "Clipboard access across all sites can capture passwords, tokens and one-time codes.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.proxy".into(),
            title: "Proxy control".into(),
            risk: "High".into(),
            all_permissions: vec!["proxy".into()],
            description: "A proxy permission lets an extension route or observe all browser traffic.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.management".into(),
            title: "Extension management".into(),
            risk: "Medium".into(),
            all_permissions: vec!["management".into()],
            description: "The management API can disable or uninstall other extensions, a common persistence tactic.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.downloads_history".into(),
            title: "Download and history access".into(),
            risk: "Medium".into(),
            all_permissions: vec!["downloads".into(), "history".into()],
            description: "Reading download and browsing history is privacy-sensitive and should match the extension's stated purpose.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.unsafe_eval".into(),
            title: "Content security policy allows unsafe-eval".into(),
            risk: "High".into(),
            manifest_path: Some("content_security_policy".into()),
            contains_any: vec!["unsafe-eval".into()],
            description: "Allowing eval in an extension makes remote-code injection easier if any message source is compromised.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.externally_connectable_all".into(),
            title: "Any website can message the extension".into(),
            risk: "High".into(),
            manifest_path: Some("externally_connectable".into()),
            contains_any: vec!["*".into()],
            description: "Externally connectable wildcards expose extension APIs to any page the user visits.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.web_accessible_all".into(),
            title: "Web-accessible resources expose every packaged file".into(),
            risk: "Medium".into(),
            manifest_path: Some("web_accessible_resources".into()),
            contains_any: vec!["*".into()],
            description: "A wildcard web-accessible-resources entry lets any site probe extension files.".into(),
            ..ExtensionRedFlagRule::default()
        },
        ExtensionRedFlagRule {
            id: "ext.sideloaded".into(),
            title: "Extension without a store update URL".into(),
            risk: "Medium".into(),
            manifest_path: Some("update_url".into()),
            absent: true,
            description: "A missing update URL suggests a sideloaded or unpacked extension that bypasses store review and automatic updates.".into(),
            ..ExtensionRedFlagRule::default()
        },
    ]
}

/// Evaluate one extension manifest + permission set against `rules`.
pub fn evaluate_extension(
    manifest: &Value,
    permissions: &[String],
    host_permissions: &[String],
    rules: &[ExtensionRedFlagRule],
) -> Vec<ExtensionRedFlagMatch> {
    rules
        .iter()
        .filter(|rule| rule.matches(manifest, permissions, host_permissions))
        .map(|rule| ExtensionRedFlagMatch {
            rule_id: rule.id.clone(),
            title: rule.title.clone(),
            risk: rule.parsed_risk(),
            description: rule.description.clone(),
        })
        .collect()
}

/// Browser extension / plugin scanner implementing `ModuleId::PluginClean`.
#[derive(Debug, Clone)]
pub struct BrowserExtensionScanner {
    pub options: PrivacyOptions,
    detector: Option<BrowserProfileDetector>,
    rules: Option<Vec<ExtensionRedFlagRule>>,
}

/// Alias matching the `ModuleId::PluginClean` module name.
pub type PluginClean = BrowserExtensionScanner;

impl Default for BrowserExtensionScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserExtensionScanner {
    pub fn new() -> Self {
        Self {
            options: PrivacyOptions::from_env(),
            detector: None,
            rules: None,
        }
    }

    pub fn with_options(options: PrivacyOptions) -> Self {
        Self {
            options,
            detector: None,
            rules: None,
        }
    }

    pub fn with_simulated_root(root: impl Into<PathBuf>) -> Self {
        let mut scanner = Self::new();
        scanner.options.simulated_root = Some(root.into());
        scanner.options.scan_real_browsers = false;
        scanner
    }

    pub fn with_detector(detector: BrowserProfileDetector) -> Self {
        let mut scanner = Self::new();
        scanner.detector = Some(detector);
        scanner
    }

    pub fn with_rules(mut self, rules: Vec<ExtensionRedFlagRule>) -> Self {
        self.rules = Some(rules);
        self
    }

    pub fn with_rules_from_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.rules = Some(load_extension_rules_from_dir(dir.as_ref()));
        self
    }

    fn rules_for(&self, ctx: &ScanContext) -> Vec<ExtensionRedFlagRule> {
        self.rules
            .clone()
            .unwrap_or_else(|| load_extension_rules(&ctx.paths))
    }

    fn detect_profiles(&self, ctx: &ScanContext) -> Vec<BrowserProfile> {
        if let Some(detector) = &self.detector {
            return detector.detect();
        }
        PrivacyScanner::with_options(self.options.clone()).detect_profiles(ctx)
    }

    /// Inspect all installed extensions in one [`BrowserProfile`].
    pub fn scan_profile(
        &self,
        profile: &BrowserProfile,
        rules: &[ExtensionRedFlagRule],
    ) -> Vec<BrowserExtensionInfo> {
        if profile.is_firefox() {
            scan_firefox_profile(profile, rules)
        } else if profile.is_chromium() {
            scan_chromium_profile(profile, rules)
        } else {
            Vec::new()
        }
    }

    /// Inspect all installed extensions across all discovered profiles.
    pub fn scan_extensions(&self, ctx: &ScanContext) -> Vec<BrowserExtensionInfo> {
        let rules = self.rules_for(ctx);
        let profiles = self.detect_profiles(ctx);
        let mut out = Vec::new();
        for profile in &profiles {
            out.extend(self.scan_profile(profile, &rules));
        }
        out
    }

    /// Convert a flagged [`BrowserExtensionInfo`] into a `ModuleId::PluginClean`
    /// [`ProblemItem`].
    pub fn extension_to_problem(ext: &BrowserExtensionInfo) -> ProblemItem {
        let title = format!(
            "{} - Extension '{}' ({})",
            ext.browser_name, ext.name, ext.extension_id
        );
        let flag_titles: Vec<&str> = ext.red_flags.iter().map(|f| f.title.as_str()).collect();
        let flag_ids: Vec<&str> = ext.red_flags.iter().map(|f| f.rule_id.as_str()).collect();
        let description = format!(
            "{} ({}) v{} in profile '{}' triggered {} red flag(s): {}",
            ext.name,
            ext.extension_id,
            ext.version,
            ext.profile_name,
            ext.red_flags.len(),
            flag_titles.join("; ")
        );
        let size = util::path_size(&ext.path);
        let mut item = ProblemItem::new(ModuleId::PluginClean, title)
            .with_path(ext.path.clone())
            .with_size(size)
            .with_weight(ext.red_flags.len().max(1) as u64)
            .with_risk(ext.risk)
            .with_action(FixAction::Noop)
            .with_description(description);
        item.fixable = false;
        item.metadata
            .insert("browser".into(), ext.browser_name.clone());
        item.metadata
            .insert("browser_key".into(), ext.browser.key().to_string());
        item.metadata
            .insert("profile".into(), ext.profile_name.clone());
        item.metadata
            .insert("extension_id".into(), ext.extension_id.clone());
        item.metadata
            .insert("extension_name".into(), ext.name.clone());
        item.metadata
            .insert("extension_version".into(), ext.version.clone());
        item.metadata
            .insert("enabled".into(), if ext.enabled { "1" } else { "0" }.into());
        item.metadata.insert("red_flags".into(), flag_ids.join(","));
        item.metadata
            .insert("red_flag_count".into(), ext.red_flags.len().to_string());
        item.metadata
            .insert("permissions".into(), ext.permissions.join(","));
        item.metadata
            .insert("host_permissions".into(), ext.host_permissions.join(","));
        item.metadata.insert("report_only".into(), "1".into());
        item.ensure_id();
        item
    }
}

impl ScanModule for BrowserExtensionScanner {
    fn id(&self) -> ModuleId {
        ModuleId::PluginClean
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        let mut result = ScanResult::empty(ModuleId::PluginClean);
        result.deep = ctx.deep;

        if !ctx.wants(ModuleId::PluginClean) {
            return Ok(result.finish(started.elapsed()));
        }

        let rules = self.rules_for(ctx);
        let profiles = self.detect_profiles(ctx);
        let total = profiles.len().max(1) as u64;

        for (index, profile) in profiles.iter().enumerate() {
            ctx.report(
                ModuleId::PluginClean,
                index as u64,
                total,
                &format!("Auditing {} extensions", profile.display_name()),
            );
            for ext in self.scan_profile(profile, &rules) {
                if ext.red_flags.is_empty() {
                    continue;
                }
                let item = Self::extension_to_problem(&ext);
                if !ctx.config.is_ignored(&item.id) {
                    result.push(item);
                }
            }
        }

        ctx.report(
            ModuleId::PluginClean,
            total,
            total,
            "Browser extension audit complete",
        );
        Ok(result.finish(started.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let started = Instant::now();
        let mut result = FixResult::new(ModuleId::PluginClean);
        for item in items {
            if !ctx.is_selected(item) || ctx.config.is_ignored(&item.id) {
                continue;
            }
            if !item.fixable || matches!(item.action, FixAction::Noop) {
                continue;
            }
            result.errors.push(format!(
                "extension {} must be removed or disabled from browser settings",
                item.id
            ));
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }
}

// ---------------------------------------------------------------------------
// Chromium extension parsing
// ---------------------------------------------------------------------------

fn scan_chromium_profile(
    profile: &BrowserProfile,
    rules: &[ExtensionRedFlagRule],
) -> Vec<BrowserExtensionInfo> {
    let extensions_dir = profile.profile_path.join("Extensions");
    if !extensions_dir.is_dir() {
        return Vec::new();
    }
    let disabled_ids = chromium_disabled_extensions(&profile.profile_path);
    let mut out = Vec::new();
    let mut ext_dirs: Vec<PathBuf> = std::fs::read_dir(&extensions_dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.is_dir())
                .collect()
        })
        .unwrap_or_default();
    ext_dirs.sort();

    for ext_dir in ext_dirs {
        let Some(ext_id) = ext_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
        else {
            continue;
        };
        if ext_id.eq_ignore_ascii_case("temp") {
            continue;
        }
        let Some((version_dir, manifest_path)) = latest_chromium_manifest(&ext_dir) else {
            continue;
        };
        let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };

        let raw_name = manifest
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&ext_id);
        let name = resolve_chromium_i18n_name(&version_dir, raw_name)
            .unwrap_or_else(|| raw_name.to_string());
        let version = manifest
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                version_dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "0".to_string());
        let update_url = manifest
            .get("update_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let (permissions, host_permissions) = extract_chromium_permissions(&manifest);
        let red_flags = evaluate_extension(&manifest, &permissions, &host_permissions, rules);
        let risk = highest_risk(&red_flags);

        out.push(BrowserExtensionInfo {
            browser: profile.browser,
            browser_name: profile.browser_name.clone(),
            profile_name: profile.profile_name.clone(),
            enabled: !disabled_ids.contains(&ext_id),
            extension_id: ext_id,
            name,
            version,
            path: manifest_path,
            permissions,
            host_permissions,
            update_url,
            red_flags,
            risk,
        });
    }

    out
}

fn latest_chromium_manifest(ext_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let direct = ext_dir.join("manifest.json");
    if direct.is_file() {
        return Some((ext_dir.to_path_buf(), direct));
    }
    let mut versions: Vec<PathBuf> = std::fs::read_dir(ext_dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && path.join("manifest.json").is_file())
        .collect();
    versions.sort();
    let latest = versions.pop()?;
    let manifest = latest.join("manifest.json");
    Some((latest, manifest))
}

fn chromium_disabled_extensions(profile_path: &Path) -> HashSet<String> {
    let mut disabled = HashSet::new();
    let prefs_path = profile_path.join("Preferences");
    let Ok(text) = std::fs::read_to_string(&prefs_path) else {
        return disabled;
    };
    let Ok(prefs) = serde_json::from_str::<Value>(&text) else {
        return disabled;
    };
    if let Some(settings) = prefs
        .get("extensions")
        .and_then(|e| e.get("settings"))
        .and_then(Value::as_object)
    {
        for (id, entry) in settings {
            if entry.get("state").and_then(Value::as_i64) == Some(0) {
                disabled.insert(id.clone());
            }
        }
    }
    disabled
}

fn resolve_chromium_i18n_name(version_dir: &Path, raw: &str) -> Option<String> {
    let key = raw.strip_prefix("__MSG_")?.strip_suffix("__")?;
    for locale in ["en", "en_US", "en_GB"] {
        let messages_path = version_dir
            .join("_locales")
            .join(locale)
            .join("messages.json");
        let Ok(text) = std::fs::read_to_string(&messages_path) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if let Some(obj) = doc.as_object() {
            for (k, v) in obj {
                if k.eq_ignore_ascii_case(key) {
                    if let Some(msg) = v.get("message").and_then(Value::as_str) {
                        if !msg.trim().is_empty() {
                            return Some(msg.trim().to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_chromium_permissions(manifest: &Value) -> (Vec<String>, Vec<String>) {
    let mut permissions = Vec::new();
    let mut host_permissions = Vec::new();

    if let Some(arr) = manifest.get("permissions").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            if is_host_pattern(item) {
                push_unique_str(&mut host_permissions, item);
            } else {
                push_unique_str(&mut permissions, item);
            }
        }
    }
    if let Some(arr) = manifest.get("host_permissions").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            push_unique_str(&mut host_permissions, item);
        }
    }
    (permissions, host_permissions)
}

fn is_host_pattern(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower == "<all_urls>"
        || lower.contains("://")
        || lower.starts_with("*://")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
}

// ---------------------------------------------------------------------------
// Firefox extensions.json parsing
// ---------------------------------------------------------------------------

fn scan_firefox_profile(
    profile: &BrowserProfile,
    rules: &[ExtensionRedFlagRule],
) -> Vec<BrowserExtensionInfo> {
    let extensions_file = profile.profile_path.join("extensions.json");
    let Ok(raw) = std::fs::read_to_string(&extensions_file) else {
        return Vec::new();
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let Some(addons) = doc.get("addons").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for addon in addons {
        if let Some(addon_type) = addon.get("type").and_then(Value::as_str) {
            if !addon_type.eq_ignore_ascii_case("extension") {
                continue;
            }
        }
        if let Some(location) = addon.get("location").and_then(Value::as_str) {
            if matches!(
                location,
                "app-builtin" | "app-system-defaults" | "app-system-addons"
            ) {
                continue;
            }
        }

        let Some(ext_id) = addon.get("id").and_then(Value::as_str) else {
            continue;
        };
        let name = addon
            .get("defaultLocale")
            .and_then(|l| l.get("name"))
            .and_then(Value::as_str)
            .or_else(|| addon.get("name").and_then(Value::as_str))
            .unwrap_or(ext_id)
            .to_string();
        let version = addon
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_string();
        let enabled = addon.get("active").and_then(Value::as_bool).unwrap_or(true);

        let mut permissions = Vec::new();
        let mut host_permissions = Vec::new();
        if let Some(user_perms) = addon.get("userPermissions") {
            if let Some(arr) = user_perms.get("permissions").and_then(Value::as_array) {
                for item in arr.iter().filter_map(Value::as_str) {
                    push_unique_str(&mut permissions, item);
                }
            }
            if let Some(arr) = user_perms.get("origins").and_then(Value::as_array) {
                for item in arr.iter().filter_map(Value::as_str) {
                    push_unique_str(&mut host_permissions, item);
                }
            }
        }
        if let Some(arr) = addon.get("permissions").and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                if is_host_pattern(item) {
                    push_unique_str(&mut host_permissions, item);
                } else {
                    push_unique_str(&mut permissions, item);
                }
            }
        }

        let update_url = addon
            .get("updateURL")
            .or_else(|| addon.get("update_url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                addon
                    .get("sourceURI")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| s.contains("addons.mozilla.org"))
                    .map(str::to_string)
            });

        let mut normalized = serde_json::Map::new();
        if let Some(url) = &update_url {
            normalized.insert("update_url".into(), json!(url));
        }
        for key in [
            "content_security_policy",
            "externally_connectable",
            "web_accessible_resources",
        ] {
            if let Some(val) = addon.get(key) {
                normalized.insert(key.into(), val.clone());
            }
        }
        let manifest_val = Value::Object(normalized);
        let red_flags = evaluate_extension(&manifest_val, &permissions, &host_permissions, rules);
        let risk = highest_risk(&red_flags);

        out.push(BrowserExtensionInfo {
            browser: profile.browser,
            browser_name: profile.browser_name.clone(),
            profile_name: profile.profile_name.clone(),
            extension_id: ext_id.to_string(),
            name,
            version,
            enabled,
            path: extensions_file.clone(),
            permissions,
            host_permissions,
            update_url,
            red_flags,
            risk,
        });
    }

    out
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn contains_ci(haystack: &[String], needle: &str) -> bool {
    haystack
        .iter()
        .any(|item| item.eq_ignore_ascii_case(needle))
}

fn push_unique_str(vec: &mut Vec<String>, item: &str) {
    if !vec.iter().any(|existing| existing == item) {
        vec.push(item.to_string());
    }
}

fn lookup_manifest_path<'a>(manifest: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = manifest;
    for segment in path.split('.').filter(|s| !s.is_empty()) {
        current = current.get(segment)?;
    }
    Some(current)
}

fn collect_json_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, out);
            }
        }
        Value::Object(map) => {
            for val in map.values() {
                collect_json_strings(val, out);
            }
        }
        _ => {}
    }
}

fn risk_rank(risk: Risk) -> u8 {
    match risk {
        Risk::Info => 0,
        Risk::Low => 1,
        Risk::Medium => 2,
        Risk::High => 3,
        Risk::Critical => 4,
    }
}

fn highest_risk(flags: &[ExtensionRedFlagMatch]) -> Risk {
    flags
        .iter()
        .map(|f| f.risk)
        .max_by_key(|r| risk_rank(*r))
        .unwrap_or(Risk::Info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, Edition};

    fn repo_rules_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources")
            .join("rules")
    }

    fn write_json(path: &Path, value: &Value) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    }

    #[test]
    fn loads_all_12_extension_rules_from_repository_heuristics_pack() {
        let rules = load_extension_rules_from_dir(&repo_rules_dir());
        assert_eq!(rules.len(), 12);
        assert!(rules
            .iter()
            .any(|r| r.id == "ext.native_messaging_all_hosts"));
        assert!(rules.iter().any(|r| r.id == "ext.all_urls_webrequest"));
        assert!(rules.iter().any(|r| r.id == "ext.sideloaded"));
    }

    #[test]
    fn scores_chromium_and_firefox_extensions_against_red_flag_rules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // 1. Critical Chromium extension: nativeMessaging + <all_urls> + webRequest + unsafe-eval + sideloaded
        let chrome_profile = root.join("AppData/Local/Google/Chrome/User Data/Default");
        std::fs::create_dir_all(&chrome_profile).unwrap();
        std::fs::write(chrome_profile.join("History"), b"x").unwrap();
        write_json(
            &chrome_profile.join("Extensions/malicious123/1.2.3/manifest.json"),
            &json!({
                "manifest_version": 3,
                "name": "Shadow Helper",
                "version": "1.2.3",
                "permissions": ["nativeMessaging", "webRequest", "cookies", "tabs"],
                "host_permissions": ["<all_urls>"],
                "content_security_policy": {
                    "extension_pages": "script-src 'self' 'unsafe-eval'; object-src 'self'"
                },
                "externally_connectable": { "matches": ["*://*/*"] }
            }),
        );

        // 2. Clean benign Chromium extension with store update_url -> 0 red flags
        write_json(
            &chrome_profile.join("Extensions/clean456/2.0.0/manifest.json"),
            &json!({
                "manifest_version": 3,
                "name": "Clean Notes",
                "version": "2.0.0",
                "permissions": ["storage"],
                "update_url": "https://clients2.google.com/service/update2/crx"
            }),
        );

        // 3. Firefox profile with 1 risky addon (proxy + debugger + sideloaded) and 1 clean AMO addon
        let ff_profile = root.join(".mozilla/firefox/abc.default");
        std::fs::create_dir_all(&ff_profile).unwrap();
        std::fs::write(ff_profile.join("places.sqlite"), b"x").unwrap();
        write_json(
            &ff_profile.join("extensions.json"),
            &json!({
                "addons": [
                    {
                        "id": "traffic-spy@example.com",
                        "type": "extension",
                        "location": "app-profile",
                        "version": "0.9",
                        "active": true,
                        "defaultLocale": { "name": "Traffic Spy" },
                        "userPermissions": {
                            "permissions": ["proxy", "debugger"],
                            "origins": ["*://*/*"]
                        }
                    },
                    {
                        "id": "safe-reader@mozilla.org",
                        "type": "extension",
                        "location": "app-profile",
                        "version": "1.0",
                        "active": true,
                        "defaultLocale": { "name": "Safe Reader" },
                        "sourceURI": "https://addons.mozilla.org/firefox/downloads/file/1234/safe.xpi",
                        "userPermissions": {
                            "permissions": ["activeTab"],
                            "origins": []
                        }
                    },
                    {
                        "id": "default-theme@mozilla.org",
                        "type": "theme",
                        "location": "app-builtin",
                        "version": "1.0",
                        "active": true
                    }
                ]
            }),
        );

        let mut paths = AppPaths::simulation();
        paths.user_profile = root.to_path_buf();
        let ctx = ScanContext::new(paths, AppConfig::default(), Edition::Free);
        let scanner = PluginClean::with_simulated_root(root).with_rules_from_dir(repo_rules_dir());

        let all_extensions = scanner.scan_extensions(&ctx);
        assert_eq!(all_extensions.len(), 4);

        let clean = all_extensions
            .iter()
            .find(|ext| ext.extension_id == "clean456")
            .unwrap();
        assert!(clean.red_flags.is_empty());

        let safe_ff = all_extensions
            .iter()
            .find(|ext| ext.extension_id == "safe-reader@mozilla.org")
            .unwrap();
        assert!(safe_ff.red_flags.is_empty());

        let malicious = all_extensions
            .iter()
            .find(|ext| ext.extension_id == "malicious123")
            .unwrap();
        assert_eq!(malicious.risk, Risk::Critical);
        let mal_ids: Vec<&str> = malicious
            .red_flags
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert!(mal_ids.contains(&"ext.native_messaging_all_hosts"));
        assert!(mal_ids.contains(&"ext.all_urls_webrequest"));
        assert!(mal_ids.contains(&"ext.cookies_tabs"));
        assert!(mal_ids.contains(&"ext.unsafe_eval"));
        assert!(mal_ids.contains(&"ext.externally_connectable_all"));
        assert!(mal_ids.contains(&"ext.sideloaded"));

        let ff_spy = all_extensions
            .iter()
            .find(|ext| ext.extension_id == "traffic-spy@example.com")
            .unwrap();
        assert_eq!(ff_spy.risk, Risk::High);
        let ff_ids: Vec<&str> = ff_spy
            .red_flags
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect();
        assert!(ff_ids.contains(&"ext.proxy"));
        assert!(ff_ids.contains(&"ext.debugger"));
        assert!(ff_ids.contains(&"ext.sideloaded"));

        // ScanModule::scan emits only flagged extensions under ModuleId::PluginClean
        let scan_result = scanner.scan(&ctx).unwrap();
        assert_eq!(scan_result.module, ModuleId::PluginClean);
        assert_eq!(scan_result.items.len(), 2);
        assert!(scan_result
            .items
            .iter()
            .any(|item| item.risk == Risk::Critical
                && item.metadata.get("extension_id").map(String::as_str) == Some("malicious123")));
        assert!(scan_result.items.iter().any(|item| item.risk == Risk::High
            && item.metadata.get("extension_id").map(String::as_str)
                == Some("traffic-spy@example.com")));
    }
}
