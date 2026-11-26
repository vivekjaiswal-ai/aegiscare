//! Registry consistency rule pack.
//!
//! The scanner prefers the original clean-room pack at
//! `resources/rules/registry.json` (or `<ASC_RULES_DIR>/registry.json`).
//! Resolution order is:
//!
//! 1. `ASC_RULES_DIR` (a rules directory, a resources directory, or the JSON
//!    file itself);
//! 2. `<AppPaths::resources_dir()>/rules/registry.json`.
//!
//! A missing or invalid pack falls back to the built-in scanner logic, so an
//! incomplete installation still scans. JSON always wins over the built-in
//! checks when it loads; the two rule sets are never merged.
//!
//! The pack drives the generic simulator scanner through
//! [`RegistryRules`]: each rule names a key template, optional placeholder
//! enumeration, the value to inspect, a filter (`missing_file`, `empty`,
//! `invalid_path`) and a reversible fix action. The loader validates hive
//! aliases, placeholders, enumeration depth, filters, path sources and fix
//! actions before any rule can reach the backend.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use asc_core::{AppPaths, AscError, Result, Risk};
use serde::Deserialize;

use crate::key::{RegistryKey, DEFAULT_VALUE_NAME};
use crate::scanner::RegistryCategory;

/// Name of the registry rule pack.
pub const REGISTRY_PACK_FILE: &str = "registry.json";
/// Maximum accepted enumeration depth.
pub const MAX_ENUMERATION_DEPTH: usize = 4;

/// Value filters supported by the pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueFilter {
    /// The extracted path does not exist.
    MissingFile,
    /// The value is missing, empty or whitespace only.
    Empty,
    /// The path is malformed, relative, or has a missing parent.
    InvalidPath,
}

/// How a rule extracts its target path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathSource {
    Value,
    ValueFirstToken,
    /// `DisplayIcon`-style value: a quoted path, or an unquoted path with
    /// spaces and an optional trailing `,index`.
    IconPath,
    CommandFirstToken,
    ValueName,
    ValueNameStripSuffix,
    KeyName,
}

/// Placeholder subkey selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubkeySelect {
    /// Names beginning with `.`
    DotExtension,
    /// Names ending in `.exe`
    ExeSubkey,
    /// Brace GUID names
    GuidSubkey,
    /// Any direct subkey
    AnySubkey,
    /// Any subkey (nested enumeration)
    Any,
}

impl SubkeySelect {
    pub fn matches(self, name: &str) -> bool {
        match self {
            Self::DotExtension => name.starts_with('.') && name.len() > 1,
            Self::ExeSubkey => name.to_ascii_lowercase().ends_with(".exe"),
            Self::GuidSubkey => is_guid(name),
            Self::AnySubkey | Self::Any => true,
        }
    }
}

/// Placeholder enumeration for a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleEnumeration {
    /// Direct subkeys of `root` fill one placeholder.
    Subkeys {
        root: RegistryKey,
        placeholder: String,
        select: SubkeySelect,
    },
    /// Up to `depth` levels below `root` fill placeholders in order.
    NestedSubkeys {
        root: RegistryKey,
        placeholders: Vec<String>,
        select: SubkeySelect,
    },
}

/// Fix action named by a pack rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegistryFixKind {
    DeleteKey,
    DeleteValue,
    SetValue,
    DisableStartup,
}

/// Extra proof a rule requires before its fix is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Requirement {
    ClsidNotReferenced,
    TypelibNotReferenced,
}

impl Requirement {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClsidNotReferenced => "clsid_not_referenced",
            Self::TypelibNotReferenced => "typelib_not_referenced",
        }
    }
}

/// One validated registry rule.
#[derive(Debug, Clone)]
pub struct RegistryRule {
    pub id: String,
    pub category: RegistryCategory,
    /// Key template with `\` separators and any `{placeholder}` segments.
    pub key_template: String,
    pub enumeration: Option<RuleEnumeration>,
    /// `None` means the key name itself is the target; `Some("")` is the
    /// default value; `Some("*")` iterates every value.
    pub value_name: Option<String>,
    pub value_name_suffix: Option<String>,
    pub value_filter: ValueFilter,
    pub path_source: PathSource,
    pub risk: Option<Risk>,
    pub fix_action: RegistryFixKind,
    pub fix_value: Option<String>,
    pub requires: Vec<Requirement>,
    pub description: Option<String>,
}

impl RegistryRule {
    /// Key template in the platform registry separator form.
    pub fn normalized_key_template(&self) -> &str {
        &self.key_template
    }
}

/// One pack category after mapping to a [`RegistryCategory`].
#[derive(Debug, Clone)]
pub struct RegistryRuleCategory {
    pub category: RegistryCategory,
    pub title: Option<String>,
    pub risk: Option<Risk>,
    pub description: Option<String>,
    pub rules: Vec<RegistryRule>,
}

#[derive(Debug, Clone)]
enum RegistryRuleSource {
    BuiltIn,
    Pack {
        path: PathBuf,
        categories: Vec<RegistryRuleCategory>,
    },
}

/// Parsed registry rules, or the built-in rule set when no valid pack exists.
#[derive(Debug, Clone)]
pub struct RegistryRules {
    source: RegistryRuleSource,
}

impl RegistryRules {
    /// Load and validate a registry pack. Missing files and invalid content
    /// are errors; use [`RegistryRules::load_or_builtin`] or
    /// [`RegistryRules::for_paths`] when a fallback is wanted.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = fs::read(path).map_err(|err| AscError::io(path, err))?;
        let document: RegistryPackDoc = serde_json::from_slice(&bytes).map_err(|err| {
            AscError::InvalidData(format!(
                "invalid registry rule pack {}: {err}",
                path.display()
            ))
        })?;
        let categories = parse_pack_document(document, path)?;
        Ok(Self {
            source: RegistryRuleSource::Pack {
                path: path.to_path_buf(),
                categories,
            },
        })
    }

    /// As [`RegistryRules::load`], but use the built-in rule set for a missing
    /// or invalid file.
    pub fn load_or_builtin(path: impl AsRef<Path>) -> Self {
        Self::load(path).unwrap_or_else(|_| Self::builtin())
    }

    /// Load the pack resolved for an application layout, falling back to the
    /// built-in rules.
    pub fn for_paths(paths: &AppPaths) -> Self {
        match Self::resolve_path(paths) {
            Some(path) => Self::load_or_builtin(path),
            None => Self::builtin(),
        }
    }

    /// Built-in scanner rules (the hardcoded checks in
    /// [`crate::scanner::RegistryScanner`]).
    pub fn builtin() -> Self {
        Self {
            source: RegistryRuleSource::BuiltIn,
        }
    }

    pub fn is_builtin(&self) -> bool {
        matches!(self.source, RegistryRuleSource::BuiltIn)
    }

    pub fn source_path(&self) -> Option<&Path> {
        match &self.source {
            RegistryRuleSource::BuiltIn => None,
            RegistryRuleSource::Pack { path, .. } => Some(path),
        }
    }

    pub fn category_count(&self) -> usize {
        match &self.source {
            RegistryRuleSource::BuiltIn => 0,
            RegistryRuleSource::Pack { categories, .. } => categories.len(),
        }
    }

    pub fn rule_count(&self) -> usize {
        match &self.source {
            RegistryRuleSource::BuiltIn => 0,
            RegistryRuleSource::Pack { categories, .. } => {
                categories.iter().map(|category| category.rules.len()).sum()
            }
        }
    }

    /// Pack categories. Empty for the built-in rule set.
    pub fn categories(&self) -> &[RegistryRuleCategory] {
        match &self.source {
            RegistryRuleSource::BuiltIn => &[],
            RegistryRuleSource::Pack { categories, .. } => categories,
        }
    }

    pub fn category(&self, category: RegistryCategory) -> Option<&RegistryRuleCategory> {
        self.categories()
            .iter()
            .find(|entry| entry.category == category)
    }

    /// Resolve the pack file for a layout: `ASC_RULES_DIR` first, then
    /// `<resources_dir>/rules/registry.json`.
    pub fn resolve_path(paths: &AppPaths) -> Option<PathBuf> {
        if let Some(dir) = std::env::var_os("ASC_RULES_DIR") {
            let dir = PathBuf::from(dir);
            if dir.is_file() {
                return Some(dir);
            }
            for candidate in [
                dir.join(REGISTRY_PACK_FILE),
                dir.join("rules").join(REGISTRY_PACK_FILE),
            ] {
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            return None;
        }
        let resources = paths.resources_dir();
        for candidate in [
            resources.join("rules").join(REGISTRY_PACK_FILE),
            resources.join(REGISTRY_PACK_FILE),
        ] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    /// Directory searched for the pack. This is `ASC_RULES_DIR` when set,
    /// otherwise `<resources_dir>/rules`.
    pub fn rules_dir(paths: &AppPaths) -> PathBuf {
        std::env::var_os("ASC_RULES_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths.resources_dir().join("rules"))
    }
}

#[derive(Debug, Deserialize)]
struct RegistryPackDoc {
    #[serde(default)]
    schema_version: Option<u32>,
    #[serde(default)]
    pack: Option<String>,
    #[serde(default)]
    categories: Vec<RegistryCategoryDoc>,
}

#[derive(Debug, Deserialize)]
struct RegistryCategoryDoc {
    key: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    risk: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    rules: Vec<RegistryRuleDoc>,
}

#[derive(Debug, Deserialize)]
struct RegistryRuleDoc {
    id: String,
    key_template: String,
    #[serde(default)]
    enumerate: Option<EnumerationDoc>,
    #[serde(default)]
    value_name: Option<String>,
    #[serde(default)]
    value_name_suffix: Option<String>,
    value_filter: String,
    path_source: String,
    #[serde(default)]
    risk: Option<String>,
    #[serde(default)]
    fix_action: Option<String>,
    #[serde(default)]
    fix_value: Option<String>,
    #[serde(default)]
    requires: Vec<String>,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EnumerationDoc {
    kind: String,
    root: String,
    #[serde(default)]
    placeholder: Option<String>,
    #[serde(default)]
    placeholders: Vec<String>,
    #[serde(default)]
    depth: Option<usize>,
    #[serde(default)]
    select: Option<String>,
}

fn parse_pack_document(
    document: RegistryPackDoc,
    path: &Path,
) -> Result<Vec<RegistryRuleCategory>> {
    let invalid = |message: String| {
        AscError::InvalidData(format!(
            "invalid registry rule pack {}: {message}",
            path.display()
        ))
    };

    if let Some(version) = document.schema_version {
        if version != 1 {
            return Err(invalid(format!(
                "unsupported schema_version {version} (expected 1)"
            )));
        }
    }
    if let Some(pack) = &document.pack {
        if !pack.eq_ignore_ascii_case("registry") {
            return Err(invalid(format!("pack is {pack:?}, expected \"registry\"")));
        }
    }
    if document.categories.is_empty() {
        return Err(invalid("no categories".to_string()));
    }

    let mut seen_categories = HashSet::new();
    let mut seen_rules = HashSet::new();
    let mut categories = Vec::with_capacity(document.categories.len());
    for category in document.categories {
        let Some(mapped) = category_from_key(&category.key) else {
            return Err(invalid(format!("unknown category key {:?}", category.key)));
        };
        if !seen_categories.insert(mapped) {
            return Err(invalid(format!("duplicate category {:?}", category.key)));
        }
        if category.rules.is_empty() {
            return Err(invalid(format!("category {:?} has no rules", category.key)));
        }
        let risk = parse_risk(category.risk.as_deref())
            .map_err(|message| invalid(format!("category {:?}: {message}", category.key)))?;
        let mut rules = Vec::with_capacity(category.rules.len());
        for rule in category.rules {
            let parsed = parse_rule(rule, mapped).map_err(|message| invalid(message))?;
            if !seen_rules.insert(parsed.id.clone()) {
                return Err(invalid(format!("duplicate rule id {:?}", parsed.id)));
            }
            rules.push(parsed);
        }
        categories.push(RegistryRuleCategory {
            category: mapped,
            title: category.title,
            risk,
            description: category.description,
            rules,
        });
    }
    Ok(categories)
}

fn parse_rule(
    rule: RegistryRuleDoc,
    category: RegistryCategory,
) -> std::result::Result<RegistryRule, String> {
    if rule.id.trim().is_empty() {
        return Err("rule without an id".to_string());
    }
    let guard = |message: String| format!("rule {:?}: {message}", rule.id);

    let key_template = rule.key_template.replace('/', "\\");
    validate_key_template(&key_template).map_err(guard)?;

    let enumeration = match rule.enumerate {
        Some(doc) => Some(parse_enumeration(doc, &key_template).map_err(guard)?),
        None => {
            if key_template.contains('{') {
                return Err(guard(
                    "key_template has a placeholder but enumerate is null".to_string(),
                ));
            }
            None
        }
    };

    let value_name = rule.value_name.map(|name| {
        if name.eq_ignore_ascii_case("(Default)") {
            DEFAULT_VALUE_NAME.to_string()
        } else {
            name
        }
    });
    let value_filter = parse_value_filter(&rule.value_filter).map_err(guard)?;
    let path_source = parse_path_source(&rule.path_source).map_err(guard)?;

    if path_source == PathSource::KeyName {
        if value_name.is_some() {
            return Err(guard(
                "path_source key_name requires value_name to be null".to_string(),
            ));
        }
    } else if value_name.is_none() {
        return Err(guard(format!(
            "path_source {:?} requires a value_name",
            rule.path_source
        )));
    }

    if path_source == PathSource::ValueNameStripSuffix {
        if rule.value_name_suffix.as_deref().unwrap_or("").is_empty() {
            return Err(guard(
                "value_name_strip_suffix requires value_name_suffix".to_string(),
            ));
        }
    } else if rule.value_name_suffix.is_some() {
        return Err(guard(
            "value_name_suffix is only valid with path_source value_name_strip_suffix".to_string(),
        ));
    }

    let risk = parse_risk(rule.risk.as_deref()).map_err(guard)?;
    let fix_action = parse_fix_action(rule.fix_action.as_deref()).map_err(guard)?;
    if fix_action == RegistryFixKind::SetValue {
        if rule
            .fix_value
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            return Err(guard("SetRegistryValue requires fix_value".to_string()));
        }
        match value_name.as_deref() {
            Some(name) if name != "*" => {}
            _ => {
                return Err(guard(
                    "SetRegistryValue requires a literal value_name".to_string(),
                ))
            }
        }
    }
    if fix_action != RegistryFixKind::SetValue && rule.fix_value.is_some() {
        return Err(guard(
            "fix_value is only valid with fix_action SetRegistryValue".to_string(),
        ));
    }

    let mut requires = Vec::with_capacity(rule.requires.len());
    for requirement in &rule.requires {
        let requirement = match requirement.as_str() {
            "clsid_not_referenced" => Requirement::ClsidNotReferenced,
            "typelib_not_referenced" => Requirement::TypelibNotReferenced,
            other => return Err(guard(format!("unknown requires entry {other:?}"))),
        };
        if !requires.contains(&requirement) {
            requires.push(requirement);
        }
    }

    Ok(RegistryRule {
        id: rule.id,
        category,
        key_template,
        enumeration,
        value_name,
        value_name_suffix: rule.value_name_suffix,
        value_filter,
        path_source,
        risk,
        fix_action,
        fix_value: rule.fix_value,
        requires,
        description: rule.description,
    })
}

fn parse_enumeration(
    doc: EnumerationDoc,
    key_template: &str,
) -> std::result::Result<RuleEnumeration, String> {
    let root = RegistryKey::parse(&doc.root)
        .map_err(|_| format!("enumerate.root {:?} is not a registry key", doc.root))?;
    if doc.root.contains('{') {
        return Err(format!(
            "enumerate.root {:?} must not contain placeholders",
            doc.root
        ));
    }
    let select = match doc.select.as_deref().unwrap_or("any_subkey") {
        "dot_extension" => SubkeySelect::DotExtension,
        "exe_subkey" => SubkeySelect::ExeSubkey,
        "guid_subkey" => SubkeySelect::GuidSubkey,
        "any_subkey" => SubkeySelect::AnySubkey,
        "any" => SubkeySelect::Any,
        other => return Err(format!("unknown enumerate.select {other:?}")),
    };
    let depth = doc.depth.unwrap_or(1);
    if depth == 0 || depth > MAX_ENUMERATION_DEPTH {
        return Err(format!(
            "enumerate.depth {depth} is outside 1..={MAX_ENUMERATION_DEPTH}"
        ));
    }

    let in_template = template_placeholders(key_template);
    match doc.kind.as_str() {
        "subkeys" => {
            let placeholder = doc
                .placeholder
                .ok_or_else(|| "enumerate.kind subkeys requires placeholder".to_string())?;
            if placeholder.trim().is_empty() {
                return Err("enumerate.placeholder is empty".to_string());
            }
            let token = placeholder_token(&placeholder);
            if !key_template.contains(&token) {
                return Err(format!(
                    "key_template does not contain placeholder {token:?}"
                ));
            }
            if in_template.len() != 1 || in_template[0] != token {
                return Err(format!(
                    "key_template placeholders {in_template:?} do not match {token:?}"
                ));
            }
            Ok(RuleEnumeration::Subkeys {
                root,
                placeholder,
                select,
            })
        }
        "nested_subkeys" => {
            if doc.placeholders.is_empty() {
                return Err("enumerate.kind nested_subkeys requires placeholders".to_string());
            }
            if doc.placeholders.len() != depth {
                return Err(format!(
                    "nested_subkeys has {} placeholders but depth {depth}",
                    doc.placeholders.len()
                ));
            }
            let mut expected = Vec::with_capacity(doc.placeholders.len());
            for placeholder in &doc.placeholders {
                let token = placeholder_token(placeholder);
                if !key_template.contains(&token) {
                    return Err(format!(
                        "key_template does not contain placeholder {token:?}"
                    ));
                }
                if !expected.contains(&token) {
                    expected.push(token);
                }
            }
            let mut actual = in_template.clone();
            actual.sort();
            expected.sort();
            if actual != expected {
                return Err(format!(
                    "key_template placeholders {in_template:?} do not match {expected:?}"
                ));
            }
            Ok(RuleEnumeration::NestedSubkeys {
                root,
                placeholders: doc.placeholders,
                select,
            })
        }
        other => Err(format!("unknown enumerate.kind {other:?}")),
    }
}

fn template_placeholders(template: &str) -> Vec<String> {
    let mut placeholders = Vec::new();
    let mut current: Option<String> = None;
    for character in template.chars() {
        match character {
            '{' => current = Some(String::from("{")),
            '}' => {
                if let Some(mut token) = current.take() {
                    token.push('}');
                    placeholders.push(token);
                }
            }
            _ => {
                if let Some(token) = &mut current {
                    token.push(character);
                }
            }
        }
    }
    placeholders
}

fn validate_key_template(template: &str) -> std::result::Result<(), String> {
    if template.trim().is_empty() {
        return Err("empty key_template".to_string());
    }
    if template.contains('\0') {
        return Err("key_template contains NUL".to_string());
    }
    let segments: Vec<&str> = template.split('\\').collect();
    if segments.is_empty() || segments[0].is_empty() {
        return Err("key_template must start with a hive alias".to_string());
    }
    if !matches!(
        segments[0].to_ascii_uppercase().as_str(),
        "HKLM"
            | "HKCU"
            | "HKCR"
            | "HKU"
            | "HKCC"
            | "HKEY_LOCAL_MACHINE"
            | "HKEY_CURRENT_USER"
            | "HKEY_CLASSES_ROOT"
            | "HKEY_USERS"
            | "HKEY_CURRENT_CONFIG"
    ) {
        return Err(format!("unknown hive {:?}", segments[0]));
    }
    for segment in &segments[1..] {
        if segment.trim().is_empty() {
            return Err("key_template has an empty path segment".to_string());
        }
        if *segment == "." || *segment == ".." {
            return Err("key_template contains a traversal segment".to_string());
        }
        let mut depth = 0usize;
        for character in segment.chars() {
            match character {
                '{' if depth == 0 => depth = 1,
                '}' if depth == 1 => depth = 0,
                '{' | '}' => return Err("key_template has unbalanced braces".to_string()),
                _ if depth == 0 && (character == '\\' || character == '/') => {
                    return Err("key_template has an unexpected separator".to_string())
                }
                _ => {}
            }
        }
        if depth != 0 {
            return Err("key_template has unbalanced braces".to_string());
        }
    }
    Ok(())
}

fn placeholder_token(placeholder: &str) -> String {
    if placeholder.starts_with('{') {
        placeholder.to_string()
    } else {
        format!("{{{placeholder}}}")
    }
}

fn parse_value_filter(value: &str) -> std::result::Result<ValueFilter, String> {
    match value {
        "missing_file" => Ok(ValueFilter::MissingFile),
        "empty" => Ok(ValueFilter::Empty),
        "invalid_path" => Ok(ValueFilter::InvalidPath),
        other => Err(format!("unknown value_filter {other:?}")),
    }
}

fn parse_path_source(value: &str) -> std::result::Result<PathSource, String> {
    match value {
        "value" => Ok(PathSource::Value),
        "value_first_token" => Ok(PathSource::ValueFirstToken),
        "icon_path" => Ok(PathSource::IconPath),
        "command_first_token" => Ok(PathSource::CommandFirstToken),
        "value_name" => Ok(PathSource::ValueName),
        "value_name_strip_suffix" => Ok(PathSource::ValueNameStripSuffix),
        "key_name" => Ok(PathSource::KeyName),
        other => Err(format!("unknown path_source {other:?}")),
    }
}

fn parse_fix_action(value: Option<&str>) -> std::result::Result<RegistryFixKind, String> {
    match value.unwrap_or("DeleteRegistryValue") {
        "DeleteRegistryKey" => Ok(RegistryFixKind::DeleteKey),
        "DeleteRegistryValue" => Ok(RegistryFixKind::DeleteValue),
        "SetRegistryValue" => Ok(RegistryFixKind::SetValue),
        "DisableStartupItem" => Ok(RegistryFixKind::DisableStartup),
        other => Err(format!("unsupported fix_action {other:?}")),
    }
}

fn parse_risk(value: Option<&str>) -> std::result::Result<Option<Risk>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let risk = match value.trim().to_ascii_lowercase().as_str() {
        "info" => Risk::Info,
        "low" => Risk::Low,
        "medium" => Risk::Medium,
        "high" => Risk::High,
        "critical" => Risk::Critical,
        other => return Err(format!("unknown risk {other:?}")),
    };
    Ok(Some(risk))
}

fn category_from_key(key: &str) -> Option<RegistryCategory> {
    match key {
        "invalid_file_association" => Some(RegistryCategory::FileAssociation),
        "missing_shared_dll" => Some(RegistryCategory::SharedDll),
        "invalid_startup" => Some(RegistryCategory::StartupEntry),
        "invalid_uninstall" => Some(RegistryCategory::UninstallEntry),
        "app_paths" => Some(RegistryCategory::AppPath),
        "orphan_com" => Some(RegistryCategory::ComComponent),
        "installer_folders" => Some(RegistryCategory::InstallerFolder),
        "mui_cache" => Some(RegistryCategory::MuiCache),
        "obsolete_software" => Some(RegistryCategory::ObsoleteSoftware),
        _ => None,
    }
}

fn is_guid(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() != 38 || bytes[0] != b'{' || bytes[37] != b'}' {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate().take(37).skip(1) {
        match index {
            9 | 14 | 19 | 24 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_rules_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("resources")
            .join("rules")
    }

    #[test]
    fn guid_filter_accepts_brace_guids() {
        assert!(is_guid("{11111111-2222-3333-4444-555555555555}"));
        assert!(!is_guid("{11111111-2222-3333-4444-55555555555}"));
        assert!(!is_guid("11111111-2222-3333-4444-555555555555"));
        assert!(!is_guid("{zzzzzzzz-2222-3333-4444-555555555555}"));
    }

    #[test]
    fn parses_the_real_registry_pack() {
        let rules = RegistryRules::load(repo_rules_dir().join(REGISTRY_PACK_FILE)).unwrap();
        assert!(!rules.is_builtin());
        assert_eq!(rules.category_count(), 9);
        assert_eq!(rules.rule_count(), 25);
        for category in [
            RegistryCategory::FileAssociation,
            RegistryCategory::SharedDll,
            RegistryCategory::StartupEntry,
            RegistryCategory::UninstallEntry,
            RegistryCategory::AppPath,
            RegistryCategory::ComComponent,
            RegistryCategory::InstallerFolder,
            RegistryCategory::MuiCache,
            RegistryCategory::ObsoleteSoftware,
        ] {
            assert!(
                rules.category(category).is_some(),
                "missing category {category:?}"
            );
        }
        let mui = rules.category(RegistryCategory::MuiCache).unwrap();
        assert_eq!(mui.rules.len(), 2);
        assert!(mui
            .rules
            .iter()
            .all(|rule| rule.path_source == PathSource::ValueNameStripSuffix));
        let typelib = rules
            .categories()
            .iter()
            .flat_map(|category| &category.rules)
            .find(|rule| rule.id == "com.typelib-win32-missing")
            .unwrap();
        assert!(matches!(
            typelib.enumeration,
            Some(RuleEnumeration::NestedSubkeys { .. })
        ));
    }

    #[test]
    fn missing_or_invalid_pack_falls_back_to_builtin() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        assert!(RegistryRules::load(&missing).is_err());
        assert!(RegistryRules::load_or_builtin(&missing).is_builtin());

        let invalid = dir.path().join("invalid.json");
        std::fs::write(&invalid, b"{ not json").unwrap();
        assert!(RegistryRules::load(&invalid).is_err());
        assert!(RegistryRules::load_or_builtin(&invalid).is_builtin());
    }

    #[test]
    fn loader_rejects_invalid_placeholders_and_filters() {
        let base = |rule: serde_json::Value| {
            serde_json::json!({
                "schema_version": 1,
                "pack": "registry",
                "categories": [{
                    "key": "invalid_startup",
                    "description": "fixture",
                    "rules": [rule]
                }]
            })
        };
        let cases = [
            (
                serde_json::json!({
                    "id": "bad.placeholder",
                    "key_template": "HKCU/Software/Test/{ext}",
                    "enumerate": null,
                    "value_name": "*",
                    "value_filter": "missing_file",
                    "path_source": "value"
                }),
                "placeholder",
            ),
            (
                serde_json::json!({
                    "id": "bad.filter",
                    "key_template": "HKCU/Software/Test",
                    "value_name": "Value",
                    "value_filter": "sometimes",
                    "path_source": "value"
                }),
                "value_filter",
            ),
            (
                serde_json::json!({
                    "id": "bad.fix",
                    "key_template": "HKCU/Software/Test",
                    "value_name": "Value",
                    "value_filter": "empty",
                    "path_source": "value",
                    "fix_action": "SetRegistryValue"
                }),
                "fix_value",
            ),
            (
                serde_json::json!({
                    "id": "bad.source",
                    "key_template": "HKCU/Software/Test",
                    "value_name": "Value",
                    "value_filter": "empty",
                    "path_source": "value",
                    "value_name_suffix": ".FriendlyAppName"
                }),
                "value_name_suffix",
            ),
        ];
        let dir = tempfile::tempdir().unwrap();
        for (index, (rule, expected)) in cases.into_iter().enumerate() {
            let path = dir.path().join(format!("case-{index}.json"));
            std::fs::write(&path, serde_json::to_vec_pretty(&base(rule)).unwrap()).unwrap();
            let error = RegistryRules::load(&path).unwrap_err().to_string();
            assert!(
                error.contains(expected),
                "expected {expected:?} in {error:?}"
            );
        }
    }
}
