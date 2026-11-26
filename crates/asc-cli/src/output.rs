//! Stable human and JSON rendering for every `aegis` command.
//!
//! JSON payloads always contain a `summary` object and, for scan/fix commands,
//! top-level `modules`, `items`, `problems` and `bytes` fields. The extra
//! top-level counts keep the output friendly to simple scripts while the
//! summary remains the authoritative record.

use std::collections::BTreeMap;

use asc_core::model::{FixAction, ModuleId, ProblemItem, ScanResult};
use asc_core::util::{format_duration_ms, human_size};
use serde::Serialize;
use serde_json::Value;

use crate::EXIT_OK;

/// One module row in a scan/fix report.
#[derive(Debug, Clone, Serialize)]
pub struct ModuleReport {
    /// Original module identifier (`wmJunkFilesClean`).
    pub id: String,
    /// Human friendly English name.
    pub name: String,
    /// `Clean`, `Optimize`, `Security` or `Toolbox`.
    pub category: String,
    /// True when this build contains the real scanner.
    pub available: bool,
    /// Crate responsible for the module.
    pub provider: String,
    pub problems: u64,
    pub bytes: u64,
    pub duration_ms: u64,
    /// `ok`, `error` or `unavailable`.
    pub status: String,
    pub error: Option<String>,
    pub fixed: u64,
    pub failed: u64,
    pub bytes_freed: u64,
}

/// One finding, flattened for stable JSON.
#[derive(Debug, Clone, Serialize)]
pub struct ItemView {
    pub id: String,
    pub module: String,
    pub module_name: String,
    pub title: String,
    pub description: String,
    pub path: Option<String>,
    pub size: u64,
    pub risk: String,
    pub fixable: bool,
    pub action: String,
    pub metadata: BTreeMap<String, String>,
}

impl ItemView {
    pub fn from_problem(item: &ProblemItem) -> Self {
        Self {
            id: item.id.clone(),
            module: item.module.key().to_string(),
            module_name: module_name(item.module).to_string(),
            title: item.title.clone(),
            description: item.description.clone(),
            path: item
                .path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            size: item.size,
            risk: item.risk.label().to_string(),
            fixable: item.fixable,
            action: action_name(&item.action),
            metadata: item.metadata.clone(),
        }
    }
}

/// Aggregate summary shared by every command.
#[derive(Debug, Clone, Serialize)]
pub struct SummaryReport {
    pub command: String,
    /// `ok`, `partial`, `dry_run`, `applied`, `unavailable` or `error`.
    pub status: String,
    pub dry_run: bool,
    pub deep: bool,
    pub module_count: usize,
    pub available_count: usize,
    pub unavailable_count: usize,
    pub problems: u64,
    pub bytes: u64,
    pub fixed: u64,
    pub failed: u64,
    pub bytes_freed: u64,
    pub unavailable: Vec<String>,
    pub warnings: Vec<String>,
    pub backup_ids: Vec<String>,
    pub duration_ms: u64,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

impl SummaryReport {
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            status: "ok".into(),
            dry_run: false,
            deep: false,
            module_count: 0,
            available_count: 0,
            unavailable_count: 0,
            problems: 0,
            bytes: 0,
            fixed: 0,
            failed: 0,
            bytes_freed: 0,
            unavailable: Vec::new(),
            warnings: Vec::new(),
            backup_ids: Vec::new(),
            duration_ms: 0,
            started_at: None,
            finished_at: None,
        }
    }
}

/// The JSON shape used by `scan`, `clean`, `privacy scan` and `privacy clean`.
#[derive(Debug, Clone, Serialize)]
pub struct ScanPayload {
    pub summary: SummaryReport,
    pub modules: Vec<ModuleReport>,
    pub items: Vec<ItemView>,
    pub problems: u64,
    pub bytes: u64,
    pub total_problems: u64,
    pub total_bytes: u64,
}

impl ScanPayload {
    pub fn new(summary: SummaryReport, modules: Vec<ModuleReport>, items: Vec<ItemView>) -> Self {
        let problems = summary.problems;
        let bytes = summary.bytes;
        Self {
            summary,
            modules,
            items,
            problems,
            bytes,
            total_problems: problems,
            total_bytes: bytes,
        }
    }
}

/// One subprocess outcome.
#[derive(Debug, Clone)]
pub struct CommandResult {
    pub code: i32,
    pub human: String,
    pub json: Value,
}

impl CommandResult {
    pub fn new(code: i32, human: impl Into<String>, json: Value) -> Self {
        Self {
            code,
            human: human.into(),
            json,
        }
    }

    pub fn ok(human: impl Into<String>, json: Value) -> Self {
        Self::new(EXIT_OK, human, json)
    }

    /// Report a command or module that is not present in this build.
    pub fn unavailable(command: &str, message: impl Into<String>, extra: Value) -> Self {
        let message = message.into();
        let mut value = serde_json::json!({
            "summary": {
                "command": command,
                "status": "unavailable",
                "available": false,
                "message": message,
            },
            "modules": [],
            "items": [],
            "error": message,
        });
        if let (Value::Object(target), Value::Object(extra)) = (&mut value, extra) {
            for (key, item) in extra {
                target.insert(key, item);
            }
        }
        Self::new(crate::EXIT_UNAVAILABLE, message, value)
    }
}

/// English names used by the report and the table. These are deliberately
/// static: a missing `Language/*.lng` file must never change machine output.
pub fn module_name(id: ModuleId) -> &'static str {
    match id {
        ModuleId::JunkFilesClean => "Junk File Clean",
        ModuleId::RegistryFix => "Registry Clean",
        ModuleId::RegistryDefrag => "Registry Defrag",
        ModuleId::MalwareRemoval => "Malware Removal",
        ModuleId::PrivacySweep => "Privacy Sweep",
        ModuleId::ShortcutFix => "Shortcut Fix",
        ModuleId::SoftwareHealth => "Software Health",
        ModuleId::InternetBoost => "Internet Boost",
        ModuleId::SystemOptimization => "System Optimization",
        ModuleId::DiskDefrag => "Disk Optimization",
        ModuleId::DiskCheck => "Disk Check",
        ModuleId::HardwareHealth => "Hardware Health",
        ModuleId::VulnerabilityFix => "Vulnerability Fix",
        ModuleId::SystemSecurity => "Antivirus Protection",
        ModuleId::InternetSecurity => "Firewall",
        ModuleId::Reinforce => "Security Reinforce",
        ModuleId::StartupOptimize => "Startup Optimize",
        ModuleId::DriverUpdater => "Driver Updater",
        ModuleId::SoftwareUpdater => "Software Updater",
        ModuleId::RamClean => "RAM Clean",
        ModuleId::BrowserClean => "Browser Clean",
        ModuleId::PluginClean => "Plugin Clean",
    }
}

pub fn action_name(action: &FixAction) -> String {
    match action {
        FixAction::DeleteFile => "delete_file".into(),
        FixAction::DeleteDirectory => "delete_directory".into(),
        FixAction::EmptyRecycleBin => "empty_recycle_bin".into(),
        FixAction::DeleteRegistryKey => "delete_registry_key".into(),
        FixAction::DeleteRegistryValue => "delete_registry_value".into(),
        FixAction::SetRegistryValue { .. } => "set_registry_value".into(),
        FixAction::DisableStartupItem => "disable_startup_item".into(),
        FixAction::EnableStartupItem => "enable_startup_item".into(),
        FixAction::StopService => "stop_service".into(),
        FixAction::DisableService => "disable_service".into(),
        FixAction::RepairShortcut { .. } => "repair_shortcut".into(),
        FixAction::RunCommand { .. } => "run_command".into(),
        FixAction::Custom { handler } => format!("custom:{handler}"),
        FixAction::Noop => "noop".into(),
    }
}

pub fn module_report(result: &ScanResult, available: bool, provider: &str) -> ModuleReport {
    let unavailable = result
        .error
        .as_deref()
        .is_some_and(|error| error.contains("not available in this build"));
    let status = if unavailable {
        "unavailable"
    } else if result.error.is_some() {
        "error"
    } else {
        "ok"
    };
    ModuleReport {
        id: result.module.key().to_string(),
        name: module_name(result.module).to_string(),
        category: result.module.category().key().to_string(),
        available,
        provider: provider.to_string(),
        problems: result.problems,
        bytes: result.bytes,
        duration_ms: result.duration_ms,
        status: status.to_string(),
        error: result.error.clone(),
        fixed: 0,
        failed: 0,
        bytes_freed: 0,
    }
}

pub fn json_pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
}

fn shorten(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max.saturating_sub(1)).collect();
    out.push('~');
    out
}

fn mode_label(summary: &SummaryReport) -> &'static str {
    if summary.command.ends_with("scan") {
        "read-only scan"
    } else if summary.dry_run {
        "DRY RUN (no changes; pass --yes to apply)"
    } else {
        "APPLY"
    }
}

/// Render the `scan`/`clean` family.
///
/// `edition` is retained in the signature for API compatibility but is never
/// shown: AegisCare has no paid tiers or feature gates. `language` is the
/// configured UI language.
pub fn render_scan(payload: &ScanPayload, _edition: &str, language: &str) -> String {
    use std::fmt::Write as _;

    let summary = &payload.summary;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} - {}",
        asc_core::APP_NAME,
        asc_core::APP_VERSION,
        summary.command
    );
    let _ = writeln!(out, "{}", asc_core::APP_TAGLINE);
    let _ = writeln!(
        out,
        "Open source · offline  Language: {language}  Deep: {}  Mode: {}",
        if summary.deep { "yes" } else { "no" },
        mode_label(summary)
    );

    if !payload.modules.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{:<22} {:<24} {:>9} {:>10} {:>7}  {:<11} {}",
            "module", "name", "problems", "bytes", "time", "status", "provider"
        );
        for module in &payload.modules {
            let _ = writeln!(
                out,
                "{:<22} {:<24} {:>9} {:>10} {:>7}  {:<11} {}",
                shorten(&module.id, 22),
                shorten(&module.name, 24),
                module.problems,
                human_size(module.bytes),
                format_duration_ms(module.duration_ms),
                module.status,
                module.provider
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Total: {} problems, {} in {} modules ({})",
        summary.problems,
        human_size(summary.bytes),
        summary.module_count,
        format_duration_ms(summary.duration_ms)
    );
    if summary.unavailable_count > 0 {
        let _ = writeln!(
            out,
            "Build coverage: {} available, {} not available in this build",
            summary.available_count, summary.unavailable_count
        );
        if !summary.unavailable.is_empty() {
            let _ = writeln!(out, "Unavailable: {}", summary.unavailable.join(", "));
        }
    }

    if is_fix_command(&summary.command) {
        let _ = writeln!(out);
        if summary.dry_run {
            let _ = writeln!(
                out,
                "Fix: dry run - {} items would be fixed, {} would be freed. Pass --yes to apply.",
                summary.fixed,
                human_size(summary.bytes_freed)
            );
        } else {
            let _ = writeln!(
                out,
                "Fix: {} items fixed, {} freed, {} failed.",
                summary.fixed,
                human_size(summary.bytes_freed),
                summary.failed
            );
            if !summary.backup_ids.is_empty() {
                let _ = writeln!(out, "Backup: {}", summary.backup_ids.join(", "));
            }
        }
    }

    for warning in &summary.warnings {
        let _ = writeln!(out, "Warning: {warning}");
    }
    for module in &payload.modules {
        if let Some(error) = &module.error {
            if module.status == "error" {
                let _ = writeln!(out, "Error [{}]: {error}", module.id);
            }
        }
    }

    if !payload.items.is_empty() {
        let _ = writeln!(out);
        let shown = payload.items.len().min(10);
        let _ = writeln!(
            out,
            "Findings (showing {shown} of {}):",
            payload.items.len()
        );
        for item in payload.items.iter().take(shown) {
            let location = item
                .path
                .as_deref()
                .map(|path| format!(" - {path}"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  [{}] {} ({}, {}){}",
                item.module,
                shorten(&item.title, 80),
                human_size(item.size),
                item.risk,
                location
            );
        }
        if payload.items.len() > shown {
            let _ = writeln!(out, "  ... {} more", payload.items.len() - shown);
        }
    }

    out
}

fn is_fix_command(command: &str) -> bool {
    command.ends_with("clean") || command.ends_with("fix") || command.ends_with("defrag")
}

/// Render a small key/value block used by `doctor`, `report` and `update`.
pub fn render_fields(title: &str, fields: &[(impl AsRef<str>, impl AsRef<str>)]) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "{title}");
    let width = fields
        .iter()
        .map(|(key, _)| key.as_ref().chars().count())
        .max()
        .unwrap_or(0)
        .min(24);
    for (key, value) in fields {
        let _ = writeln!(
            out,
            "  {:<width$}  {}",
            key.as_ref(),
            value.as_ref(),
            width = width
        );
    }
    out
}

/// Format a list for one-line human output.
pub fn join_list(values: &[String]) -> String {
    if values.is_empty() {
        "-".into()
    } else {
        values.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::model::{ProblemItem, Risk};

    fn sample_payload() -> ScanPayload {
        let item = ProblemItem::new(ModuleId::JunkFilesClean, "Temp file")
            .with_path("/tmp/asc-rs/junk.tmp")
            .with_size(1536)
            .with_risk(Risk::Low)
            .with_action(FixAction::DeleteFile);
        let result = ScanResult {
            module: ModuleId::JunkFilesClean,
            items: vec![item.clone()],
            problems: 1,
            bytes: 1536,
            duration_ms: 4,
            deep: false,
            error: None,
        };
        let mut summary = SummaryReport::new("scan");
        summary.problems = 1;
        summary.bytes = 1536;
        summary.module_count = 1;
        summary.available_count = 1;
        summary.duration_ms = 4;
        ScanPayload::new(
            summary,
            vec![module_report(&result, true, "asc-clean")],
            vec![ItemView::from_problem(&item)],
        )
    }

    #[test]
    fn scan_payload_has_stable_top_level_shape() {
        let payload = sample_payload();
        let value = serde_json::to_value(&payload).unwrap();
        for key in ["summary", "modules", "items", "problems", "bytes"] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["problems"], 1);
        assert_eq!(value["total_bytes"], 1536);
        assert_eq!(value["modules"][0]["id"], "wmJunkFilesClean");
        assert_eq!(value["items"][0]["action"], "delete_file");
    }

    #[test]
    fn human_report_contains_counts_and_mode() {
        let text = render_scan(&sample_payload(), "open", "English");
        assert!(text.contains("AegisCare 1.0.0"));
        assert!(text.contains("Clean · Optimize · Protect"));
        assert!(text.contains("Open source · offline"));
        assert!(text.contains("read-only scan"));
        assert!(text.contains("Total: 1 problems"));
        assert!(text.contains("wmJunkFilesClean"));
        assert!(text.contains("Findings"));
        for forbidden in ["Advanced SystemCare", "PRO", "Trial", "licence", "license"] {
            assert!(
                !text.contains(forbidden),
                "human report still contains {forbidden:?}:\n{text}"
            );
        }
    }

    #[test]
    fn module_names_are_english_and_stable() {
        for id in ModuleId::ALL {
            assert!(!module_name(id).is_empty());
        }
        assert_eq!(module_name(ModuleId::JunkFilesClean), "Junk File Clean");
    }
}
