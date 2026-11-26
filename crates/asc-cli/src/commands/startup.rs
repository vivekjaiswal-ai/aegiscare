//! `aegis startup list|disable|enable`.
//!
//! Startup entries are enumerated by `asc-startup` from the platform or the
//! JSON simulation. `disable`/`enable` are dry-run by default and write a
//! backup manifest before changing anything.

use asc_core::model::ModuleId;
use asc_startup::{StartupDatabase, StartupItem, StartupManager, StartupScanner};
use serde_json::json;

use crate::cli::StartupCommand;
use crate::commands::{AppContext, CommandResult};
use crate::output::render_fields;

pub fn run(app: &AppContext, command: &StartupCommand) -> anyhow::Result<CommandResult> {
    match command {
        StartupCommand::List => list(app),
        StartupCommand::Disable(args) => toggle(app, &args.name, false, args.dry_run),
        StartupCommand::Enable(args) => toggle(app, &args.name, true, args.dry_run),
    }
}

fn list(app: &AppContext) -> anyhow::Result<CommandResult> {
    let ctx = app.scan_context(false, true, vec![ModuleId::StartupOptimize]);
    let scanner = StartupScanner::new();
    let items = scanner.enumerate(&ctx)?;
    let database = StartupDatabase::open(&ctx.paths);
    let rows: Vec<serde_json::Value> = items
        .iter()
        .map(|item| {
            let assessment = database.assess(item);
            json!({
                "name": item.name,
                "command": item.command,
                "args": item.args,
                "location": item.location.key(),
                "location_label": item.location.label(),
                "enabled": item.enabled,
                "publisher": item.publisher,
                "file_exists": item.file_exists,
                "signed": item.signed,
                "impact": item.impact.key(),
                "impact_label": item.impact.label(),
                "source": item.source.key(),
                "recommendation": assessment.recommendation.key(),
                "recommendation_label": assessment.recommendation.label(),
                "reason": assessment.reason,
            })
        })
        .collect();
    let human = render_list(&rows);
    let json = json!({
        "summary": {
            "command": "startup list",
            "status": "ok",
            "count": rows.len(),
            "enabled": items.iter().filter(|item| item.enabled).count(),
            "disabled": items.iter().filter(|item| !item.enabled).count(),
        },
        "items": rows,
        "modules": [{
            "id": "wmStartupOptimize",
            "name": "Startup Optimize",
            "available": true,
            "provider": "asc-startup",
        }],
    });
    Ok(CommandResult::ok(human, json))
}

fn toggle(
    app: &AppContext,
    name: &str,
    enable: bool,
    dry_run_flag: bool,
) -> anyhow::Result<CommandResult> {
    let command = if enable {
        "startup enable"
    } else {
        "startup disable"
    };
    let dry_run = dry_run_flag || !app.yes;
    let ctx = app.scan_context(false, true, vec![ModuleId::StartupOptimize]);
    let scanner = StartupScanner::new();
    let items = scanner.enumerate(&ctx)?;
    let Some(item) = find_item(&items, name) else {
        anyhow::bail!(
            "startup entry '{name}' not found ({} entries: {})",
            items.len(),
            items
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    };

    let fix_ctx = app.fix_context(dry_run, app.config.backup_before_fix);
    if !dry_run {
        app.prepare_mutation()?;
    }
    let manager = StartupManager::new();
    let change = if enable {
        manager.enable(item, &fix_ctx)?
    } else {
        manager.disable(item, &fix_ctx)?
    };
    let status = if dry_run {
        "dry_run"
    } else if change.changed {
        "applied"
    } else {
        "noop"
    };
    let human = render_fields(
        &format!(
            "{} {} - {command}\n{}",
            asc_core::APP_NAME,
            asc_core::APP_VERSION,
            asc_core::APP_TAGLINE
        ),
        &[
            ("name", item.name.clone()),
            ("command", item.command.clone()),
            ("location", item.location.label().to_string()),
            ("enabled", item.enabled.to_string()),
            (
                "mode",
                if dry_run { "dry run" } else { "apply" }.to_string(),
            ),
            ("changed", change.changed.to_string()),
            ("message", change.message.clone()),
            (
                "backup",
                change.backup_id.clone().unwrap_or_else(|| "-".to_string()),
            ),
        ],
    );
    let json = json!({
        "summary": {
            "command": command,
            "status": status,
            "dry_run": dry_run,
            "name": item.name,
            "changed": change.changed,
            "backup_id": change.backup_id,
        },
        "change": change,
        "item": item,
        "modules": [{
            "id": "wmStartupOptimize",
            "name": "Startup Optimize",
            "available": true,
            "provider": "asc-startup",
        }],
    });
    Ok(CommandResult::ok(human, json))
}

fn find_item<'a>(items: &'a [StartupItem], name: &str) -> Option<&'a StartupItem> {
    let needle = name.trim();
    items
        .iter()
        .find(|item| item.name.eq_ignore_ascii_case(needle))
        .or_else(|| {
            let needle = needle.to_ascii_lowercase();
            items
                .iter()
                .find(|item| item.name.to_ascii_lowercase().contains(&needle))
        })
}

fn render_list(rows: &[serde_json::Value]) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} - startup list",
        asc_core::APP_NAME,
        asc_core::APP_VERSION
    );
    let _ = writeln!(out, "{}", asc_core::APP_TAGLINE);
    let _ = writeln!(out, "Entries: {}", rows.len());
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<32} {:<8} {:<20} {:<12} {}",
        "name", "enabled", "location", "impact", "publisher"
    );
    for row in rows {
        let name = row["name"].as_str().unwrap_or("-");
        let enabled = row["enabled"].as_bool().unwrap_or(false);
        let location = row["location_label"].as_str().unwrap_or("-");
        let impact = row["impact_label"].as_str().unwrap_or("-");
        let publisher = row["publisher"].as_str().unwrap_or("-");
        let _ = writeln!(
            out,
            "{:<32} {:<8} {:<20} {:<12} {}",
            truncate(name, 32),
            if enabled { "yes" } else { "no" },
            truncate(location, 20),
            impact,
            publisher
        );
    }
    out
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        let mut out: String = value.chars().take(max.saturating_sub(1)).collect();
        out.push('~');
        out
    }
}
