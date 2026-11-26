//! `aegis report`: configuration, history, health, backups and module coverage.

use asc_core::util::human_size;
use serde_json::json;

use crate::cli::ReportArgs;
use crate::commands::{AppContext, CommandResult};
use crate::output::{join_list, module_name};

pub fn run(app: &AppContext, args: &ReportArgs) -> anyhow::Result<CommandResult> {
    let health = app.health();
    let history = app.history(args.limit);
    let backups = app.backups();
    let modules = app.module_catalog();
    let available = modules.iter().filter(|module| module.available).count();
    let unavailable = modules.len() - available;
    let languages = app.languages();
    let database = app.database_status();
    let generated_at = chrono::Utc::now();
    let config_exists = app.paths.main_ini().exists();

    let history_json: Vec<serde_json::Value> = history
        .iter()
        .map(|entry| {
            json!({
                "kind": entry.kind.as_str(),
                "timestamp": entry.timestamp.to_rfc3339(),
                "module": entry.module.map(|module| module.key()),
                "problems": entry.problems,
                "bytes": entry.bytes,
                "fixed": entry.fixed,
                "failed": entry.failed,
                "deep": entry.deep,
                "backup_id": entry.backup_id,
            })
        })
        .collect();

    let summary = json!({
        "command": "report",
        "status": "ok",
        "product": asc_core::APP_NAME,
        "version": asc_core::APP_VERSION,
        "cli_version": env!("CARGO_PKG_VERSION"),
        "licensing": "Open source · offline",
        "open_source": true,
        "language": app.config.language,
        "install_dir": app.paths.install_dir.display().to_string(),
        "data_dir": app.paths.data_dir.display().to_string(),
        "generated_at": generated_at.to_rfc3339(),
        "history_rows": history_json.len(),
        "backups": backups.len(),
        "available_modules": available,
        "unavailable_modules": unavailable,
        "language_files": languages.len(),
        "reference_read_only": app.uses_reference(),
        "allow_reference": app.allow_reference,
    });

    let json = json!({
        "summary": summary,
        "paths": app.paths_json(),
        "config": app.config_json(),
        "health": health,
        "history": history_json,
        "backups": backups,
        "modules": modules,
        "database": database,
        "languages": languages,
    });

    let human = render(
        app,
        &history,
        &backups,
        &modules,
        available,
        unavailable,
        config_exists,
    );
    Ok(CommandResult::ok(human, json))
}

fn render(
    app: &AppContext,
    history: &[asc_db::HistoryEntry],
    backups: &[asc_clean::BackupManifest],
    modules: &[crate::facade::ModuleInfo],
    available: usize,
    unavailable: usize,
    config_exists: bool,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} - report",
        asc_core::APP_NAME,
        asc_core::APP_VERSION
    );
    let _ = writeln!(out, "{}", asc_core::APP_TAGLINE);
    let _ = writeln!(
        out,
        "Open source · offline  Language: {}  Generated: {}",
        app.config.language,
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%SZ")
    );
    let _ = writeln!(out, "Install: {}", app.paths.install_dir.display());
    let _ = writeln!(out, "Data:    {}", app.paths.data_dir.display());
    let _ = writeln!(
        out,
        "Config:  {} ({})",
        app.paths.main_ini().display(),
        if config_exists { "loaded" } else { "defaults" }
    );
    let database = app.database_status();
    let _ = writeln!(out, "Database:{} ({})", database.path, database.detail);
    if let Some(note) = app.reference_note() {
        let _ = writeln!(out, "Reference: {note}");
    }

    let health = app.health();
    let _ = writeln!(
        out,
        "Health:  {}{}",
        health.level,
        health
            .last_update
            .map(|time| format!(
                " (By {} at {})",
                if health.by.is_empty() {
                    "unknown"
                } else {
                    &health.by
                },
                time.format("%Y-%m-%d %H:%M:%SZ")
            ))
            .unwrap_or_default()
    );
    let _ = writeln!(
        out,
        "Modules: {available} available, {unavailable} not available in this build"
    );
    let unavailable_names: Vec<String> = modules
        .iter()
        .filter(|module| !module.available)
        .map(|module| format!("{} ({})", module.id, module.provider))
        .collect();
    if !unavailable_names.is_empty() {
        let _ = writeln!(out, "  unavailable: {}", join_list(&unavailable_names));
    }
    let available_names: Vec<String> = modules
        .iter()
        .filter(|module| module.available)
        .map(|module| module.name.clone())
        .collect();
    if !available_names.is_empty() {
        let _ = writeln!(out, "  available:   {}", join_list(&available_names));
    }

    let _ = writeln!(out);
    if history.is_empty() {
        let _ = writeln!(out, "History: none recorded yet");
    } else {
        let _ = writeln!(out, "History ({} newest):", history.len());
        for entry in history {
            let module = entry
                .module
                .map(|module| module_name(module).to_string())
                .unwrap_or_else(|| "all modules".into());
            let _ = writeln!(
                out,
                "  {:<4} {}  {:<24} problems={:<6} bytes={:<10} fixed={} failed={}",
                entry.kind.as_str(),
                entry.timestamp.format("%Y-%m-%d %H:%M:%S"),
                module,
                entry.problems,
                human_size(entry.bytes),
                entry.fixed,
                entry.failed
            );
        }
    }

    let _ = writeln!(out);
    if backups.is_empty() {
        let _ = writeln!(out, "Backups: none");
    } else {
        let _ = writeln!(out, "Backups ({}):", backups.len());
        for backup in backups {
            let _ = writeln!(
                out,
                "  {}  {}  {} item(s)  {}",
                backup.id,
                backup.created_at.format("%Y-%m-%d %H:%M:%S"),
                backup.items.len(),
                human_size(backup.total_bytes)
            );
        }
    }
    out
}
