//! `aegis doctor`: toolchain, paths, edition, language, database and module
//! diagnostics. Intended to be pasted into bug reports.

use std::process::Command;

use serde_json::json;

use crate::commands::{AppContext, CommandResult};
use crate::output::join_list;

pub fn run(app: &AppContext) -> anyhow::Result<CommandResult> {
    let rustc = tool_version("rustc");
    let cargo = tool_version("cargo");
    let os = format!("{} {}", std::env::consts::OS, std::env::consts::ARCH);
    let modules = app.module_catalog();
    let available: Vec<String> = modules
        .iter()
        .filter(|module| module.available)
        .map(|module| module.id.clone())
        .collect();
    let unavailable: Vec<String> = modules
        .iter()
        .filter(|module| !module.available)
        .map(|module| format!("{} ({})", module.id, module.provider))
        .collect();
    let languages = app.languages();
    let database = app.database_status();
    let backup = app.backup_status();
    let config_exists = app.paths.main_ini().exists();
    let reference_read_only = app.uses_reference();
    let reference_detail = app.reference_note().unwrap_or_else(|| {
        if app.guard_mutation().is_ok() {
            "ok (reference/ is read-only)".to_string()
        } else {
            "refused: install/data path is inside reference/".to_string()
        }
    });

    let checks = json!([
        check("rustc", &rustc),
        check("cargo", &cargo),
        check("os", &os),
        check(
            "install dir",
            &format!(
                "{} ({})",
                app.paths.install_dir.display(),
                if app.paths.install_dir.exists() {
                    "exists"
                } else {
                    "missing"
                }
            )
        ),
        check(
            "data dir",
            &format!(
                "{} ({})",
                app.paths.data_dir.display(),
                if app.paths.data_dir.exists() {
                    "exists"
                } else {
                    "missing"
                }
            )
        ),
        check(
            "config",
            &format!(
                "{} ({})",
                app.paths.main_ini().display(),
                if config_exists { "loaded" } else { "defaults" }
            )
        ),
        check("licensing", "Open source · offline"),
        check(
            "language",
            &format!(
                "{} ({} language file(s))",
                app.config.language,
                languages.len()
            )
        ),
        check("database", &database.detail),
        check("backup dir", &backup.detail),
        check("reference guard", &reference_detail),
    ]);

    let summary = json!({
        "command": "doctor",
        "status": "ok",
        "product": asc_core::APP_NAME,
        "version": asc_core::APP_VERSION,
        "cli_version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "family": std::env::consts::FAMILY,
        "licensing": "Open source · offline",
        "open_source": true,
        "language": app.config.language,
        "language_files": languages.len(),
        "module_count": modules.len(),
        "available_modules": available.len(),
        "unavailable_modules": unavailable.len(),
        "backup_writable": backup.writable,
        "reference_read_only": reference_read_only,
        "allow_reference": app.allow_reference,
        "reference_guard": reference_detail,
    });

    let json = json!({
        "summary": summary,
        "checks": checks,
        "toolchain": {"rustc": rustc, "cargo": cargo},
        "paths": app.paths_json(),
        "config": app.config_json(),
        "database": database,
        "backup": backup,
        "modules": modules,
        "available": available,
        "unavailable": unavailable,
        "languages": languages,
    });

    let human = render(
        app,
        &rustc,
        &cargo,
        &os,
        &available,
        &unavailable,
        &languages,
        &database,
        &backup,
        config_exists,
        &reference_detail,
    );
    Ok(CommandResult::ok(human, json))
}

fn check(name: &str, detail: &str) -> serde_json::Value {
    json!({
        "name": name,
        "status": if detail.contains("missing") || detail.contains("failed") || detail.contains("refused") {
            "warn"
        } else {
            "ok"
        },
        "detail": detail,
    })
}

fn tool_version(program: &str) -> String {
    match Command::new(program).arg("--version").output() {
        Ok(output) if output.status.success() => {
            let text = if output.stdout.is_empty() {
                output.stderr
            } else {
                output.stdout
            };
            String::from_utf8_lossy(&text).trim().to_string()
        }
        Ok(output) => format!("{program} exited with {}", output.status),
        Err(error) => format!("{program} not found ({error})"),
    }
}

#[allow(clippy::too_many_arguments)]
fn render(
    app: &AppContext,
    rustc: &str,
    cargo: &str,
    os: &str,
    available: &[String],
    unavailable: &[String],
    languages: &[String],
    database: &crate::facade::DatabaseStatus,
    backup: &crate::facade::BackupStatus,
    config_exists: bool,
    reference_detail: &str,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} - doctor",
        asc_core::APP_NAME,
        asc_core::APP_VERSION
    );
    let _ = writeln!(out, "{}", asc_core::APP_TAGLINE);
    let rows: [(&str, String); 14] = [
        ("rustc", rustc.to_string()),
        ("cargo", cargo.to_string()),
        ("os", os.to_string()),
        ("cli", env!("CARGO_PKG_VERSION").to_string()),
        ("open source", "Open source · offline".to_string()),
        ("language", app.config.language.clone()),
        (
            "language files",
            format!("{} [{}]", languages.len(), join_list(languages)),
        ),
        (
            "install dir",
            format!(
                "{} ({})",
                app.paths.install_dir.display(),
                if app.paths.install_dir.exists() {
                    "exists"
                } else {
                    "missing"
                }
            ),
        ),
        (
            "data dir",
            format!(
                "{} ({})",
                app.paths.data_dir.display(),
                if app.paths.data_dir.exists() {
                    "exists"
                } else {
                    "missing"
                }
            ),
        ),
        (
            "config",
            format!(
                "{} ({})",
                app.paths.main_ini().display(),
                if config_exists { "loaded" } else { "defaults" }
            ),
        ),
        (
            "database",
            format!("{} ({})", database.path, database.detail),
        ),
        (
            "backup dir",
            format!(
                "{} (writable={}, {})",
                backup.path, backup.writable, backup.detail
            ),
        ),
        (
            "modules",
            format!(
                "{} total: {} available, {} not available in this build",
                available.len() + unavailable.len(),
                available.len(),
                unavailable.len()
            ),
        ),
        ("reference guard", reference_detail.to_string()),
    ];
    for (key, value) in rows {
        let _ = writeln!(out, "  {:<16}  {value}", key);
    }
    if !available.is_empty() {
        let _ = writeln!(out, "  {:<16}  {}", "available", join_list(available));
    }
    if !unavailable.is_empty() {
        let _ = writeln!(out, "  {:<16}  {}", "unavailable", join_list(unavailable));
    }
    out
}
