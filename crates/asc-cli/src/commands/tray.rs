//! `aegis tray`: notification-area loop (native on Windows, deterministic
//! headless loop everywhere else).

use asc_tray::TrayOptions;
use serde_json::json;

use crate::cli::TrayArgs;
use crate::commands::{AppContext, CommandResult};

pub fn run(app: &AppContext, args: &TrayArgs) -> anyhow::Result<CommandResult> {
    let headless = args.headless || app.json || cfg!(not(windows));
    let options = TrayOptions {
        headless,
        show_notifications: true,
        start_minimized: true,
        open_page: None,
    };

    if !headless {
        asc_tray::run_tray(options)?;
        return Ok(CommandResult::ok(
            "",
            json!({
                "summary": {
                    "command": "tray",
                    "status": "running",
                    "headless": false,
                },
                "tray": {"mode": "native", "exit_requested": false},
            }),
        ));
    }

    let events = asc_tray::headless::script_from_env();
    let mut transcript = Vec::new();
    let report = asc_tray::headless::run_with_events(&options, events, &mut transcript)?;
    let human = String::from_utf8_lossy(&transcript).into_owned();
    let actions: Vec<String> = report
        .actions
        .iter()
        .map(|action| action.describe())
        .collect();
    let notifications: Vec<serde_json::Value> = report
        .notifications
        .iter()
        .map(|notification| {
            json!({
                "level": notification.level.as_str(),
                "title": notification.title,
                "body": notification.body,
            })
        })
        .collect();
    let json = json!({
        "summary": {
            "command": "tray",
            "status": "ok",
            "headless": true,
            "actions": actions.len(),
            "notifications": notifications.len(),
            "exit_requested": report.exit_requested,
        },
        "tray": {
            "mode": "headless",
            "actions": actions,
            "notifications": notifications,
            "tooltip": report.tooltip,
            "exit_requested": report.exit_requested,
        },
    });
    Ok(CommandResult::ok(human, json))
}
