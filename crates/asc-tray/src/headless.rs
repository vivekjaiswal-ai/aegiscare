//! Deterministic headless tray loop.
//!
//! Used on non-Windows targets, when `TrayOptions::headless` is set, and by the
//! tests.  It prints the same menu the native tray builds and consumes a
//! scripted list of [`TrayEvent`]s.  `ASC_TRAY_SCRIPT` accepts comma, semicolon
//! or whitespace separated tokens such as `scan,tick,turbo,exit` or numeric
//! menu ids (`2,4,7`).  Without the variable a single tick followed by quit is
//! run, so `aegis tray` never blocks a CI job.

use std::io::{self, Write};

use asc_core::{AppPaths, Edition, Result};

use crate::controller::{TrayAction, TrayController, TrayEvent};
use crate::menu::MenuId;
use crate::notification::Notification;
use crate::TrayOptions;

/// Everything the scripted loop observed; useful for tests and `--json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrayRunReport {
    pub actions: Vec<TrayAction>,
    pub notifications: Vec<Notification>,
    pub tooltip: String,
    pub exit_requested: bool,
}

/// Run the headless loop on stdout using `ASC_TRAY_SCRIPT` (or the default
/// `Tick`, `Quit` script).
pub fn run_tray_headless(options: &TrayOptions) -> Result<TrayRunReport> {
    let events = script_from_env();
    let mut stdout = io::stdout().lock();
    run_with_events(options, events, &mut stdout)
}

/// Run the headless loop with an explicit event list and output writer.
pub fn run_with_events<W, I>(options: &TrayOptions, events: I, out: &mut W) -> Result<TrayRunReport>
where
    W: Write,
    I: IntoIterator<Item = TrayEvent>,
{
    let paths = AppPaths::native();
    let edition = Edition::detect(&paths);
    let mut controller = TrayController::new(options.clone(), paths, edition);
    let mut report = TrayRunReport::default();

    let _ = writeln!(
        out,
        "{} {} tray · {} (headless)",
        asc_core::APP_NAME,
        asc_core::APP_VERSION,
        asc_core::APP_TAGLINE
    );
    let _ = writeln!(
        out,
        "start_minimized={} notifications={}",
        options.start_minimized, options.show_notifications
    );
    for menu in controller.menu() {
        let _ = writeln!(out, "menu[{}] {}", menu.id(), menu.label());
    }

    if !options.start_minimized {
        let outcome = controller.startup()?;
        collect_actions(&mut controller, out, &mut report);
        if outcome.exit {
            report.exit_requested = true;
        }
    }

    for event in events {
        let outcome = controller.handle_event(event)?;
        match event {
            TrayEvent::Menu(id) => match MenuId::from_id(id) {
                Some(menu) => {
                    let _ = writeln!(out, "menu[{}] {} selected", menu.id(), menu.label());
                }
                None => {
                    let _ = writeln!(out, "menu[{id}] unknown");
                }
            },
            TrayEvent::Tick => {
                let _ = writeln!(out, "tick: {}", controller.tooltip());
            }
            TrayEvent::Quit => {
                let _ = writeln!(out, "quit");
            }
        }
        collect_actions(&mut controller, out, &mut report);
        for notification in controller.take_notifications() {
            let _ = writeln!(
                out,
                "notify[{}] {} — {}",
                notification.level.as_str(),
                notification.title,
                notification.body
            );
            report.notifications.push(notification);
        }
        if outcome.exit || controller.should_exit() {
            report.exit_requested = true;
            break;
        }
    }

    report.tooltip = controller.tooltip();
    Ok(report)
}

/// Convenience wrapper for tests that do not need the printed transcript.
pub fn run_scripted<I>(options: &TrayOptions, events: I) -> Result<TrayRunReport>
where
    I: IntoIterator<Item = TrayEvent>,
{
    let mut sink = io::sink();
    run_with_events(options, events, &mut sink)
}

fn collect_actions<W: Write>(
    controller: &mut TrayController,
    out: &mut W,
    report: &mut TrayRunReport,
) {
    for action in controller.drain_actions() {
        let _ = writeln!(out, "action: {}", action.describe());
        report.actions.push(action);
    }
}

/// Build an event list from `ASC_TRAY_SCRIPT`.
pub fn script_from_env() -> Vec<TrayEvent> {
    match std::env::var("ASC_TRAY_SCRIPT") {
        Ok(script) => parse_script(&script),
        Err(_) => vec![TrayEvent::Tick, TrayEvent::Quit],
    }
}

/// Parse a scripted list: `scan,tick,4,quit`, whitespace/newlines and `;` are
/// equivalent separators.  Unknown tokens are ignored so a typo cannot hang
/// the loop.
pub fn parse_script(script: &str) -> Vec<TrayEvent> {
    script
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter(|token| !token.is_empty())
        .filter_map(parse_token)
        .collect()
}

fn parse_token(token: &str) -> Option<TrayEvent> {
    let token = token.trim();
    match token.to_ascii_lowercase().as_str() {
        "tick" | "timer" => return Some(TrayEvent::Tick),
        "quit" | "q" => return Some(TrayEvent::Quit),
        _ => {}
    }
    let menu_token = token
        .strip_prefix("menu:")
        .or_else(|| token.strip_prefix("menu="))
        .unwrap_or(token);
    MenuId::parse(menu_token).map(TrayEvent::menu)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_headless_loop_prints_and_collects_actions() {
        let options = TrayOptions {
            show_notifications: true,
            start_minimized: true,
            open_page: None,
            headless: true,
        };
        let events = vec![
            TrayEvent::Menu(MenuId::Scan.id()),
            TrayEvent::Menu(MenuId::TurboBoost.id()),
            TrayEvent::Tick,
            TrayEvent::Quit,
        ];
        let mut output = Vec::new();
        let report = run_with_events(&options, events, &mut output).unwrap();
        assert_eq!(
            report.actions,
            vec![TrayAction::Scan, TrayAction::TurboBoost { enabled: true }]
        );
        assert!(report.exit_requested);
        assert!(report.tooltip.starts_with("AegisCare · PC Health "));

        let transcript = String::from_utf8(output).unwrap();
        assert!(transcript.contains("AegisCare 1.0.0 tray"));
        assert!(transcript.contains("Dashboard"));
        assert!(transcript.contains("menu[2] Smart Scan selected"));
        assert!(transcript.contains("action: smart scan"));
        assert!(transcript.contains("action: speed up on"));
        assert!(transcript.contains("tick: AegisCare · PC Health "));
        assert!(transcript.contains("quit"));
        for forbidden in ["Advanced SystemCare", "PRO", "Trial", "licence"] {
            assert!(
                !transcript.contains(forbidden),
                "transcript contains {forbidden:?}:\n{transcript}"
            );
        }
    }

    #[test]
    fn script_parser_accepts_names_ids_and_separators() {
        assert_eq!(
            parse_script("smart scan, 4;tick\nquit"),
            vec![
                TrayEvent::Menu(MenuId::SmartScan.id()),
                TrayEvent::Menu(MenuId::SpeedUp.id()),
                TrayEvent::Tick,
                TrayEvent::Quit,
            ]
        );
        assert_eq!(
            parse_script("menu:settings menu=protect"),
            vec![
                TrayEvent::Menu(MenuId::Settings.id()),
                TrayEvent::Menu(MenuId::Protect.id()),
            ]
        );
        assert!(parse_script("bogus").is_empty());
    }

    #[test]
    fn exit_menu_stops_the_loop() {
        let options = TrayOptions {
            show_notifications: false,
            start_minimized: true,
            open_page: None,
            headless: true,
        };
        let report = run_scripted(
            &options,
            vec![
                TrayEvent::Menu(MenuId::Exit.id()),
                TrayEvent::Menu(MenuId::Scan.id()),
            ],
        )
        .unwrap();
        assert_eq!(report.actions, vec![TrayAction::Exit]);
        assert!(report.exit_requested);
    }
}
