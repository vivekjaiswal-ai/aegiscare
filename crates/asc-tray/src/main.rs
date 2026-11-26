#![cfg_attr(windows, windows_subsystem = "windows")]

//! `AegisTray` tray entry point.
//!
//! `--headless` runs the deterministic scripted loop (useful on CI and on
//! non-Windows hosts). The native icon/menu loop is compiled on Windows with
//! the `windows-tray` feature.

use asc_tray::{run_tray, TrayOptions};

fn main() {
    let mut options = TrayOptions::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" | "/headless" => options.headless = true,
            "--no-notifications" | "/no-notifications" => options.show_notifications = false,
            "--minimized" | "/minimized" => options.start_minimized = true,
            "--page" | "/page" => {
                if let Some(page) = args.next() {
                    options.open_page = Some(page);
                }
            }
            "--help" | "-h" | "/?" => {
                println!(
                    "{} {} tray · {}\n\
                     Usage: AegisTray [--headless] [--no-notifications] [--minimized] [--page <name>]",
                    asc_core::APP_NAME,
                    asc_core::APP_VERSION,
                    asc_core::APP_TAGLINE
                );
                return;
            }
            _ => {}
        }
    }
    if let Err(err) = run_tray(options) {
        eprintln!("AegisTray: {err}");
        std::process::exit(1);
    }
}
