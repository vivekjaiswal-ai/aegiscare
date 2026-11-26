#![cfg_attr(windows, windows_subsystem = "windows")]

//! `AegisService` host entry point.
//!
//! With no arguments it runs as a Windows service (or foreground scheduler on
//! other platforms). `--install`, `--uninstall`, `--console`, `--once` and
//! `--max-ticks` mirror the service control surface.

use asc_core::{AppConfig, AppPaths};
use asc_service::{run_cli, CliArgs, ServiceConfig};

#[cfg(windows)]
fn attach_parent_console_if_cli() {
    if std::env::args_os().nth(1).is_none() {
        return;
    }
    // Attach to the invoking terminal when running interactively
    // (`--console`, `--once`, `--install`, `--uninstall`, `--help`, etc.) so
    // output and errors are not silently swallowed under `windows_subsystem`.
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() {
    #[cfg(windows)]
    attach_parent_console_if_cli();

    let args = match CliArgs::parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(err) => {
            eprintln!("AegisService: {err}");
            std::process::exit(2);
        }
    };
    let paths = AppPaths::native();
    let app_config = AppConfig::load(&paths);
    let data_dir = ServiceConfig::data_dir_for(&paths);
    let config = ServiceConfig::from_app_config(&app_config, data_dir);
    if let Err(err) = run_cli(args, config) {
        eprintln!("AegisService: {err}");
        std::process::exit(1);
    }
}
