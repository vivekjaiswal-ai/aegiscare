#![cfg_attr(windows, windows_subsystem = "windows")]

//! Launcher for the standalone AegisCare GUI binary.
//!
//! `cargo run -p asc-gui -- [--headless] [--page <name>]` works during
//! development; packaged builds use the `aegis-gui` binary name.

use asc_gui::{run, GuiOptions};

fn main() -> eframe::Result<()> {
    let mut options = GuiOptions::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" | "-H" => options.headless = true,
            "--page" | "-p" => {
                if let Some(page) = args.next() {
                    options.page = Some(page);
                }
            }
            "--help" | "-h" => {
                println!(
                    "AegisCare {} - clean | optimize | protect\n\
                     Usage: aegis-gui [--headless] [--page <dashboard|scan|results|clean|process|monitor|speedup|protect|updates|rescue|settings|about>]\n\
                     \n\
                     --headless   run the scripted state machine without opening a window\n\
                     --page NAME  initial page (default: dashboard)",
                    asc_core::APP_VERSION
                );
                return Ok(());
            }
            other if !other.starts_with('-') => options.page = Some(other.to_string()),
            _ => {}
        }
    }
    run(options)
}
