//! AegisCare tray.
//!
//! The tray owns the notification-area icon, the branded popup menu, the health
//! tooltip refreshed from `HealthLevel.ini`, and the balloon notifications
//! recorded in `AutoSweep.log`/`Display.log`.
//!
//! This crate keeps the same observable surface:
//!
//! * [`run_tray`] starts the native Windows tray (`tray-icon` + winit) or the
//!   deterministic headless loop.
//! * [`TrayController`] contains the platform-independent state machine and is
//!   reusable by tests and the CLI.
//! * [`IpcClient`] exchanges `asc_core::ipc` frames with the service/UI.
//! * [`NotificationCenter`] applies the privacy-tip/scan-reminder/update
//!   cooldowns.
//!
//! The tray never performs destructive work itself: menu actions show/open the
//! main UI and notifications are informational.

pub mod controller;
pub mod headless;
pub mod ipc_client;
pub mod menu;
pub mod notification;
pub mod platform;
pub mod tooltip;

#[cfg(all(windows, feature = "windows-tray"))]
mod win;

use std::path::PathBuf;
use std::process::Command;

use asc_core::{AppPaths, AscError, Edition, Result};
use serde::{Deserialize, Serialize};

pub use controller::{TrayAction, TrayController, TrayEvent, TrayOutcome};
pub use headless::{parse_script, run_scripted, run_tray_headless, TrayRunReport};
pub use ipc_client::{BackoffPolicy, IpcClient, IpcEndpoint};
pub use menu::{MenuCommand, MenuId};
pub use notification::{
    Notification, NotificationAction, NotificationCenter, NotificationLevel, CMD_LAST_FIX_INFO,
    CMD_SCAN, CMD_SCAN_HEALTH, CMD_SETTINGS_NOTIFICATION, CMD_UPDATE, KEY_AUTOCARE_FINISHED,
    KEY_AUTOSWEEP_FINISHED, KEY_FIX_FINISHED, KEY_PRIVACY_TIP, KEY_SCAN_FINISHED,
    KEY_SCAN_REMINDER, KEY_UPDATE_AVAILABLE,
};
pub use tooltip::{format_health_tooltip, format_tooltip, health_label};

/// Named mutex used to enforce a single tray instance on Windows.
pub const TRAY_MUTEX_NAME: &str = r"Local\AegisCareTray";

/// Configuration for [`run_tray`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayOptions {
    /// Show balloon/toast notifications for scan/fix results and tips.
    pub show_notifications: bool,
    /// Start in the notification area instead of opening the main window.
    pub start_minimized: bool,
    /// Page passed to the main UI (`--page <name>`) when it is opened.
    pub open_page: Option<String>,
    /// Force the deterministic headless loop even on Windows.
    pub headless: bool,
}

impl Default for TrayOptions {
    fn default() -> Self {
        Self {
            show_notifications: true,
            start_minimized: true,
            open_page: None,
            headless: false,
        }
    }
}

impl TrayOptions {
    pub fn headless() -> Self {
        Self {
            headless: true,
            ..Self::default()
        }
    }

    pub fn interactive() -> Self {
        Self::default()
    }
}

/// Start the tray.  On Windows this runs the native icon/menu event loop; on
/// other platforms (and when `options.headless` is set) it runs the
/// deterministic scripted loop from `ASC_TRAY_SCRIPT`.
pub fn run_tray(options: TrayOptions) -> Result<()> {
    #[cfg(all(windows, feature = "windows-tray"))]
    {
        if !options.headless {
            return win::run(options);
        }
    }

    let report = headless::run_tray_headless(&options)?;
    let _ = report;
    Ok(())
}

/// Run the deterministic headless loop with an explicit event script.  The
/// Windows event loop uses [`run_tray`]; tests and `aegis tray --script` can use
/// this entry point without touching process-global environment variables.
pub fn run_tray_with_events<I>(options: &TrayOptions, events: I) -> Result<TrayRunReport>
where
    I: IntoIterator<Item = TrayEvent>,
{
    headless::run_scripted(options, events)
}

/// Resolve the executable used for "Dashboard".
///
/// A branded UI binary wins when present (`aegis-gui`, `asc-gui`, or
/// `AegisCare.exe`); the legacy `ASC.exe` is kept as a fallback for existing
/// installs. The current executable is used only when it is not itself a tray
/// helper (preventing recursive self-spawn). `ASC_MAIN_EXE` overrides the
/// lookup for tests and portable installs.
pub fn main_ui_executable(paths: &AppPaths) -> PathBuf {
    if let Some(path) = std::env::var_os("ASC_MAIN_EXE") {
        return PathBuf::from(path);
    }
    const UI_CANDIDATES: &[&str] = &[
        "aegis-gui.exe",
        "asc-gui.exe",
        "AegisCare.exe",
        "aegis-gui",
        "asc-gui",
        "ASC.exe",
    ];
    for name in UI_CANDIDATES {
        let candidate = paths.install_dir.join(name);
        if candidate.is_file() {
            return candidate;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            for name in [
                "aegis-gui.exe",
                "asc-gui.exe",
                "AegisCare.exe",
                "aegis-gui",
                "asc-gui",
            ] {
                let sibling = parent.join(name);
                if sibling.is_file() {
                    return sibling;
                }
            }
        }
        if !is_tray_executable(&exe) {
            return exe;
        }
    }
    paths.install_dir.join(if cfg!(windows) {
        "aegis-gui.exe"
    } else {
        "aegis-gui"
    })
}

fn is_tray_executable(path: &std::path::Path) -> bool {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.to_ascii_lowercase().contains("tray"))
}

/// Spawn the main UI with an optional `--page` argument.
pub fn launch_main_ui(paths: &AppPaths, page: Option<&str>) -> Result<()> {
    let executable = main_ui_executable(paths);
    let mut command = Command::new(&executable);
    if let Some(page) = page {
        command.arg("--page").arg(page);
    }
    command.spawn().map(|_| ()).map_err(|error| {
        AscError::Other(format!(
            "failed to launch {}: {error}",
            executable.display()
        ))
    })
}

/// Determine the internal edition state. AegisCare is fully open source, so
/// this never gates features or changes the tooltip.
pub fn detect_edition(paths: &AppPaths) -> Edition {
    Edition::detect(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_defaults_match_tray_behaviour() {
        let options = TrayOptions::default();
        assert!(options.show_notifications);
        assert!(options.start_minimized);
        assert!(options.open_page.is_none());
        assert!(!options.headless);
        assert!(TrayOptions::headless().headless);
    }

    #[test]
    fn public_scripted_entry_point_runs() {
        let options = TrayOptions::headless();
        let report = run_tray_with_events(
            &options,
            vec![TrayEvent::menu(MenuId::Toolbox), TrayEvent::Quit],
        )
        .unwrap();
        assert_eq!(report.actions, vec![TrayAction::Toolbox]);
        assert!(report.exit_requested);
    }

    #[test]
    fn main_ui_prefers_the_branded_binary_and_keeps_asc_as_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("ASC.exe");
        std::fs::write(&legacy, b"stub").unwrap();
        let paths = AppPaths {
            install_dir: dir.path().to_path_buf(),
            ..AppPaths::discover()
        };
        // `ASC_MAIN_EXE` is process-global, so only assert the lookup when it
        // is not set (the normal CI case).
        if std::env::var_os("ASC_MAIN_EXE").is_none() {
            assert_eq!(main_ui_executable(&paths), legacy);
            let branded = dir.path().join("aegis-gui.exe");
            std::fs::write(&branded, b"stub").unwrap();
            assert_eq!(main_ui_executable(&paths), branded);
        }
    }

    #[test]
    fn tray_identity_is_branded() {
        assert_eq!(TRAY_MUTEX_NAME, r"Local\AegisCareTray");
    }

    #[test]
    fn main_ui_discovers_asc_gui_and_detects_tray_executables() {
        let dir = tempfile::tempdir().unwrap();
        let asc_gui = dir.path().join("asc-gui");
        std::fs::write(&asc_gui, b"stub").unwrap();
        let paths = AppPaths {
            install_dir: dir.path().to_path_buf(),
            ..AppPaths::discover()
        };
        if std::env::var_os("ASC_MAIN_EXE").is_none() {
            assert_eq!(main_ui_executable(&paths), asc_gui);
            let asc_gui_exe = dir.path().join("asc-gui.exe");
            std::fs::write(&asc_gui_exe, b"stub").unwrap();
            assert_eq!(main_ui_executable(&paths), asc_gui_exe);
        }
        assert!(is_tray_executable(std::path::Path::new(
            "/opt/aegis/AegisTray"
        )));
        assert!(is_tray_executable(std::path::Path::new(
            r"C:\AegisCare\asc-tray.exe"
        )));
        assert!(!is_tray_executable(std::path::Path::new(
            "/opt/aegis/aegis-gui"
        )));
    }
}
