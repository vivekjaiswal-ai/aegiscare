//! Core model shared by every AegisCare crate.
//!
//! Scan modules produce [`ProblemItem`]s, the fix pipeline consumes them and
//! reports [`FixResult`]s, and the UI/service/tray layers exchange the same
//! values over the local IPC bus defined in [`ipc`].

pub mod config;
pub mod edition;
pub mod error;
pub mod ini;
pub mod ipc;
pub mod l10n;
pub mod logging;
pub mod model;
pub mod paths;
pub mod util;

pub use config::AppConfig;
pub use edition::{Edition, ProductProfile};
pub use error::{AscError, Result};
pub use l10n::Localizer;
pub use model::{
    Category, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanResult,
    ScanSummary, Severity,
};
pub use paths::AppPaths;
pub use util::is_path_excluded;

/// Original open-source product identity. UI, CLI and packages use these.
pub const APP_NAME: &str = "AegisCare";
pub const APP_VERSION: &str = "1.0.0";
pub const APP_TAGLINE: &str = "Clean · Optimize · Protect";
pub const APP_DESCRIPTOR: &str = "Open-source system care for Windows, Linux and macOS";
pub const APP_ID: &str = "io.github.aegiscare";
pub const APP_WEBSITE: &str = "https://github.com/vivekjaiswal-ai/aegiscare";
