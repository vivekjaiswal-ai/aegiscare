//! `asc-gui` — the Looking-Glass Dual-Theme (`Dark` + `Light` + `System`)
//! eframe/egui desktop front-end of AegisCare.
//!
//! * [`run`] opens the window (or runs the headless state machine).
//! * [`Backend`] decouples the UI from the scan/fix/process/monitor/vault/update engines.
//! * [`AscApp`] contains the 12-page modular shell.

pub mod app;
pub mod backend;
pub mod pages;
pub mod theme;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use asc_core::AppPaths;

pub use app::{
    run_headless, ActionKind, AscApp, CleanTab, FixState, HeadlessReport, Page, PaletteCommand,
    PaletteEntry, ProcessFilterTab, ProtectKind, ResultTab, RowStatus, ScanRow, ScanState,
    WINDOW_TITLE,
};
pub use backend::{
    canonical_module_ids, catalog_module_info, health_from_summary, health_label, human_size,
    make_paths, module_caption, module_catalog, rate_text, ActionOutcome, Backend, BackupView,
    CustomDuplicateFile, CustomDuplicateGroup, CustomLargeFile, CustomPlanView, CustomScanOptions,
    DiskHealthView, DnsBenchmarkEntryView, EngineBackend, Health, HistoryEntry, JunkCategoryView,
    KeepPolicy, MockBackend, ModuleInfo, MonitorSnapshotView, NicStatView, ProcessActionKind,
    ProcessClassKind, ProcessRowView, ProgressCallback, QuarantineEntryView, ScanOptions,
    ScanProgress, SecurityPostureItemView, StartupItemView, SurfingStatusView, SystemStats,
    TopProcessView, TurboProfileKind, UpdateCategoryView, UpdateCheckView, UpdateItemView,
    VaultEntryView, VaultStatusView, VolumeStat,
};
pub use eframe;
pub use theme::{ThemeMode, ThemePalette, ThemeState};

/// Options accepted by [`run`]. Kept intentionally small and stable.
#[derive(Debug, Clone, Default)]
pub struct GuiOptions {
    /// Initial page (`dashboard`, `scan`, `results`, `clean`, `process`,
    /// `monitor`, `speedup`, `protect`, `updates`, `rescue`, `settings`, `about`).
    pub page: Option<String>,
    /// Run the scripted state machine without creating a window.
    pub headless: bool,
}

impl GuiOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_page(mut self, page: impl Into<String>) -> Self {
        self.page = Some(page.into());
        self
    }

    pub fn headless(mut self) -> Self {
        self.headless = true;
        self
    }
}

/// Build the production backend, falling back to the deterministic mock when
/// the scan engines or the user data directories cannot be initialised.
pub fn build_backend(paths: AppPaths) -> Box<dyn Backend> {
    match EngineBackend::new(paths.clone()) {
        Ok(backend) => Box::new(backend),
        Err(error) => {
            eprintln!("aegis-gui: scan engine unavailable ({error}); using mock backend");
            Box::new(MockBackend::new(paths))
        }
    }
}

fn production_paths() -> AppPaths {
    AppPaths::native()
}

#[cfg(windows)]
fn init_windows_process() {
    #[link(name = "user32")]
    extern "system" {
        fn SetProcessDpiAwarenessContext(ctx: isize) -> i32;
    }
    const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

#[cfg(windows)]
fn init_com_apartment() {
    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: *const core::ffi::c_void, coinit: u32) -> i32;
    }
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    unsafe {
        let _ = CoInitializeEx(core::ptr::null(), COINIT_APARTMENTTHREADED);
    }
}

/// Start the GUI (or the headless script when `options.headless` is set).
pub fn run(options: GuiOptions) -> eframe::Result<()> {
    if options.headless {
        let root = std::env::temp_dir().join(format!("aegis-gui-headless-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let backend = build_backend(make_paths(&root));
        let result = run_with_backend(options, backend);
        let _ = std::fs::remove_dir_all(&root);
        return result;
    }
    #[cfg(windows)]
    {
        init_windows_process();
        init_com_apartment();
    }
    let paths = production_paths();
    let backend = build_backend(paths);
    run_with_backend(options, backend)
}

fn load_window_icon(paths: &AppPaths) -> Option<Arc<eframe::egui::IconData>> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let resources = paths.resources_dir();
    for dir in [
        resources.join("branding"),
        resources.join("resources").join("branding"),
        paths.install_dir.join("resources").join("branding"),
        paths.install_dir.join("branding"),
    ] {
        candidates.push(dir.join("aegis-256.png"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(
                parent
                    .join("resources")
                    .join("branding")
                    .join("aegis-256.png"),
            );
            candidates.push(parent.join("branding").join("aegis-256.png"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("resources").join("branding").join("aegis-256.png"));
    }
    candidates
        .push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources/branding/aegis-256.png"));
    for path in candidates {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(image) = image::load_from_memory(&bytes) else {
            continue;
        };
        let rgba = image.into_rgba8();
        let (width, height) = rgba.dimensions();
        if width == 0 || height == 0 {
            continue;
        }
        return Some(Arc::new(eframe::egui::IconData {
            rgba: rgba.into_raw(),
            width,
            height,
        }));
    }
    None
}

/// Enable transparent glass viewport where the OS compositor supports it cleanly
/// (Windows/macOS, or Wayland/explicit opt-in on Linux), falling back safely to
/// opaque frameless glass on plain X11/headless compositors.
fn use_transparent_viewport() -> bool {
    if let Ok(val) = std::env::var("ASC_TRANSPARENT") {
        return matches!(val.as_str(), "1" | "true" | "yes");
    }
    cfg!(any(target_os = "windows", target_os = "macos"))
        || std::env::var_os("WAYLAND_DISPLAY").is_some()
}

/// Like [`run`], but with an externally constructed backend.
pub fn run_with_backend(options: GuiOptions, backend: Box<dyn Backend>) -> eframe::Result<()> {
    let start = options
        .page
        .as_deref()
        .and_then(Page::parse)
        .unwrap_or(Page::Dashboard);
    if options.headless {
        let report = run_headless(backend, start, 15);
        println!("{}", report.summary());
        for step in &report.steps {
            println!("  - {step}");
        }
        return Ok(());
    }

    let icon = load_window_icon(backend.paths());
    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_title(WINDOW_TITLE)
        .with_decorations(false)
        .with_transparent(use_transparent_viewport())
        .with_active(true)
        .with_inner_size([1360.0, 820.0])
        .with_min_inner_size([960.0, 640.0]);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        WINDOW_TITLE,
        native_options,
        Box::new(move |cc| {
            let app = AscApp::new(backend).with_start_page(start);
            theme::install_fonts(&cc.egui_ctx);
            theme::apply_palette(&cc.egui_ctx, &app.theme_palette());
            Ok(Box::new(app))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, ModuleId};
    use eframe::egui;

    fn mock() -> (tempfile::TempDir, Box<dyn Backend>) {
        let dir = tempfile::tempdir().unwrap();
        let paths = make_paths(dir.path());
        let backend = MockBackend::new(paths);
        (dir, Box::new(backend))
    }

    #[test]
    fn options_default_to_dashboard_and_window_mode() {
        let options = GuiOptions::default();
        assert_eq!(options.page, None);
        assert!(!options.headless);
        assert_eq!(
            options
                .page
                .as_deref()
                .and_then(Page::parse)
                .unwrap_or(Page::Dashboard),
            Page::Dashboard
        );
    }

    #[test]
    fn all_page_names_round_trip_and_removed_pages_are_gone() {
        for page in Page::ALL {
            assert_eq!(Page::parse(page.key()), Some(page));
            assert_eq!(Page::parse(page.label()), Some(page));
        }
        assert_eq!(Page::parse("home"), Some(Page::Dashboard));
        assert_eq!(Page::parse("clean"), Some(Page::Clean));
        assert_eq!(Page::parse("process"), Some(Page::Process));
        assert_eq!(Page::parse("monitor"), Some(Page::Monitor));
        assert_eq!(Page::parse("updates"), Some(Page::Updates));
        assert_eq!(Page::parse("speed up"), Some(Page::SpeedUp));
        assert_eq!(Page::parse("fix"), Some(Page::Results));
        assert_eq!(Page::parse("toolbox"), None);
        assert_eq!(Page::parse("action center"), None);
        assert_eq!(Page::parse("register"), None);
        assert_eq!(Page::parse("nope"), None);
    }

    #[test]
    fn navigation_state_machine_covers_all_twelve_pages() {
        let (_dir, backend) = mock();
        let mut app = AscApp::new(backend);
        assert_eq!(app.page(), Page::Dashboard);
        for page in Page::ALL {
            app.navigate(page);
            assert_eq!(app.page(), page);
        }
        app.go_back();
        assert_eq!(app.page(), Page::Dashboard);
    }

    #[test]
    fn scan_results_fix_round_trip() {
        let (_dir, backend) = mock();
        let mut app = AscApp::new(backend);
        assert_eq!(app.scan_state(), ScanState::Ready);
        assert!(app.scan_blocking());
        assert_eq!(app.scan_state(), ScanState::Done);
        assert_eq!(app.page(), Page::Results);
        let summary = app.scan_summary().expect("summary");
        assert!(summary.total_problems > 0);
        assert_eq!(app.counters(), summary.counts());
        assert!(!app.selected_ids().is_empty());
        assert!(app.fix_blocking());
        assert_eq!(app.fix_state(), FixState::Done);
        assert!(app.fix_results().iter().map(|r| r.fixed).sum::<u64>() > 0);
    }

    #[test]
    fn default_scan_selection_is_all_standard_modules() {
        let (_dir, backend) = mock();
        let app = AscApp::new(backend);
        assert_eq!(app.selected_scan_modules(), ModuleId::ALL.to_vec());
    }

    #[test]
    fn settings_round_trip_through_appconfig() {
        let (dir, backend) = mock();
        let mut app = AscApp::new(backend);
        app.config_mut().language = "German".into();
        app.config_mut().deep_scan = true;
        app.config_mut().notify = false;
        app.config_mut().auto_clean_time = 45;
        app.set_theme_mode(ThemeMode::Light, false);
        app.save_settings().expect("save");

        let paths = make_paths(dir.path());
        let cfg = AppConfig::load(&paths);
        assert_eq!(cfg.language, "German");
        assert!(cfg.deep_scan);
        assert!(!cfg.notify);
        assert_eq!(cfg.auto_clean_time, 45);
        assert_eq!(cfg.skin, "light");
        assert!(app.settings_status().unwrap().0);
    }

    #[test]
    fn protect_toggles_write_config() {
        let (dir, backend) = mock();
        let mut app = AscApp::new(backend);
        let before = app.protect_value(ProtectKind::Dns);
        app.set_protect(ProtectKind::Dns, !before).unwrap();
        assert_eq!(app.protect_value(ProtectKind::Dns), !before);
        app.set_protect(ProtectKind::Browser, false).unwrap();
        let cfg = AppConfig::load(&make_paths(dir.path()));
        assert_eq!(cfg.dns_protect, !before);
        assert!(!cfg.browser_protection);
    }

    #[test]
    fn headless_script_covers_all_pages() {
        let (_dir, backend) = mock();
        let report = run_headless(backend, Page::Dashboard, 15);
        assert_eq!(report.steps.len(), 15);
        assert_eq!(report.final_page, Page::Dashboard);
        assert_eq!(report.scan_state, ScanState::Done);
        assert!(report.problems > 0);
        assert!(report.fixed > 0);
        for prefix in [
            "dashboard:",
            "scan:",
            "results:",
            "fix:",
            "clean:",
            "process:",
            "monitor:",
            "speedup:",
            "protect:",
            "updates:",
            "rescue:",
            "settings:",
            "about:",
        ] {
            assert!(
                report.steps.iter().any(|step| step.starts_with(prefix)),
                "missing headless step {prefix}"
            );
        }
        let text = report.summary();
        assert!(text.contains("AegisCare headless"));
    }

    #[test]
    fn headless_events_limit_is_honoured() {
        let (_dir, backend) = mock();
        let report = run_headless(backend, Page::Dashboard, 3);
        assert_eq!(report.steps.len(), 3);
        assert_eq!(report.final_page, Page::Results);
        assert!(report.problems > 0);
    }

    #[test]
    fn window_icon_loads_from_the_repository_resources() {
        let dir = tempfile::tempdir().unwrap();
        let icon = load_window_icon(&make_paths(dir.path())).expect("repository icon");
        assert_eq!(icon.width, 256);
        assert_eq!(icon.height, 256);
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
    }

    #[test]
    fn theme_round_trip_and_skin_fallback() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let skin = theme::SkinAssets::load(
            &ctx,
            &[std::path::PathBuf::from("/nonexistent/skin")],
            "classic",
        );
        assert!(skin.logo.is_none());
        assert!(skin.background.is_none());
    }
}
