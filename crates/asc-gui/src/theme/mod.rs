//! Visual language for AegisCare — Prism-Inspired Dual-Theme UI Engine.
//!
//! Modularized into:
//! - [`palette`]: Dark Obsidian & Normal/Light palettes + smooth ~220ms [`ThemeState`]
//! - [`aurora`]: Zero-allocation matte GPU canvas + whisper-soft top-left teal glow
//! - [`glass`]: Crisp cards, recessed segmented tabs, toolbar icons, sidebar nav, Health Orb
//! - [`motion`]: Cubic easing & critically-damped spring transitions
//! - [`icons`]: Complete crisp vector icon library
//! - [`charts`]: Anti-aliased spline/area charts, sparklines & per-core grids

use std::path::{Path, PathBuf};

use egui::{FontData, FontDefinitions, FontFamily, Response, TextureHandle, TextureOptions, Ui};

#[path = "../brand.rs"]
pub mod brand;

pub mod aurora;
pub mod charts;
pub mod glass;
pub mod icons;
pub mod motion;
pub mod palette;

pub use aurora::{background, background_with, paint_backdrop};
pub use brand::{
    accent_gradient, lerp_color, logo_bounds, logo_themed, orbit_path, paint_logo,
    paint_logo_themed, paint_nav_icon, shield_path, shield_path_in, translucent, NavIcon, APP_NAME,
    DESCRIPTOR, SHORT_NAME, TAGLINE, VERSION,
};
pub use charts::{
    core_bar_grid, dual_spline_chart, mini_sparkline, spline_area_chart, TelemetrySeries,
};
pub use glass::{
    accent_button, accent_button_themed, accent_button_with_icon, animation_time, apply,
    apply_palette, card, card_titled, category_color, danger_button_themed, divider,
    divider_themed, empty_line_themed, empty_state_themed, ghost_button, ghost_button_themed,
    glass_card, glass_card_themed, glass_frame, glass_frame_themed, health_orb_themed, health_ring,
    health_ring_geometry, health_ring_legacy, health_ring_pulse, hero_mini_stat_themed, hover_lift,
    indeterminate_progress_bar, module_tile, muted, nav_item, page_header, page_header_themed,
    paint_health_ring, pill, prism_segmented_tabs, prism_toolbar_icon_button, prism_view_toggle,
    protect_tile, risk_color, section_title, section_title_themed, segmented_module_progress_strip,
    setting_switch_themed, shimmer_progress_bar, sidebar_nav_item, small_chip_themed, stat_card,
    stat_card_themed, status_dot, tab_button_themed, theme_toggle_pill, toggle_switch,
    toggle_switch_themed, tool_tile, toolbar_divider, truncate, window_button_themed,
    HealthRingGeometry,
};
pub use icons::{icon_widget, paint_icon, Icon};
pub use motion::{ease_in_out_cubic, ease_out_cubic, page_fade, SpringValue};
pub use palette::{
    detect_system_is_light, ThemeMode, ThemePalette, ThemeState, ACCENT, ACCENT2, ACCENT_DARK,
    ACCENT_SOFT, AMBER, AURORA_ALPHA, AURORA_PRIMARY, AURORA_SECONDARY, AURORA_SPEED, BG,
    BG_BOTTOM, BORDER, CARD, CARD_ALT, CARD_MARGIN, CARD_ROUNDING, GLASS, GREEN, GRID_ALPHA,
    GRID_SPACING, MUTED, MUTED_LIGHT, NAVY, NAVY_LIGHT, ORANGE, PURPLE, RED, ROUNDING, SURFACE,
    TEXT, TEXT_BODY, TEXT_DARK, TEXT_LG, TEXT_MD, TEXT_SMALL, TEXT_XL, THEME_TRANSITION_SECS, WARN,
};

/// Draw the AegisCare shield + orbit + check logo at `size` pixels.
pub fn logo(ui: &mut Ui, size: f32) -> Response {
    brand::logo(ui, size)
}

/// Compatibility alias for shells that used `draw_logo`.
pub fn draw_logo(ui: &mut Ui, size: f32) -> Response {
    brand::draw_logo(ui, size)
}

/// Load a crisp system TrueType UI font and monospace font if available on the
/// host OS (Inter / Ubuntu Sans / Noto Sans / DejaVu Sans / Segoe UI / SF Pro),
/// falling back cleanly to egui's bundled fonts.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    const UI_CANDIDATES: &[&str] = &[
        "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
        "/usr/share/fonts/opentype/inter/Inter-Regular.otf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuSans[wdth,wght].ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        "/System/Library/Fonts/SFNS.ttf",
        "/Library/Fonts/SF-Pro-Text-Regular.otf",
    ];
    for path in UI_CANDIDATES {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("aegis_ui".to_owned(), FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "aegis_ui".to_owned());
            break;
        }
    }

    const MONO_CANDIDATES: &[&str] = &[
        "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        "/System/Library/Fonts/SFNSMono.ttf",
    ];
    for path in MONO_CANDIDATES {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("aegis_mono".to_owned(), FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .insert(0, "aegis_mono".to_owned());
            break;
        }
    }

    ctx.set_fonts(fonts);
}

// ---------------------------------------------------------------------------
// Optional raster skin (uses `image` crate)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct SkinAssets {
    pub logo: Option<TextureHandle>,
    pub background: Option<TextureHandle>,
    pub loaded_from: Option<PathBuf>,
    pub attempted: bool,
}

impl SkinAssets {
    pub fn load(ctx: &egui::Context, dirs: &[PathBuf], skin: &str) -> Self {
        let mut assets = SkinAssets {
            attempted: true,
            ..Self::default()
        };
        for dir in dirs {
            if !dir.is_dir() {
                continue;
            }
            if assets.logo.is_none() {
                for name in [format!("{skin}_logo.png"), "logo.png".to_string()] {
                    if let Some(texture) = load_png_texture(ctx, &dir.join(&name)) {
                        assets.logo = Some(texture);
                        assets.loaded_from.get_or_insert_with(|| dir.clone());
                        break;
                    }
                }
            }
            if assets.background.is_none() {
                for name in [format!("{skin}.png"), "background.png".to_string()] {
                    if let Some(texture) = load_png_texture(ctx, &dir.join(&name)) {
                        assets.background = Some(texture);
                        assets.loaded_from.get_or_insert_with(|| dir.clone());
                        break;
                    }
                }
            }
        }
        assets
    }
}

fn load_png_texture(ctx: &egui::Context, path: &Path) -> Option<TextureHandle> {
    let bytes = std::fs::read(path).ok()?;
    let decoded = image::load_from_memory(&bytes).ok()?;
    let rgba = decoded.into_rgba8();
    let (width, height) = rgba.dimensions();
    if width == 0 || height == 0 {
        return None;
    }
    let image =
        egui::ColorImage::from_rgba_unmultiplied([width as usize, height as usize], rgba.as_raw());
    Some(ctx.load_texture(
        format!("skin:{}", path.display()),
        image,
        TextureOptions::LINEAR,
    ))
}

pub fn skin_dirs(install_skin: PathBuf, resources_skin: PathBuf) -> Vec<PathBuf> {
    vec![install_skin, resources_skin]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{vec2, Color32, Frame, RichText, Rounding, TextStyle};

    fn write_png(path: &Path) {
        let mut img = image::RgbaImage::new(2, 1);
        img.put_pixel(0, 0, image::Rgba([255, 0, 0, 255]));
        img.put_pixel(1, 0, image::Rgba([0, 255, 0, 255]));
        img.save(path).unwrap();
    }

    fn luminance(color: Color32) -> f32 {
        let [r, g, b, _] = color.to_srgba_unmultiplied();
        let channel = |v: u8| {
            let v = v as f32 / 255.0;
            if v <= 0.040_45 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
    }

    fn contrast(a: Color32, b: Color32) -> f32 {
        let (la, lb) = (luminance(a), luminance(b));
        let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn dark_and_light_palettes_have_wcag_readable_contrast() {
        let dark = ThemePalette::dark();
        assert!(contrast(dark.text, dark.bg_top) > 10.0, "dark primary text");
        assert!(
            contrast(dark.text_muted, dark.bg_top) > 4.5,
            "dark muted text"
        );
        assert!(contrast(dark.accent, dark.bg_top) > 7.0, "dark accent");
        assert!(contrast(dark.green, dark.bg_top) > 4.5, "dark green");
        assert!(contrast(dark.warn, dark.bg_top) > 4.5, "dark warn");
        assert!(contrast(dark.red, dark.bg_top) > 4.5, "dark red");
        assert!(
            contrast(dark.text_on_accent, dark.accent) > 7.0,
            "dark btn ink"
        );

        let light = ThemePalette::light();
        assert!(
            contrast(light.text, light.bg_top) > 10.0,
            "light primary text"
        );
        assert!(
            contrast(light.text_muted, light.bg_top) > 4.5,
            "light muted text"
        );
        assert!(
            contrast(light.text, light.surface) > 12.0,
            "light text on white card"
        );
        assert!(
            contrast(light.text_on_accent, light.accent) > 3.5,
            "light btn ink"
        );
    }

    #[test]
    fn theme_state_interpolates_smoothly_over_220ms() {
        let mut state = ThemeState::new(ThemeMode::Dark, false);
        assert!(!state.is_light());
        state.set_mode(ThemeMode::Light, 1.0, false);
        assert!(state.update(1.11, false));
        let mid = state.lerp();
        assert!(mid.lightness > 0.2 && mid.lightness < 0.99);
        assert!(!state.update(1.30, false));
        assert!(state.is_light());
        assert_eq!(state.lerp().bg_top, ThemePalette::light().bg_top);
    }

    #[test]
    fn theme_mode_persists_and_parses_legacy_classic() {
        assert_eq!(ThemeMode::parse("dark"), ThemeMode::Dark);
        assert_eq!(ThemeMode::parse("light"), ThemeMode::Light);
        assert_eq!(ThemeMode::parse("system"), ThemeMode::System);
        assert_eq!(ThemeMode::parse("classic"), ThemeMode::Dark);
        for mode in ThemeMode::ALL {
            assert_eq!(ThemeMode::parse(mode.as_str()), mode);
        }
    }

    #[test]
    fn health_ring_geometry_is_bounded() {
        let ring = health_ring_geometry(220.0, 100);
        assert!(ring.radius > 0.0);
        assert!(ring.radius * 2.0 <= 220.0);
        assert!(ring.thickness > 0.0);
        assert!(ring.thickness * 2.0 < ring.radius);
        assert_eq!(ring.segments, 48);
        assert!((ring.sweep - std::f32::consts::TAU).abs() < 0.001);
    }

    #[test]
    fn theme_applies_dark_and_light_without_a_window() {
        let ctx = egui::Context::default();
        install_fonts(&ctx);
        apply(&ctx);
        assert!(ctx.style().visuals.dark_mode);
        assert_eq!(ctx.style().visuals.panel_fill, BG);
        assert_eq!(
            ctx.style().visuals.widgets.inactive.rounding,
            Rounding::same(ROUNDING)
        );
        assert_eq!(
            ctx.style()
                .text_styles
                .get(&TextStyle::Heading)
                .unwrap()
                .size,
            TEXT_XL
        );

        let light = ThemePalette::light();
        apply_palette(&ctx, &light);
        assert!(!ctx.style().visuals.dark_mode);
        assert_eq!(ctx.style().visuals.panel_fill, light.bg_top);
    }

    #[test]
    fn background_and_glass_components_draw_in_both_themes() {
        for p in [ThemePalette::dark(), ThemePalette::light()] {
            let ctx = egui::Context::default();
            apply_palette(&ctx, &p);
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                paint_backdrop(
                    &ctx.layer_painter(egui::LayerId::background()),
                    ctx.screen_rect(),
                    &p,
                    2.5,
                    true,
                    None,
                );
                egui::CentralPanel::default()
                    .frame(Frame::none())
                    .show(ctx, |ui| {
                        page_header_themed(ui, &p, "AegisCare", "Clean, optimize and protect.");
                        section_title_themed(ui, &p, "Overview");
                        let _ = prism_segmented_tabs(
                            ui,
                            &p,
                            &[("All", Some(16)), ("Clean", Some(4))],
                            0,
                        );
                        let mut grid = false;
                        let _ = prism_view_toggle(ui, &p, &mut grid);
                        glass_card_themed(ui, &p, |ui| {
                            ui.label(RichText::new("Card").size(TEXT_MD).color(p.text));
                            divider_themed(ui, &p);
                            let _ = accent_button_themed(ui, &p, "Scan now", vec2(180.0, 38.0));
                            let _ = ghost_button_themed(ui, &p, "Details", vec2(120.0, 34.0));
                            let _ = small_chip_themed(ui, &p, "READY", p.green);
                            let _ = theme_toggle_pill(ui, &p, ThemeMode::Dark);
                            shimmer_progress_bar(ui, &p, 0.65, 4.0, 1.4, true, Some("65%"));
                            indeterminate_progress_bar(ui, &p, 4.0, 1.4, None);
                            let vals = [12.0, 24.0, 31.0, 28.0, 42.0];
                            spline_area_chart(ui, &p, "CPU", "42%", &vals, 100.0, p.accent, 64.0);
                            core_bar_grid(ui, &p, &[12.0, 45.0, 68.0, 91.0]);
                        });
                        let _ = health_orb_themed(
                            ui,
                            &p,
                            120.0,
                            &crate::backend::Health::new(88),
                            88.0,
                            None,
                            1.2,
                            false,
                        );
                        let _ = sidebar_nav_item(
                            ui,
                            &p,
                            "Dashboard",
                            Icon::Dashboard,
                            true,
                            false,
                            Some(3),
                        );
                        let _ =
                            sidebar_nav_item(ui, &p, "Process", Icon::Process, false, true, None);
                    });
            });
        }
    }

    #[test]
    fn png_logo_loads_and_missing_assets_fall_back() {
        let dir = tempfile::tempdir().unwrap();
        write_png(&dir.path().join("logo.png"));
        let ctx = egui::Context::default();
        let assets = SkinAssets::load(&ctx, &[dir.path().to_path_buf()], "classic");
        assert!(assets.logo.is_some());
        assert_eq!(assets.loaded_from.as_deref(), Some(dir.path()));

        let empty = tempfile::tempdir().unwrap();
        let none = SkinAssets::load(&ctx, &[empty.path().to_path_buf()], "classic");
        assert!(none.logo.is_none());
    }

    #[test]
    fn invalid_png_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("logo.png"), b"not a png").unwrap();
        let ctx = egui::Context::default();
        let assets = SkinAssets::load(&ctx, &[dir.path().to_path_buf()], "classic");
        assert!(assets.logo.is_none());
    }
}
