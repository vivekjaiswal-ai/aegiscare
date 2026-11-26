//! Runtime Dual-Theme Prism-Inspired Looking-Glass Palette (`Dark` | `Light` | `System`)
//! with smooth ~220ms eased interpolation.

use egui::Color32;

use crate::theme::brand::{lerp_color, translucent};

// ---------------------------------------------------------------------------
// Backwards-compatible dark constants (preserved for tests & external callers)
// ---------------------------------------------------------------------------

/// Deep matte obsidian page background.
pub const BG: Color32 = Color32::from_rgb(0x0D, 0x10, 0x14);
/// Bottom of the dark background canvas.
pub const BG_BOTTOM: Color32 = Color32::from_rgb(0x10, 0x13, 0x18);
/// Card/panel surface.
pub const SURFACE: Color32 = Color32::from_rgb(0x13, 0x17, 0x1E);
/// Default glass fill: white at 5.5% alpha (premultiplied).
pub const GLASS: Color32 = Color32::from_rgba_premultiplied(67, 67, 67, 14);
/// Luminous 1 px border: slate at 20% alpha (premultiplied).
pub const BORDER: Color32 = Color32::from_rgba_premultiplied(69, 77, 87, 51);
/// Primary text.
pub const TEXT: Color32 = Color32::from_rgb(0xF1, 0xF5, 0xF9);
/// Secondary text.
pub const MUTED: Color32 = Color32::from_rgb(0x8A, 0x94, 0xA6);
/// Primary accent (Prism cyan).
pub const ACCENT: Color32 = Color32::from_rgb(0x32, 0xC5, 0xE9);
/// Secondary accent (teal).
pub const ACCENT2: Color32 = Color32::from_rgb(0x2D, 0xD4, 0xBF);
/// Success.
pub const GREEN: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
/// Warning.
pub const WARN: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
/// Danger.
pub const RED: Color32 = Color32::from_rgb(0xFB, 0x71, 0x85);
/// High risk orange.
pub const ORANGE: Color32 = Color32::from_rgb(0xF9, 0x73, 0x16);

// Legacy aliases
pub const CARD: Color32 = SURFACE;
pub const CARD_ALT: Color32 = Color32::from_rgb(0x16, 0x1B, 0x23);
pub const NAVY: Color32 = SURFACE;
pub const NAVY_LIGHT: Color32 = Color32::from_rgb(0x1D, 0x24, 0x30);
pub const ACCENT_SOFT: Color32 = Color32::from_rgba_premultiplied(45, 212, 191, 36);
pub const ACCENT_DARK: Color32 = Color32::from_rgb(0x22, 0xB1, 0xD5);
pub const TEXT_DARK: Color32 = TEXT;
pub const MUTED_LIGHT: Color32 = Color32::from_rgb(0xB6, 0xC4, 0xD6);
pub const AMBER: Color32 = WARN;
pub const PURPLE: Color32 = ACCENT2;

// Type scale & layout tokens
pub const TEXT_XL: f32 = 22.0;
pub const TEXT_LG: f32 = 20.0;
pub const TEXT_MD: f32 = 15.0;
pub const TEXT_BODY: f32 = 13.0;
pub const TEXT_SMALL: f32 = 11.0;

pub const ROUNDING: f32 = 8.0;
pub const CARD_ROUNDING: f32 = 10.0;
pub const CARD_MARGIN: f32 = 16.0;

pub const AURORA_SPEED: f32 = 0.22;
pub const AURORA_ALPHA: f32 = 0.08;
pub const AURORA_PRIMARY: Color32 = ACCENT2;
pub const AURORA_SECONDARY: Color32 = ACCENT;
pub const GRID_SPACING: f32 = 56.0;
pub const GRID_ALPHA: u8 = 0;

/// Duration of the dark <-> light smooth theme transition in seconds (~220ms).
pub const THEME_TRANSITION_SECS: f32 = 0.22;

// ---------------------------------------------------------------------------
// ThemeMode
// ---------------------------------------------------------------------------

/// User-selected visual appearance mode persisted via `AppConfig.skin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
    System,
}

impl ThemeMode {
    pub const ALL: [ThemeMode; 3] = [Self::Dark, Self::Light, Self::System];

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "light" | "normal" | "day" | "alabaster" => Self::Light,
            "system" | "auto" | "os" => Self::System,
            _ => Self::Dark,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::System => "system",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
            Self::System => "Auto",
        }
    }

    pub const fn full_label(self) -> &'static str {
        match self {
            Self::Dark => "Dark (Prism Obsidian)",
            Self::Light => "Normal / Light",
            Self::System => "System (Follow OS)",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::System,
            Self::System => Self::Dark,
        }
    }

    pub fn resolves_light(self, system_is_light: bool) -> bool {
        match self {
            Self::Dark => false,
            Self::Light => true,
            Self::System => system_is_light,
        }
    }
}

// ---------------------------------------------------------------------------
// ThemePalette
// ---------------------------------------------------------------------------

/// Complete semantic color palette matching the Prism modern desktop aesthetic
/// in Dark, Light, or any interpolated state during the ~220ms transition.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThemePalette {
    /// 0.0 = full dark, 1.0 = full light.
    pub lightness: f32,
    pub bg_top: Color32,
    pub bg_bottom: Color32,
    pub surface: Color32,
    pub surface_raised: Color32,
    pub surface_code: Color32,
    pub sidebar_fill: Color32,
    pub sidebar_recessed: Color32,
    pub topbar_fill: Color32,
    pub statusbar_fill: Color32,
    pub modal_fill: Color32,
    pub toast_fill: Color32,
    pub glass_fill: Color32,
    pub glass_hover: Color32,
    pub glass_border: Color32,
    pub glass_border_hover: Color32,
    pub recessed_bg: Color32,
    pub segment_active: Color32,
    pub active_pill_fill: Color32,
    pub active_pill_border: Color32,
    pub row_divider: Color32,
    pub row_hover: Color32,
    pub specular_top: Color32,
    pub shadow_color: Color32,
    pub grid_color: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub text_on_accent: Color32,
    pub accent: Color32,
    pub accent_dark: Color32,
    pub accent2: Color32,
    pub accent_soft: Color32,
    pub green: Color32,
    pub warn: Color32,
    pub red: Color32,
    pub orange: Color32,
    pub aurora_primary: Color32,
    pub aurora_secondary: Color32,
    pub aurora_tertiary: Color32,
    pub track_bg: Color32,
    pub toggle_off: Color32,
    pub control_fill: Color32,
    pub control_hover: Color32,
}

impl ThemePalette {
    /// Prism Dark Obsidian palette:
    /// Calm matte obsidian `#0D1014` -> `#101318` canvas, floating `#13171D`
    /// sidebar with subtle top-left teal frost (`<= 0.09` alpha), `#13171E`
    /// cards with crisp `1px` `rgba(255,255,255,0.07)` border, solid `#32C5E9`
    /// cyan CTA pill with `#081217` dark ink, and translucent teal active pills.
    pub fn dark() -> Self {
        Self {
            lightness: 0.0,
            bg_top: Color32::from_rgb(0x0D, 0x10, 0x14),
            bg_bottom: Color32::from_rgb(0x10, 0x13, 0x18),
            surface: Color32::from_rgb(0x13, 0x17, 0x1E),
            surface_raised: Color32::from_rgb(0x18, 0x1D, 0x26),
            surface_code: Color32::from_rgb(0x0E, 0x12, 0x17),
            sidebar_fill: Color32::from_rgb(0x13, 0x17, 0x1D),
            sidebar_recessed: Color32::from_rgb(0x0E, 0x12, 0x17),
            topbar_fill: Color32::from_rgba_unmultiplied(13, 16, 20, 240),
            statusbar_fill: Color32::from_rgba_unmultiplied(13, 16, 20, 245),
            modal_fill: Color32::from_rgb(0x14, 0x19, 0x20),
            toast_fill: Color32::from_rgb(0x16, 0x1C, 0x24),
            glass_fill: Color32::from_rgb(0x13, 0x17, 0x1E),
            glass_hover: Color32::from_rgb(0x19, 0x1F, 0x28),
            glass_border: Color32::from_rgba_unmultiplied(255, 255, 255, 18),
            glass_border_hover: Color32::from_rgba_unmultiplied(45, 212, 191, 82),
            recessed_bg: Color32::from_rgb(0x14, 0x19, 0x20),
            segment_active: Color32::from_rgb(0x23, 0x2A, 0x34),
            active_pill_fill: Color32::from_rgba_unmultiplied(45, 212, 191, 36),
            active_pill_border: Color32::from_rgba_unmultiplied(45, 212, 191, 72),
            row_divider: Color32::from_rgba_unmultiplied(255, 255, 255, 11),
            row_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 8),
            specular_top: Color32::from_rgba_unmultiplied(255, 255, 255, 16),
            shadow_color: Color32::from_black_alpha(95),
            grid_color: Color32::from_rgba_unmultiplied(255, 255, 255, 10),
            text: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            text_muted: Color32::from_rgb(0x8A, 0x94, 0xA6),
            text_on_accent: Color32::from_rgb(0x08, 0x12, 0x17),
            accent: Color32::from_rgb(0x32, 0xC5, 0xE9),
            accent_dark: Color32::from_rgb(0x22, 0xB1, 0xD5),
            accent2: Color32::from_rgb(0x2D, 0xD4, 0xBF),
            accent_soft: Color32::from_rgba_unmultiplied(45, 212, 191, 36),
            green: Color32::from_rgb(0x34, 0xD3, 0x99),
            warn: Color32::from_rgb(0xFB, 0xBF, 0x24),
            red: Color32::from_rgb(0xFB, 0x71, 0x85),
            orange: Color32::from_rgb(0xF9, 0x73, 0x16),
            aurora_primary: Color32::from_rgb(0x2D, 0xD4, 0xBF),
            aurora_secondary: Color32::from_rgb(0x32, 0xC5, 0xE9),
            aurora_tertiary: Color32::from_rgb(0x34, 0xD3, 0x99),
            track_bg: Color32::from_rgba_unmultiplied(255, 255, 255, 16),
            toggle_off: Color32::from_rgb(0x2A, 0x31, 0x3D),
            control_fill: Color32::from_rgba_unmultiplied(255, 255, 255, 12),
            control_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 24),
        }
    }

    /// Prism Normal / Light palette:
    /// Soft cool-white `#F6F8FB` -> `#F1F5F9` canvas, crisp pure-white `#FFFFFF`
    /// floating sidebar & cards with `1px` `#E2E8F0` borders, `#0284C7` /
    /// `#0EA5E9` cyan CTA pill with white text, recessed `#EDF2F7` segmented
    /// tabs with `#FFFFFF` active segment, and `#0F172A` / `#475569` typography.
    pub fn light() -> Self {
        Self {
            lightness: 1.0,
            bg_top: Color32::from_rgb(0xF6, 0xF8, 0xFB),
            bg_bottom: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            surface_raised: Color32::from_rgb(0xF8, 0xFA, 0xFC),
            surface_code: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            sidebar_fill: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            sidebar_recessed: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            topbar_fill: Color32::from_rgba_unmultiplied(246, 248, 251, 242),
            statusbar_fill: Color32::from_rgba_unmultiplied(246, 248, 251, 245),
            modal_fill: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            toast_fill: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            glass_fill: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            glass_hover: Color32::from_rgb(0xF8, 0xFA, 0xFC),
            glass_border: Color32::from_rgb(0xE2, 0xE8, 0xF0),
            glass_border_hover: Color32::from_rgba_unmultiplied(14, 165, 233, 120),
            recessed_bg: Color32::from_rgb(0xED, 0xF2, 0xF7),
            segment_active: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            active_pill_fill: Color32::from_rgba_unmultiplied(14, 165, 233, 28),
            active_pill_border: Color32::from_rgba_unmultiplied(14, 165, 233, 72),
            row_divider: Color32::from_rgba_unmultiplied(15, 23, 42, 16),
            row_hover: Color32::from_rgba_unmultiplied(15, 23, 42, 9),
            specular_top: Color32::from_rgba_unmultiplied(255, 255, 255, 210),
            shadow_color: Color32::from_rgba_unmultiplied(15, 23, 42, 22),
            grid_color: Color32::from_rgba_unmultiplied(15, 23, 42, 14),
            text: Color32::from_rgb(0x0F, 0x17, 0x2A),
            text_muted: Color32::from_rgb(0x47, 0x55, 0x69),
            text_on_accent: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            accent: Color32::from_rgb(0x02, 0x84, 0xC7),
            accent_dark: Color32::from_rgb(0x03, 0x69, 0xA1),
            accent2: Color32::from_rgb(0x0D, 0x94, 0x88),
            accent_soft: Color32::from_rgba_unmultiplied(14, 165, 233, 28),
            green: Color32::from_rgb(0x05, 0x96, 0x69),
            warn: Color32::from_rgb(0xD9, 0x77, 0x06),
            red: Color32::from_rgb(0xE1, 0x1D, 0x48),
            orange: Color32::from_rgb(0xEA, 0x58, 0x0C),
            aurora_primary: Color32::from_rgb(0x38, 0xBD, 0xF8),
            aurora_secondary: Color32::from_rgb(0x2D, 0xD4, 0xBF),
            aurora_tertiary: Color32::from_rgb(0x34, 0xD3, 0x99),
            track_bg: Color32::from_rgba_unmultiplied(15, 23, 42, 22),
            toggle_off: Color32::from_rgb(0xCB, 0xD5, 0xE1),
            control_fill: Color32::from_rgba_unmultiplied(15, 23, 42, 10),
            control_hover: Color32::from_rgba_unmultiplied(15, 23, 42, 20),
        }
    }

    pub fn is_light(&self) -> bool {
        self.lightness >= 0.5
    }

    /// Interpolate cleanly between two palettes (`t` in `0.0..=1.0`).
    pub fn lerp(&self, other: &Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        if t <= 0.001 {
            return *self;
        }
        if t >= 0.999 {
            return *other;
        }
        Self {
            lightness: self.lightness + (other.lightness - self.lightness) * t,
            bg_top: lerp_color(self.bg_top, other.bg_top, t),
            bg_bottom: lerp_color(self.bg_bottom, other.bg_bottom, t),
            surface: lerp_color(self.surface, other.surface, t),
            surface_raised: lerp_color(self.surface_raised, other.surface_raised, t),
            surface_code: lerp_color(self.surface_code, other.surface_code, t),
            sidebar_fill: lerp_color(self.sidebar_fill, other.sidebar_fill, t),
            sidebar_recessed: lerp_color(self.sidebar_recessed, other.sidebar_recessed, t),
            topbar_fill: lerp_color(self.topbar_fill, other.topbar_fill, t),
            statusbar_fill: lerp_color(self.statusbar_fill, other.statusbar_fill, t),
            modal_fill: lerp_color(self.modal_fill, other.modal_fill, t),
            toast_fill: lerp_color(self.toast_fill, other.toast_fill, t),
            glass_fill: lerp_color(self.glass_fill, other.glass_fill, t),
            glass_hover: lerp_color(self.glass_hover, other.glass_hover, t),
            glass_border: lerp_color(self.glass_border, other.glass_border, t),
            glass_border_hover: lerp_color(self.glass_border_hover, other.glass_border_hover, t),
            recessed_bg: lerp_color(self.recessed_bg, other.recessed_bg, t),
            segment_active: lerp_color(self.segment_active, other.segment_active, t),
            active_pill_fill: lerp_color(self.active_pill_fill, other.active_pill_fill, t),
            active_pill_border: lerp_color(self.active_pill_border, other.active_pill_border, t),
            row_divider: lerp_color(self.row_divider, other.row_divider, t),
            row_hover: lerp_color(self.row_hover, other.row_hover, t),
            specular_top: lerp_color(self.specular_top, other.specular_top, t),
            shadow_color: lerp_color(self.shadow_color, other.shadow_color, t),
            grid_color: lerp_color(self.grid_color, other.grid_color, t),
            text: lerp_color(self.text, other.text, t),
            text_muted: lerp_color(self.text_muted, other.text_muted, t),
            text_on_accent: lerp_color(self.text_on_accent, other.text_on_accent, t),
            accent: lerp_color(self.accent, other.accent, t),
            accent_dark: lerp_color(self.accent_dark, other.accent_dark, t),
            accent2: lerp_color(self.accent2, other.accent2, t),
            accent_soft: lerp_color(self.accent_soft, other.accent_soft, t),
            green: lerp_color(self.green, other.green, t),
            warn: lerp_color(self.warn, other.warn, t),
            red: lerp_color(self.red, other.red, t),
            orange: lerp_color(self.orange, other.orange, t),
            aurora_primary: lerp_color(self.aurora_primary, other.aurora_primary, t),
            aurora_secondary: lerp_color(self.aurora_secondary, other.aurora_secondary, t),
            aurora_tertiary: lerp_color(self.aurora_tertiary, other.aurora_tertiary, t),
            track_bg: lerp_color(self.track_bg, other.track_bg, t),
            toggle_off: lerp_color(self.toggle_off, other.toggle_off, t),
            control_fill: lerp_color(self.control_fill, other.control_fill, t),
            control_hover: lerp_color(self.control_hover, other.control_hover, t),
        }
    }

    pub fn category_color(&self, category: asc_core::Category) -> Color32 {
        match category {
            asc_core::Category::Clean => self.accent,
            asc_core::Category::Optimize => self.green,
            asc_core::Category::Security => self.red,
            asc_core::Category::Toolbox => self.accent2,
        }
    }

    pub fn risk_color(&self, risk: asc_core::Risk) -> Color32 {
        match risk {
            asc_core::Risk::Info => self.text_muted,
            asc_core::Risk::Low => self.accent,
            asc_core::Risk::Medium => self.warn,
            asc_core::Risk::High => self.orange,
            asc_core::Risk::Critical => self.red,
        }
    }

    pub fn pill_fill(&self, accent: Color32) -> Color32 {
        translucent(accent, if self.is_light() { 0.12 } else { 0.15 })
    }
}

// ---------------------------------------------------------------------------
// ThemeState (smooth ~220ms eased transition)
// ---------------------------------------------------------------------------

/// Runtime theme controller with smooth eased interpolation between Dark and Light.
#[derive(Debug, Clone)]
pub struct ThemeState {
    mode: ThemeMode,
    current: f32,
    target: f32,
    from: f32,
    started_at: f64,
    last_applied_bucket: i32,
}

impl Default for ThemeState {
    fn default() -> Self {
        Self::new(ThemeMode::Dark, false)
    }
}

impl ThemeState {
    pub fn new(mode: ThemeMode, system_is_light: bool) -> Self {
        let initial = if mode.resolves_light(system_is_light) {
            1.0
        } else {
            0.0
        };
        Self {
            mode,
            current: initial,
            target: initial,
            from: initial,
            started_at: 0.0,
            last_applied_bucket: -1,
        }
    }

    pub fn mode(&self) -> ThemeMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: ThemeMode, now: f64, system_is_light: bool) {
        self.mode = mode;
        let next = if mode.resolves_light(system_is_light) {
            1.0
        } else {
            0.0
        };
        if (next - self.target).abs() > 0.001 {
            self.from = self.current;
            self.target = next;
            self.started_at = now;
        }
    }

    pub fn snap(&mut self, system_is_light: bool) {
        let next = if self.mode.resolves_light(system_is_light) {
            1.0
        } else {
            0.0
        };
        self.from = next;
        self.target = next;
        self.current = next;
        self.last_applied_bucket = -1;
    }

    pub fn update(&mut self, now: f64, system_is_light: bool) -> bool {
        let desired = if self.mode.resolves_light(system_is_light) {
            1.0
        } else {
            0.0
        };
        if (desired - self.target).abs() > 0.001 {
            self.from = self.current;
            self.target = desired;
            self.started_at = now;
        }
        if (self.current - self.target).abs() <= 0.001 {
            self.current = self.target;
            return false;
        }
        let elapsed = (now - self.started_at).max(0.0) as f32;
        let raw = (elapsed / THEME_TRANSITION_SECS).clamp(0.0, 1.0);
        let eased = crate::theme::motion::ease_out_cubic(raw);
        self.current = self.from + (self.target - self.from) * eased;
        raw < 1.0
    }

    pub fn lerp(&self) -> ThemePalette {
        ThemePalette::dark().lerp(&ThemePalette::light(), self.current)
    }

    pub fn palette(&self) -> ThemePalette {
        self.lerp()
    }

    pub fn is_transitioning(&self) -> bool {
        (self.current - self.target).abs() > 0.001
    }

    pub fn is_light(&self) -> bool {
        self.current >= 0.5
    }

    pub fn take_style_update(&mut self) -> Option<ThemePalette> {
        let bucket = (self.current * 24.0).round() as i32;
        if bucket != self.last_applied_bucket {
            self.last_applied_bucket = bucket;
            Some(self.palette())
        } else {
            None
        }
    }
}

/// Detect the OS light/dark preference cleanly.
pub fn detect_system_is_light(ctx: &egui::Context) -> bool {
    if let Some(theme) = ctx.system_theme() {
        return matches!(theme, egui::Theme::Light);
    }
    if let Ok(gtk) = std::env::var("GTK_THEME") {
        let lower = gtk.to_ascii_lowercase();
        if lower.contains("dark") {
            return false;
        }
        if lower.contains("light") {
            return true;
        }
    }
    false
}
