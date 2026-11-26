//! AegisCare brand identity and vector artwork.
//!
//! Everything here is drawn with egui primitives, so the logo and icons stay
//! crisp at any scale and never require an image asset. Supports both Dark and
//! Normal/Light Looking-Glass palettes plus subtle specular shimmer sweeps.

use egui::{
    pos2, vec2, Color32, Mesh, Painter, Pos2, Rect, Response, Sense, Shape, Stroke, Ui, Vec2,
};

use crate::theme::palette::ThemePalette;

/// Product name.
pub const APP_NAME: &str = "AegisCare";
/// Short product name.
pub const SHORT_NAME: &str = "Aegis";
/// Product version shown on the About page.
pub const VERSION: &str = "1.0.0";
/// Brand tagline.
pub const TAGLINE: &str = "Clean | Optimize | Protect";
/// One-line descriptor.
pub const DESCRIPTOR: &str = "Offline system care for Windows, Linux and macOS";

/// Brand cyan (identical to `theme::ACCENT`).
pub const CYAN: Color32 = Color32::from_rgb(0x3D, 0xDC, 0xFF);
/// Brand violet (identical to `theme::ACCENT2`).
pub const VIOLET: Color32 = Color32::from_rgb(0x8B, 0x5C, 0xF6);
/// Brand ink (identical to `theme::TEXT`).
pub const INK: Color32 = Color32::from_rgb(0xF8, 0xFA, 0xFC);
/// Brand navy (identical to `theme::BG`).
pub const DEEP: Color32 = Color32::from_rgb(0x06, 0x09, 0x13);

/// Compatibility navigation icon enum used by [`crate::theme::nav_item`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NavIcon {
    Dashboard,
    Scan,
    Results,
    Clean,
    Process,
    Monitor,
    Speed,
    Shield,
    Updates,
    Rescue,
    Settings,
    Info,
}

/// Shield outline in unit coordinates (0..1). Public so tests and other
/// vector artwork can reuse exactly the same silhouette.
pub const SHIELD_UNIT: [(f32, f32); 12] = [
    (0.500, 0.045),
    (0.860, 0.150),
    (0.930, 0.220),
    (0.895, 0.560),
    (0.805, 0.745),
    (0.660, 0.880),
    (0.500, 0.960),
    (0.340, 0.880),
    (0.195, 0.745),
    (0.105, 0.560),
    (0.070, 0.220),
    (0.140, 0.150),
];

/// The square the logo is drawn into for a requested size.
pub fn logo_bounds(size: f32) -> Rect {
    Rect::from_min_size(Pos2::ZERO, Vec2::splat(size.max(0.0)))
}

/// Shield silhouette for a square logo of `size` pixels, in local coordinates
/// `(0,0)..(size,size)`.
pub fn shield_path(size: f32) -> Vec<Pos2> {
    SHIELD_UNIT
        .iter()
        .map(|(x, y)| pos2(x * size, y * size))
        .collect()
}

/// Shield silhouette mapped into an arbitrary rectangle.
pub fn shield_path_in(rect: Rect) -> Vec<Pos2> {
    SHIELD_UNIT
        .iter()
        .map(|(x, y)| {
            pos2(
                rect.left() + x * rect.width(),
                rect.top() + y * rect.height(),
            )
        })
        .collect()
}

/// Orbit ellipse for a square logo of `size` pixels, in local coordinates.
/// Exposed so tests can verify the whole mark stays inside its bounds.
pub fn orbit_path(size: f32) -> Vec<Pos2> {
    const SEGMENTS: usize = 40;
    let size = size.max(0.0);
    let center = pos2(size * 0.5, size * 0.5);
    let rx = size * 0.470;
    let ry = size * 0.185;
    let rotation = -0.42_f32;
    let (sin_r, cos_r) = rotation.sin_cos();
    (0..=SEGMENTS)
        .map(|i| {
            let angle = i as f32 / SEGMENTS as f32 * std::f32::consts::TAU;
            let (sin_a, cos_a) = angle.sin_cos();
            let x = rx * cos_a;
            let y = ry * sin_a;
            center + vec2(x * cos_r - y * sin_r, x * sin_r + y * cos_r)
        })
        .collect()
}

/// Linear colour interpolation in sRGBA space.
pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let [ar, ag, ab, aa] = a.to_srgba_unmultiplied();
    let [br, bg, bb, ba] = b.to_srgba_unmultiplied();
    let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(mix(ar, br), mix(ag, bg), mix(ab, bb), mix(aa, ba))
}

/// A point on the accent gradient (cyan -> violet).
pub fn accent_gradient(t: f32) -> Color32 {
    lerp_color(CYAN, VIOLET, t)
}

/// Allocation-free translucent colour helper. `alpha` is 0..=1.
pub fn translucent(color: Color32, alpha: f32) -> Color32 {
    let [r, g, b, _] = color.to_srgba_unmultiplied();
    Color32::from_rgba_unmultiplied(r, g, b, (alpha.clamp(0.0, 1.0) * 255.0) as u8)
}

/// Paint the shield + orbit + check logo into `rect` using the default dark palette.
pub fn paint_logo(painter: &Painter, rect: Rect) {
    let palette = ThemePalette::dark();
    paint_logo_themed(painter, rect, &palette, 0.0);
}

/// Paint the upgraded adaptive Aegis Shield logo with layered gradient strokes,
/// tilted orbit ring, central spark/check, and subtle animated specular shimmer.
pub fn paint_logo_themed(
    painter: &Painter,
    rect: Rect,
    palette: &ThemePalette,
    shimmer_phase: f32,
) {
    let side = rect.width().min(rect.height());
    if side < 4.0 {
        return;
    }
    let rect = Rect::from_center_size(rect.center(), Vec2::splat(side));
    let unit = side;
    let center = rect.center();
    let stroke = (unit * 0.044).max(1.25);

    let c1 = palette.accent;
    let c2 = palette.accent2;
    let check_ink = if palette.is_light() {
        Color32::from_rgb(0x0F, 0x17, 0x2A)
    } else {
        INK
    };

    // Back half of the orbit ellipse.
    paint_orbit_colored(
        painter,
        center,
        unit * 0.470,
        unit * 0.185,
        -0.42,
        (unit * 0.030).max(1.0),
        c1,
        c2,
        if palette.is_light() { 0.85 } else { 0.78 },
    );

    // Translucent frosted gradient shield body.
    let body = shield_path_in(rect);
    let mut mesh = Mesh::default();
    let center_alpha = if palette.is_light() { 0.22 } else { 0.30 };
    let edge_alpha = if palette.is_light() { 0.12 } else { 0.13 };
    mesh.colored_vertex(center, translucent(lerp_color(c1, c2, 0.48), center_alpha));
    for point in &body {
        let t = ((point.y - rect.top()) / rect.height()).clamp(0.0, 1.0);
        mesh.colored_vertex(*point, translucent(lerp_color(c1, c2, t), edge_alpha));
    }
    for i in 0..body.len() {
        let next = (i + 1) % body.len();
        mesh.add_triangle(0, 1 + i as u32, 1 + next as u32);
    }
    painter.add(Shape::mesh(mesh));

    // Inner specular bevel highlight along upper shield crown.
    let inner_shield = shield_path_in(rect.shrink(stroke * 1.45));
    let specular = if palette.is_light() {
        translucent(Color32::WHITE, 0.72)
    } else {
        translucent(Color32::WHITE, 0.24)
    };
    for pair in [
        (inner_shield[11], inner_shield[0]),
        (inner_shield[0], inner_shield[1]),
        (inner_shield[1], inner_shield[2]),
    ] {
        painter.line_segment(
            [pair.0, pair.1],
            Stroke::new((stroke * 0.55).max(0.8), specular),
        );
    }

    // Subtle animated specular shimmer sweep across shield body.
    let phase = if shimmer_phase.is_finite() {
        (shimmer_phase * 0.22).rem_euclid(1.0)
    } else {
        0.0
    };
    if phase > 0.05 && phase < 0.95 && side >= 20.0 {
        let sweep_t = (phase - 0.05) / 0.90;
        let x0 = rect.left() + rect.width() * (0.18 + sweep_t * 0.62);
        let a = pos2(x0 - unit * 0.14, rect.top() + unit * 0.22);
        let b = pos2(x0 + unit * 0.14, rect.bottom() - unit * 0.22);
        let sheen_alpha =
            (std::f32::consts::PI * sweep_t).sin() * if palette.is_light() { 0.34 } else { 0.16 };
        painter.line_segment(
            [a, b],
            Stroke::new(
                (unit * 0.08).max(2.0),
                translucent(Color32::WHITE, sheen_alpha),
            ),
        );
    }

    // Layered gradient shield outline with round joints.
    let outline = shield_path_in(rect.shrink(stroke * 0.5));
    for i in 0..outline.len() {
        let a = outline[i];
        let b = outline[(i + 1) % outline.len()];
        let t = (i as f32 + 0.5) / outline.len() as f32;
        let color = lerp_color(c1, c2, t);
        painter.line_segment([a, b], Stroke::new(stroke, color));
        painter.circle_filled(a, stroke * 0.5, color);
    }

    // Central crisp check mark with soft accent halo.
    let check = [
        rect.lerp_inside(vec2(0.315, 0.510)),
        rect.lerp_inside(vec2(0.445, 0.640)),
        rect.lerp_inside(vec2(0.700, 0.350)),
    ];
    let check_width = (unit * 0.086).max(1.8);
    let glow_alpha = if palette.is_light() { 0.18 } else { 0.14 };
    for pair in check.windows(2) {
        painter.line_segment(
            [pair[0], pair[1]],
            Stroke::new(check_width * 2.2, translucent(c1, glow_alpha)),
        );
    }
    for pair in check.windows(2) {
        painter.line_segment([pair[0], pair[1]], Stroke::new(check_width, check_ink));
    }
    for pt in check {
        painter.circle_filled(pt, check_width * 0.5, check_ink);
    }

    // Luminous spark on the orbit ellipse (drifts gently with shimmer phase).
    let spark_angle = -0.62 + (shimmer_phase * 0.4).sin() * 0.12;
    let (sin_r, cos_r) = (-0.42_f32).sin_cos();
    let sx = unit * 0.470 * spark_angle.cos();
    let sy = unit * 0.185 * spark_angle.sin();
    let spark = center + vec2(sx * cos_r - sy * sin_r, sx * sin_r + sy * cos_r);
    painter.circle_filled(spark, (unit * 0.052).max(2.0), translucent(c1, 0.32));
    painter.circle_filled(spark, (unit * 0.030).max(1.4), c1);
    painter.circle_filled(spark, (unit * 0.015).max(0.8), Color32::WHITE);
}

#[allow(clippy::too_many_arguments)]
fn paint_orbit_colored(
    painter: &Painter,
    center: Pos2,
    rx: f32,
    ry: f32,
    rotation: f32,
    width: f32,
    c1: Color32,
    c2: Color32,
    alpha: f32,
) {
    const SEGMENTS: usize = 40;
    let (sin_r, cos_r) = rotation.sin_cos();
    let point = |angle: f32| {
        let (sin_a, cos_a) = angle.sin_cos();
        let x = rx * cos_a;
        let y = ry * sin_a;
        center + vec2(x * cos_r - y * sin_r, x * sin_r + y * cos_r)
    };
    let mut previous = point(0.0);
    for i in 1..=SEGMENTS {
        let angle = i as f32 / SEGMENTS as f32 * std::f32::consts::TAU;
        let current = point(angle);
        let t = i as f32 / SEGMENTS as f32;
        painter.line_segment(
            [previous, current],
            Stroke::new(width, translucent(lerp_color(c1, c2, t), alpha)),
        );
        previous = current;
    }
}

/// Allocate space for and draw the AegisCare logo (default dark palette).
pub fn logo(ui: &mut Ui, size: f32) -> Response {
    let side = size.max(8.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
    paint_logo(ui.painter(), rect);
    response
}

/// Allocate space for and draw the adaptive AegisCare logo.
pub fn logo_themed(ui: &mut Ui, size: f32, palette: &ThemePalette, shimmer_phase: f32) -> Response {
    let side = size.max(8.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
    paint_logo_themed(ui.painter(), rect, palette, shimmer_phase);
    response
}

/// Compatibility alias for older shells that called `draw_logo`.
pub fn draw_logo(ui: &mut Ui, size: f32) -> Response {
    logo(ui, size)
}

/// Draw one navigation icon centred on `center`, inside a `size` box.
/// Delegates to [`crate::theme::icons::paint_icon`] so there is one vector icon source.
pub fn paint_nav_icon(painter: &Painter, icon: NavIcon, center: Pos2, size: f32, color: Color32) {
    use crate::theme::icons::{paint_icon, Icon};
    let mapped = match icon {
        NavIcon::Dashboard => Icon::Dashboard,
        NavIcon::Scan => Icon::Scan,
        NavIcon::Results => Icon::Results,
        NavIcon::Clean => Icon::Clean,
        NavIcon::Process => Icon::Process,
        NavIcon::Monitor => Icon::Monitor,
        NavIcon::Speed => Icon::SpeedUp,
        NavIcon::Shield => Icon::Protect,
        NavIcon::Updates => Icon::Updates,
        NavIcon::Rescue => Icon::Rescue,
        NavIcon::Settings => Icon::Settings,
        NavIcon::Info => Icon::About,
    };
    paint_icon(painter, mapped, center, size, color);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_path_stays_inside_its_bounds() {
        for size in [16.0_f32, 32.0, 64.0, 128.0, 512.0] {
            let bounds = logo_bounds(size);
            let shield = shield_path(size);
            assert_eq!(shield.len(), SHIELD_UNIT.len());
            for point in shield {
                assert!(point.x >= bounds.left() && point.x <= bounds.right());
                assert!(point.y >= bounds.top() && point.y <= bounds.bottom());
            }
            let orbit = orbit_path(size);
            assert!(orbit.len() > 16);
            for point in orbit {
                assert!(point.x >= bounds.left() && point.x <= bounds.right());
                assert!(point.y >= bounds.top() && point.y <= bounds.bottom());
            }
        }
    }

    #[test]
    fn logo_draws_in_dark_and_light_without_a_window() {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let response = logo(ui, 96.0);
                assert!(response.rect.width() >= 96.0);
                let light = logo_themed(ui, 64.0, &ThemePalette::light(), 1.25);
                assert!(light.rect.width() >= 64.0);
            });
        });
    }
}
