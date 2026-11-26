//! Calm Prism-inspired matte GPU canvas with a whisper-soft top-left teal
//! ambient glow (zero retro grid lines, zero loud rainbow bands, zero CPU pixel
//! buffers). Automatically pauses animation when unfocused.

use egui::{pos2, vec2, Color32, Mesh, Painter, Pos2, Rect, Shape, Ui};

use crate::theme::brand::{lerp_color, translucent};
use crate::theme::palette::{ThemePalette, AURORA_ALPHA, AURORA_SPEED};

/// Paint the calm matte canvas + whisper-soft top-left teal ambient glow directly
/// on the background layer painter.
pub fn paint_backdrop(
    painter: &Painter,
    rect: Rect,
    palette: &ThemePalette,
    time: f32,
    animate: bool,
    _health_tint: Option<Color32>,
) {
    if !rect.is_positive()
        || !rect.width().is_finite()
        || !rect.height().is_finite()
        || rect.width() < 1.0
        || rect.height() < 1.0
    {
        return;
    }

    let clipped = painter.with_clip_rect(rect);
    let time = if time.is_finite() { time } else { 0.0 };
    let phase = if animate { time * AURORA_SPEED } else { 0.4 };

    // Clean vertical matte canvas gradient (zero grid lines)
    let mid_y = rect.top() + rect.height() * 0.5;
    let mid_color = lerp_color(palette.bg_top, palette.bg_bottom, 0.5);
    let mut grad = Mesh::default();
    grad.colored_vertex(rect.left_top(), palette.bg_top);
    grad.colored_vertex(rect.right_top(), palette.bg_top);
    grad.colored_vertex(pos2(rect.left(), mid_y), mid_color);
    grad.colored_vertex(pos2(rect.right(), mid_y), mid_color);
    grad.colored_vertex(rect.left_bottom(), palette.bg_bottom);
    grad.colored_vertex(rect.right_bottom(), palette.bg_bottom);
    grad.add_triangle(0, 1, 2);
    grad.add_triangle(1, 3, 2);
    grad.add_triangle(2, 3, 4);
    grad.add_triangle(3, 5, 4);
    clipped.add(Shape::mesh(grad));

    // Whisper-soft top-left teal-cyan ambient glow behind the floating sidebar (alpha <= 0.085)
    let w = rect.width();
    let h = rect.height();
    let span = w.max(h);
    let glow_alpha = if palette.is_light() { 0.065 } else { 0.080 };
    let origin = pos2(
        rect.left() + w * (0.08 + 0.015 * (phase * 0.25).sin()),
        rect.top() + h * (0.10 + 0.015 * (phase * 0.20).cos()),
    );
    paint_soft_orb(
        &clipped,
        origin,
        span * 0.40,
        palette.aurora_primary,
        glow_alpha,
    );
}

/// Paint the page background inside a `Ui` (backwards-compatible entry point).
pub fn background(ui: &mut Ui, time: f32) {
    background_with(ui, time, AURORA_SPEED, AURORA_ALPHA);
}

/// [`background`] with runtime-tunable aurora speed and opacity.
pub fn background_with(ui: &mut Ui, time: f32, speed: f32, alpha: f32) {
    let rect = ui.available_rect_before_wrap();
    if !rect.is_positive()
        || !rect.width().is_finite()
        || !rect.height().is_finite()
        || rect.width() < 1.0
        || rect.height() < 1.0
    {
        return;
    }
    let palette = ThemePalette::dark();
    let time = if time.is_finite() { time } else { 0.0 };
    let speed = if speed.is_finite() {
        speed.max(0.0)
    } else {
        AURORA_SPEED
    };
    let alpha = if alpha.is_finite() {
        alpha.clamp(0.0, 0.09)
    } else {
        AURORA_ALPHA
    };
    let clipped = ui.painter().with_clip_rect(rect);

    let mut gradient = Mesh::default();
    gradient.colored_vertex(rect.left_top(), palette.bg_top);
    gradient.colored_vertex(rect.right_top(), palette.bg_top);
    gradient.colored_vertex(rect.left_bottom(), palette.bg_bottom);
    gradient.colored_vertex(rect.right_bottom(), palette.bg_bottom);
    gradient.add_triangle(0, 1, 2);
    gradient.add_triangle(1, 3, 2);
    clipped.add(Shape::mesh(gradient));

    let t = time * speed;
    let width = rect.width();
    let height = rect.height();
    let span = width.max(height);
    let top_left = pos2(
        rect.left() + width * (0.09 + 0.015 * (t * 0.23).sin()),
        rect.top() + height * (0.11 + 0.015 * (t * 0.19).cos()),
    );
    paint_soft_orb(
        &clipped,
        top_left,
        span * 0.40,
        palette.aurora_primary,
        alpha,
    );
}

/// Two-ring smooth Gaussian-like radial bloom orb rendered purely as a GPU mesh.
fn paint_soft_orb(painter: &Painter, center: Pos2, radius: f32, color: Color32, alpha: f32) {
    if alpha <= 0.001 || radius <= 1.0 {
        return;
    }
    const SEGMENTS: usize = 28;
    let mid_r = radius * 0.48;
    let mut mesh = Mesh::default();

    mesh.colored_vertex(center, translucent(color, alpha));
    let mid_col = translucent(color, alpha * 0.34);
    for i in 0..=SEGMENTS {
        let angle = i as f32 / SEGMENTS as f32 * std::f32::consts::TAU;
        let pt = center + vec2(angle.cos(), angle.sin()) * mid_r;
        mesh.colored_vertex(pt, mid_col);
    }
    let rim_col = translucent(color, 0.0);
    for i in 0..=SEGMENTS {
        let angle = i as f32 / SEGMENTS as f32 * std::f32::consts::TAU;
        let pt = center + vec2(angle.cos(), angle.sin()) * radius;
        mesh.colored_vertex(pt, rim_col);
    }

    let outer_base = (SEGMENTS + 2) as u32;
    for i in 0..SEGMENTS {
        let m0 = 1 + i as u32;
        let m1 = 2 + i as u32;
        let o0 = outer_base + i as u32;
        let o1 = outer_base + 1 + i as u32;
        mesh.add_triangle(0, m0, m1);
        mesh.add_triangle(m0, o0, o1);
        mesh.add_triangle(m0, o1, m1);
    }
    painter.add(Shape::mesh(mesh));
}
