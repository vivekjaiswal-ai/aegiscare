//! Complete crisp vector icon library for AegisCare.
//!
//! Covers all 12 pages, toolbar actions, theme toggles, list/grid views,
//! directional arrows (preventing missing Unicode tofu glyphs), and domain icons.

use egui::{
    pos2, vec2, Color32, Painter, Pos2, Rect, Response, Rounding, Sense, Shape, Stroke, Ui, Vec2,
};

use crate::theme::brand::shield_path_in;

/// Full vector icon set for AegisCare's Prism-inspired UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icon {
    // 12 Pages
    Dashboard,
    Scan,
    Results,
    Clean,
    Process,
    Monitor,
    SpeedUp,
    Protect,
    Updates,
    Rescue,
    Settings,
    About,
    // Theme toggles
    Sun,
    Moon,
    AutoTheme,
    // Toolbar, view & directional vector glyphs
    Command,
    Search,
    SidebarCollapse,
    SidebarExpand,
    Refresh,
    CheckCircle,
    Warning,
    Danger,
    Lock,
    Unlock,
    Vault,
    Quarantine,
    Globe,
    Cpu,
    Memory,
    Disk,
    Network,
    Thermometer,
    Folder,
    Sliders,
    Play,
    Stop,
    Pause,
    Kill,
    Archive,
    Download,
    Close,
    Minimize,
    Maximize,
    ArrowDown,
    ArrowUp,
    ArrowRight,
    ListView,
    GridView,
    Plus,
    More,
}

/// Allocate a square box of `size` and paint `icon`.
pub fn icon_widget(ui: &mut Ui, icon: Icon, size: f32, color: Color32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_icon(ui.painter(), icon, rect.center(), size, color);
    response
}

/// Draw a crisp vector icon centred on `center`, fitted inside a `size x size` box.
pub fn paint_icon(painter: &Painter, icon: Icon, center: Pos2, size: f32, color: Color32) {
    let r = size * 0.5;
    let sw = (size * 0.088).max(1.25);
    let stroke = Stroke::new(sw, color);
    let fade = color.gamma_multiply(0.55);
    let fade_stroke = Stroke::new(sw, fade);

    match icon {
        Icon::Dashboard | Icon::GridView => {
            let gap = size * 0.10;
            let cell = (size * 0.76 - gap) * 0.5;
            for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                let c = center + vec2(dx * (cell * 0.5 + gap * 0.5), dy * (cell * 0.5 + gap * 0.5));
                painter.rect_stroke(
                    Rect::from_center_size(c, Vec2::splat(cell)),
                    Rounding::same(1.8),
                    stroke,
                );
            }
        }
        Icon::ListView => {
            for dy in [-0.26, 0.0, 0.26] {
                let y = center.y + size * dy;
                painter.circle_filled(pos2(center.x - r * 0.58, y), sw * 0.75, color);
                painter.line_segment(
                    [pos2(center.x - r * 0.30, y), pos2(center.x + r * 0.68, y)],
                    stroke,
                );
            }
        }
        Icon::Plus => {
            painter.line_segment(
                [center + vec2(-r * 0.55, 0.0), center + vec2(r * 0.55, 0.0)],
                stroke,
            );
            painter.line_segment(
                [center + vec2(0.0, -r * 0.55), center + vec2(0.0, r * 0.55)],
                stroke,
            );
        }
        Icon::More => {
            for dx in [-0.36, 0.0, 0.36] {
                painter.circle_filled(center + vec2(r * dx, 0.0), sw * 0.95, color);
            }
        }
        Icon::ArrowDown => {
            painter.line_segment(
                [center + vec2(0.0, -r * 0.62), center + vec2(0.0, r * 0.56)],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(-r * 0.40, r * 0.14),
                    center + vec2(0.0, r * 0.58),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.40, r * 0.14),
                    center + vec2(0.0, r * 0.58),
                ],
                stroke,
            );
        }
        Icon::ArrowUp => {
            painter.line_segment(
                [center + vec2(0.0, r * 0.62), center + vec2(0.0, -r * 0.56)],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(-r * 0.40, -r * 0.14),
                    center + vec2(0.0, -r * 0.58),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.40, -r * 0.14),
                    center + vec2(0.0, -r * 0.58),
                ],
                stroke,
            );
        }
        Icon::ArrowRight => {
            painter.line_segment(
                [center + vec2(-r * 0.60, 0.0), center + vec2(r * 0.56, 0.0)],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.14, -r * 0.40),
                    center + vec2(r * 0.58, 0.0),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.14, r * 0.40),
                    center + vec2(r * 0.58, 0.0),
                ],
                stroke,
            );
        }
        Icon::Scan | Icon::Search => {
            let lens = center + vec2(-size * 0.06, -size * 0.06);
            painter.circle_stroke(lens, r * 0.50, stroke);
            painter.line_segment(
                [
                    lens + vec2(r * 0.36, r * 0.36),
                    center + vec2(r * 0.76, r * 0.76),
                ],
                stroke,
            );
            if icon == Icon::Scan {
                painter.line_segment(
                    [lens + vec2(-r * 0.26, 0.0), lens + vec2(r * 0.26, 0.0)],
                    fade_stroke,
                );
            }
        }
        Icon::Results => {
            let box_r = Rect::from_center_size(center, vec2(size * 0.72, size * 0.80));
            painter.rect_stroke(box_r, Rounding::same(2.2), stroke);
            for dy in [-0.18, 0.04, 0.24] {
                let y = center.y + size * dy;
                painter.circle_filled(pos2(center.x - size * 0.18, y), sw * 0.7, color);
                painter.line_segment(
                    [
                        pos2(center.x - size * 0.06, y),
                        pos2(center.x + size * 0.22, y),
                    ],
                    stroke,
                );
            }
        }
        Icon::Clean => {
            painter.line_segment(
                [center + vec2(0.0, -r * 0.80), center + vec2(0.0, r * 0.80)],
                stroke,
            );
            painter.line_segment(
                [center + vec2(-r * 0.80, 0.0), center + vec2(r * 0.80, 0.0)],
                stroke,
            );
            let d = r * 0.42;
            painter.line_segment([center + vec2(-d, -d), center + vec2(d, d)], fade_stroke);
            painter.line_segment([center + vec2(-d, d), center + vec2(d, -d)], fade_stroke);
        }
        Icon::Process => {
            let top = center + vec2(-r * 0.42, -r * 0.46);
            let b1 = center + vec2(r * 0.34, -r * 0.08);
            let b2 = center + vec2(r * 0.34, r * 0.48);
            painter.rect_stroke(
                Rect::from_center_size(top, vec2(r * 0.50, r * 0.38)),
                Rounding::same(1.5),
                stroke,
            );
            painter.rect_stroke(
                Rect::from_center_size(b1, vec2(r * 0.54, r * 0.34)),
                Rounding::same(1.5),
                stroke,
            );
            painter.rect_stroke(
                Rect::from_center_size(b2, vec2(r * 0.54, r * 0.34)),
                Rounding::same(1.5),
                stroke,
            );
            let trunk_x = top.x;
            painter.line_segment(
                [pos2(trunk_x, top.y + r * 0.19), pos2(trunk_x, b2.y)],
                fade_stroke,
            );
            painter.line_segment(
                [pos2(trunk_x, b1.y), pos2(b1.x - r * 0.27, b1.y)],
                fade_stroke,
            );
            painter.line_segment(
                [pos2(trunk_x, b2.y), pos2(b2.x - r * 0.27, b2.y)],
                fade_stroke,
            );
        }
        Icon::Monitor => {
            let frame = Rect::from_center_size(center, vec2(size * 0.84, size * 0.66));
            painter.rect_stroke(frame, Rounding::same(2.4), fade_stroke);
            let pts = vec![
                pos2(frame.left() + size * 0.10, center.y + size * 0.04),
                pos2(center.x - size * 0.14, center.y + size * 0.04),
                pos2(center.x - size * 0.05, center.y - size * 0.20),
                pos2(center.x + size * 0.06, center.y + size * 0.18),
                pos2(center.x + size * 0.16, center.y - size * 0.04),
                pos2(frame.right() - size * 0.10, center.y - size * 0.04),
            ];
            painter.add(Shape::line(pts, stroke));
        }
        Icon::SpeedUp => {
            const SEGS: usize = 10;
            for i in 0..SEGS {
                let a0 = std::f32::consts::PI + i as f32 / SEGS as f32 * std::f32::consts::PI;
                let a1 = std::f32::consts::PI + (i + 1) as f32 / SEGS as f32 * std::f32::consts::PI;
                painter.line_segment(
                    [
                        center + vec2(a0.cos(), a0.sin()) * r * 0.72,
                        center + vec2(a1.cos(), a1.sin()) * r * 0.72,
                    ],
                    stroke,
                );
            }
            let pivot = center + vec2(0.0, r * 0.16);
            painter.line_segment([pivot, center + vec2(r * 0.50, -r * 0.34)], stroke);
            painter.circle_filled(pivot, sw * 0.95, color);
        }
        Icon::Protect => {
            let rect = Rect::from_center_size(center, Vec2::splat(size * 0.82));
            let shield = shield_path_in(rect);
            for i in 0..shield.len() {
                painter.line_segment([shield[i], shield[(i + 1) % shield.len()]], stroke);
            }
            let check = [
                center + vec2(-size * 0.15, 0.0),
                center + vec2(-size * 0.04, size * 0.12),
                center + vec2(size * 0.18, -size * 0.14),
            ];
            painter.line_segment([check[0], check[1]], stroke);
            painter.line_segment([check[1], check[2]], stroke);
        }
        Icon::Updates | Icon::Download => {
            painter.line_segment(
                [center + vec2(0.0, -r * 0.66), center + vec2(0.0, r * 0.32)],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(-r * 0.32, -r * 0.02),
                    center + vec2(0.0, r * 0.32),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.32, -r * 0.02),
                    center + vec2(0.0, r * 0.32),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(-r * 0.60, r * 0.62),
                    center + vec2(r * 0.60, r * 0.62),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(-r * 0.60, r * 0.36),
                    center + vec2(-r * 0.60, r * 0.62),
                ],
                fade_stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.60, r * 0.36),
                    center + vec2(r * 0.60, r * 0.62),
                ],
                fade_stroke,
            );
        }
        Icon::Rescue => {
            painter.circle_stroke(center, r * 0.76, stroke);
            painter.line_segment(
                [center + vec2(0.0, -r * 0.42), center + vec2(0.0, r * 0.42)],
                stroke,
            );
            painter.line_segment(
                [center + vec2(-r * 0.42, 0.0), center + vec2(r * 0.42, 0.0)],
                stroke,
            );
        }
        Icon::Settings => {
            painter.circle_stroke(center, r * 0.46, stroke);
            painter.circle_stroke(center, r * 0.20, fade_stroke);
            let tooth_stroke = Stroke::new(sw * 1.2, color);
            for i in 0..8 {
                let angle = i as f32 / 8.0 * std::f32::consts::TAU;
                let (sin, cos) = angle.sin_cos();
                painter.line_segment(
                    [
                        center + vec2(cos, sin) * r * 0.56,
                        center + vec2(cos, sin) * r * 0.80,
                    ],
                    tooth_stroke,
                );
            }
        }
        Icon::About => {
            painter.circle_stroke(center, r * 0.78, stroke);
            painter.circle_filled(center + vec2(0.0, -r * 0.36), sw * 0.95, color);
            painter.line_segment(
                [center + vec2(0.0, -r * 0.08), center + vec2(0.0, r * 0.44)],
                stroke,
            );
        }
        Icon::Sun => {
            painter.circle_filled(center, r * 0.34, color);
            for i in 0..8 {
                let angle = i as f32 / 8.0 * std::f32::consts::TAU;
                let (sin, cos) = angle.sin_cos();
                painter.line_segment(
                    [
                        center + vec2(cos, sin) * r * 0.54,
                        center + vec2(cos, sin) * r * 0.82,
                    ],
                    stroke,
                );
            }
        }
        Icon::Moon => {
            const SEGS: usize = 14;
            let mut pts = Vec::with_capacity(SEGS + 1);
            for i in 0..=SEGS {
                let a = -0.75 + i as f32 / SEGS as f32 * 4.4;
                pts.push(center + vec2(a.cos(), a.sin()) * r * 0.66);
            }
            painter.add(Shape::line(pts, stroke));
            let inner_c = center + vec2(r * 0.28, -r * 0.22);
            let mut inner = Vec::with_capacity(10);
            for i in 0..=9 {
                let a = 1.45 + i as f32 / 9.0 * 2.1;
                inner.push(inner_c + vec2(a.cos(), a.sin()) * r * 0.46);
            }
            painter.add(Shape::line(inner, fade_stroke));
        }
        Icon::AutoTheme => {
            let rad = r * 0.70;
            painter.circle_stroke(center, rad, stroke);
            let mut semi = Vec::with_capacity(13);
            for i in 0..=12 {
                let a = std::f32::consts::FRAC_PI_2 + (i as f32 / 12.0) * std::f32::consts::PI;
                semi.push(center + vec2(a.cos(), a.sin()) * rad);
            }
            painter.add(Shape::convex_polygon(semi, color, Stroke::NONE));
        }
        Icon::Command => {
            let d = r * 0.34;
            let cr = r * 0.22;
            painter.rect_stroke(
                Rect::from_center_size(center, Vec2::splat(d * 2.0)),
                Rounding::ZERO,
                stroke,
            );
            for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                painter.circle_stroke(
                    center + vec2(dx * (d + cr * 0.55), dy * (d + cr * 0.55)),
                    cr,
                    stroke,
                );
            }
        }
        Icon::SidebarCollapse => {
            let box_r = Rect::from_center_size(center, vec2(size * 0.78, size * 0.68));
            painter.rect_stroke(box_r, Rounding::same(2.0), stroke);
            let split = box_r.left() + box_r.width() * 0.34;
            painter.line_segment(
                [pos2(split, box_r.top()), pos2(split, box_r.bottom())],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.26, -r * 0.16),
                    center + vec2(r * 0.06, 0.0),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.26, r * 0.16),
                    center + vec2(r * 0.06, 0.0),
                ],
                stroke,
            );
        }
        Icon::SidebarExpand => {
            let box_r = Rect::from_center_size(center, vec2(size * 0.78, size * 0.68));
            painter.rect_stroke(box_r, Rounding::same(2.0), stroke);
            let split = box_r.left() + box_r.width() * 0.34;
            painter.line_segment(
                [pos2(split, box_r.top()), pos2(split, box_r.bottom())],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.06, -r * 0.16),
                    center + vec2(r * 0.26, 0.0),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    center + vec2(r * 0.06, r * 0.16),
                    center + vec2(r * 0.26, 0.0),
                ],
                stroke,
            );
        }
        Icon::Refresh => {
            const SEGS: usize = 14;
            let mut pts = Vec::with_capacity(SEGS + 1);
            for i in 0..=SEGS {
                let a = -0.5 + i as f32 / SEGS as f32 * 4.8;
                pts.push(center + vec2(a.cos(), a.sin()) * r * 0.64);
            }
            painter.add(Shape::line(pts, stroke));
            let tip = center + vec2((-0.5_f32).cos(), (-0.5_f32).sin()) * r * 0.64;
            painter.line_segment([tip, tip + vec2(-r * 0.26, -r * 0.04)], stroke);
            painter.line_segment([tip, tip + vec2(r * 0.04, -r * 0.26)], stroke);
        }
        Icon::CheckCircle => {
            painter.circle_stroke(center, r * 0.76, stroke);
            let pts = vec![
                center + vec2(-r * 0.32, r * 0.02),
                center + vec2(-r * 0.08, r * 0.26),
                center + vec2(r * 0.36, -r * 0.24),
            ];
            painter.add(Shape::line(pts, stroke));
        }
        Icon::Warning => {
            let tri = vec![
                center + vec2(0.0, -r * 0.74),
                center + vec2(r * 0.76, r * 0.64),
                center + vec2(-r * 0.76, r * 0.64),
                center + vec2(0.0, -r * 0.74),
            ];
            painter.add(Shape::line(tri, stroke));
            painter.line_segment(
                [center + vec2(0.0, -r * 0.20), center + vec2(0.0, r * 0.20)],
                stroke,
            );
            painter.circle_filled(center + vec2(0.0, r * 0.42), sw * 0.75, color);
        }
        Icon::Danger | Icon::Kill => {
            painter.circle_stroke(center, r * 0.76, stroke);
            let d = r * 0.32;
            painter.line_segment([center + vec2(-d, -d), center + vec2(d, d)], stroke);
            painter.line_segment([center + vec2(-d, d), center + vec2(d, -d)], stroke);
        }
        Icon::Lock | Icon::Vault => {
            let body = Rect::from_center_size(
                center + vec2(0.0, r * 0.24),
                vec2(size * 0.62, size * 0.46),
            );
            painter.rect_stroke(body, Rounding::same(2.0), stroke);
            const SEGS: usize = 8;
            for i in 0..SEGS {
                let a0 = std::f32::consts::PI + i as f32 / SEGS as f32 * std::f32::consts::PI;
                let a1 = std::f32::consts::PI + (i + 1) as f32 / SEGS as f32 * std::f32::consts::PI;
                let sc = center + vec2(0.0, -r * 0.22);
                painter.line_segment(
                    [
                        sc + vec2(a0.cos(), a0.sin()) * r * 0.30,
                        sc + vec2(a1.cos(), a1.sin()) * r * 0.30,
                    ],
                    stroke,
                );
            }
            painter.circle_filled(body.center(), sw * 0.85, color);
        }
        Icon::Unlock => {
            let body = Rect::from_center_size(
                center + vec2(0.0, r * 0.24),
                vec2(size * 0.62, size * 0.46),
            );
            painter.rect_stroke(body, Rounding::same(2.0), stroke);
            let sc = center + vec2(r * 0.12, -r * 0.24);
            painter.line_segment(
                [
                    sc + vec2(-r * 0.30, r * 0.02),
                    sc + vec2(-r * 0.30, -r * 0.22),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    sc + vec2(-r * 0.30, -r * 0.22),
                    sc + vec2(r * 0.20, -r * 0.22),
                ],
                stroke,
            );
            painter.circle_filled(body.center(), sw * 0.85, color);
        }
        Icon::Quarantine => {
            let hex_r = r * 0.76;
            let pts: Vec<Pos2> = (0..=6)
                .map(|i| {
                    let a = i as f32 / 6.0 * std::f32::consts::TAU - std::f32::consts::FRAC_PI_6;
                    center + vec2(a.cos(), a.sin()) * hex_r
                })
                .collect();
            painter.add(Shape::line(pts, stroke));
            painter.circle_filled(center, r * 0.20, color);
        }
        Icon::Globe | Icon::Network => {
            painter.circle_stroke(center, r * 0.74, stroke);
            painter.line_segment(
                [center + vec2(-r * 0.74, 0.0), center + vec2(r * 0.74, 0.0)],
                fade_stroke,
            );
            painter.line_segment(
                [center + vec2(0.0, -r * 0.74), center + vec2(0.0, r * 0.74)],
                fade_stroke,
            );
            painter.rect_stroke(
                Rect::from_center_size(center, vec2(r * 0.66, r * 1.44)),
                Rounding::same(r * 0.33),
                fade_stroke,
            );
        }
        Icon::Cpu => {
            let core = Rect::from_center_size(center, Vec2::splat(size * 0.46));
            painter.rect_stroke(core, Rounding::same(2.0), stroke);
            for offset in [-0.14, 0.14] {
                let d = size * offset;
                painter.line_segment(
                    [
                        pos2(center.x + d, core.top()),
                        pos2(center.x + d, core.top() - r * 0.26),
                    ],
                    fade_stroke,
                );
                painter.line_segment(
                    [
                        pos2(center.x + d, core.bottom()),
                        pos2(center.x + d, core.bottom() + r * 0.26),
                    ],
                    fade_stroke,
                );
                painter.line_segment(
                    [
                        pos2(core.left(), center.y + d),
                        pos2(core.left() - r * 0.26, center.y + d),
                    ],
                    fade_stroke,
                );
                painter.line_segment(
                    [
                        pos2(core.right(), center.y + d),
                        pos2(core.right() + r * 0.26, center.y + d),
                    ],
                    fade_stroke,
                );
            }
        }
        Icon::Memory => {
            let stick = Rect::from_center_size(center, vec2(size * 0.82, size * 0.44));
            painter.rect_stroke(stick, Rounding::same(2.0), stroke);
            for dx in [-0.22, 0.0, 0.22] {
                painter.rect_filled(
                    Rect::from_center_size(
                        center + vec2(size * dx, 0.0),
                        vec2(size * 0.12, size * 0.18),
                    ),
                    Rounding::same(1.0),
                    fade,
                );
            }
        }
        Icon::Disk => {
            let drive = Rect::from_center_size(center, vec2(size * 0.72, size * 0.80));
            painter.rect_stroke(drive, Rounding::same(2.2), stroke);
            painter.circle_stroke(center + vec2(0.0, -r * 0.14), r * 0.32, fade_stroke);
            painter.circle_filled(center + vec2(r * 0.20, r * 0.46), sw * 0.7, color);
        }
        Icon::Thermometer => {
            painter.line_segment(
                [center + vec2(0.0, -r * 0.72), center + vec2(0.0, r * 0.28)],
                stroke,
            );
            painter.circle_filled(center + vec2(0.0, r * 0.46), r * 0.26, color);
        }
        Icon::Folder => {
            let body = Rect::from_center_size(
                center + vec2(0.0, r * 0.12),
                vec2(size * 0.78, size * 0.56),
            );
            painter.rect_stroke(body, Rounding::same(2.0), stroke);
            painter.line_segment(
                [
                    body.left_top(),
                    pos2(body.left() + size * 0.28, body.top() - size * 0.14),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    pos2(body.left() + size * 0.28, body.top() - size * 0.14),
                    pos2(body.left() + size * 0.42, body.top()),
                ],
                stroke,
            );
        }
        Icon::Sliders => {
            for (dy, knob_x) in [(-0.26, -0.15), (0.0, 0.18), (0.26, -0.04)] {
                let y = center.y + size * dy;
                painter.line_segment(
                    [pos2(center.x - r * 0.74, y), pos2(center.x + r * 0.74, y)],
                    fade_stroke,
                );
                painter.circle_filled(pos2(center.x + size * knob_x, y), sw * 1.2, color);
            }
        }
        Icon::Play => {
            let pts = vec![
                center + vec2(-r * 0.34, -r * 0.54),
                center + vec2(r * 0.52, 0.0),
                center + vec2(-r * 0.34, r * 0.54),
            ];
            painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
        }
        Icon::Stop => {
            painter.rect_filled(
                Rect::from_center_size(center, Vec2::splat(size * 0.54)),
                Rounding::same(2.0),
                color,
            );
        }
        Icon::Pause => {
            painter.rect_filled(
                Rect::from_center_size(
                    center + vec2(-r * 0.24, 0.0),
                    vec2(size * 0.18, size * 0.58),
                ),
                Rounding::same(1.0),
                color,
            );
            painter.rect_filled(
                Rect::from_center_size(
                    center + vec2(r * 0.24, 0.0),
                    vec2(size * 0.18, size * 0.58),
                ),
                Rounding::same(1.0),
                color,
            );
        }
        Icon::Archive => {
            let r_box = Rect::from_center_size(center, Vec2::splat(size * 0.76));
            painter.rect_stroke(r_box, Rounding::same(2.4), stroke);
            painter.line_segment(
                [
                    pos2(r_box.left(), center.y - r * 0.18),
                    pos2(r_box.right(), center.y - r * 0.18),
                ],
                stroke,
            );
            painter.rect_filled(
                Rect::from_center_size(
                    center + vec2(0.0, r * 0.20),
                    vec2(size * 0.28, size * 0.12),
                ),
                Rounding::same(1.5),
                color,
            );
        }
        Icon::Close => {
            let d = r * 0.50;
            painter.line_segment([center + vec2(-d, -d), center + vec2(d, d)], stroke);
            painter.line_segment([center + vec2(-d, d), center + vec2(d, -d)], stroke);
        }
        Icon::Minimize => {
            painter.line_segment(
                [center + vec2(-r * 0.52, 0.0), center + vec2(r * 0.52, 0.0)],
                stroke,
            );
        }
        Icon::Maximize => {
            painter.rect_stroke(
                Rect::from_center_size(center, Vec2::splat(size * 0.54)),
                Rounding::same(1.2),
                stroke,
            );
        }
    }
}
