//! Live GPU-rendered telemetry charts: anti-aliased spline/area charts,
//! dual-series throughput charts, mini sparklines, and per-core CPU bar grids.

use std::collections::VecDeque;

use egui::{
    pos2, vec2, Align2, Color32, FontId, Mesh, Painter, Pos2, Rect, Rounding, Sense, Shape, Stroke,
    Ui, Vec2,
};

use crate::theme::brand::{lerp_color, translucent};
use crate::theme::palette::ThemePalette;

/// Fixed-capacity telemetry sample ring buffer.
#[derive(Debug, Clone)]
pub struct TelemetrySeries {
    samples: VecDeque<f32>,
    capacity: usize,
}

impl TelemetrySeries {
    pub fn new(capacity: usize) -> Self {
        Self {
            samples: VecDeque::with_capacity(capacity.max(2)),
            capacity: capacity.max(2),
        }
    }

    pub fn push(&mut self, value: f32) {
        let value = if value.is_finite() {
            value.max(0.0)
        } else {
            0.0
        };
        if self.samples.len() >= self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(value);
    }

    pub fn values(&self) -> Vec<f32> {
        self.samples.iter().copied().collect()
    }

    pub fn latest(&self) -> f32 {
        self.samples.back().copied().unwrap_or(0.0)
    }

    pub fn peak(&self) -> f32 {
        self.samples.iter().copied().fold(0.0_f32, f32::max)
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }
}

/// Catmull-Rom smooth spline sampling through `(x, y)` control points.
fn catmull_rom_points(points: &[Pos2], subdivisions: usize) -> Vec<Pos2> {
    if points.len() < 3 || subdivisions <= 1 {
        return points.to_vec();
    }
    let mut out = Vec::with_capacity((points.len() - 1) * subdivisions + 1);
    for i in 0..(points.len() - 1) {
        let p0 = points[i.saturating_sub(1)];
        let p1 = points[i];
        let p2 = points[i + 1];
        let p3 = points[(i + 2).min(points.len() - 1)];
        for step in 0..subdivisions {
            let t = step as f32 / subdivisions as f32;
            let t2 = t * t;
            let t3 = t2 * t;
            let x = 0.5
                * ((2.0 * p1.x)
                    + (-p0.x + p2.x) * t
                    + (2.0 * p0.x - 5.0 * p1.x + 4.0 * p2.x - p3.x) * t2
                    + (-p0.x + 3.0 * p1.x - 3.0 * p2.x + p3.x) * t3);
            let y = 0.5
                * ((2.0 * p1.y)
                    + (-p0.y + p2.y) * t
                    + (2.0 * p0.y - 5.0 * p1.y + 4.0 * p2.y - p3.y) * t2
                    + (-p0.y + 3.0 * p1.y - 3.0 * p2.y + p3.y) * t3);
            out.push(pos2(x, y));
        }
    }
    if let Some(&last) = points.last() {
        out.push(last);
    }
    out
}

fn paint_spline_series(
    painter: &Painter,
    plot: Rect,
    values: &[f32],
    max_val: f32,
    color: Color32,
    fill_alpha: f32,
    stroke_width: f32,
) {
    if values.len() < 2 || plot.width() < 4.0 || plot.height() < 4.0 {
        return;
    }
    let max_val = max_val.max(0.001);
    let n = values.len();
    let control: Vec<Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = plot.left() + (i as f32 / (n - 1) as f32) * plot.width();
            let norm = (v / max_val).clamp(0.0, 1.0);
            let y = plot.bottom() - norm * (plot.height() - 4.0) - 2.0;
            pos2(x, y)
        })
        .collect();

    let smooth = catmull_rom_points(&control, 4)
        .into_iter()
        .map(|pt| {
            pos2(
                pt.x.clamp(plot.left(), plot.right()),
                pt.y.clamp(plot.top(), plot.bottom()),
            )
        })
        .collect::<Vec<_>>();

    // Translucent area fill gradient under the curve
    if fill_alpha > 0.005 && smooth.len() >= 2 {
        let mut mesh = Mesh::default();
        let top_col = translucent(color, fill_alpha);
        let bot_col = translucent(color, 0.0);
        for pt in &smooth {
            mesh.colored_vertex(*pt, top_col);
            mesh.colored_vertex(pos2(pt.x, plot.bottom()), bot_col);
        }
        for i in 0..(smooth.len() - 1) {
            let a = (i * 2) as u32;
            let b = a + 1;
            let c = a + 2;
            let d = a + 3;
            mesh.add_triangle(a, c, b);
            mesh.add_triangle(c, d, b);
        }
        painter.add(Shape::mesh(mesh));
    }

    // Crisp anti-aliased spline stroke
    painter.add(Shape::line(
        smooth.clone(),
        Stroke::new(stroke_width, color),
    ));

    // Luminous live head dot
    if let Some(&last) = smooth.last() {
        painter.circle_filled(last, stroke_width * 2.2, translucent(color, 0.28));
        painter.circle_filled(last, stroke_width * 1.15, color);
    }
}

/// Full spline + area telemetry chart card body.
#[allow(clippy::too_many_arguments)]
pub fn spline_area_chart(
    ui: &mut Ui,
    palette: &ThemePalette,
    title: &str,
    readout: &str,
    values: &[f32],
    max_val: f32,
    accent: Color32,
    height: f32,
) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(title)
                .size(12.5)
                .strong()
                .color(palette.text),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                egui::RichText::new(readout)
                    .size(12.5)
                    .strong()
                    .monospace()
                    .color(accent),
            );
        });
    });
    ui.add_space(6.0);

    let width = ui.available_width().max(80.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height.max(48.0)), Sense::hover());
    let painter = ui.painter().with_clip_rect(rect);

    painter.rect_filled(
        rect,
        Rounding::same(10.0),
        palette.track_bg.gamma_multiply(0.45),
    );
    painter.rect_stroke(
        rect,
        Rounding::same(10.0),
        Stroke::new(1.0_f32, palette.glass_border),
    );

    // Horizontal reference gridlines (25%, 50%, 75%)
    for frac in [0.25, 0.50, 0.75] {
        let y = rect.bottom() - rect.height() * frac;
        painter.line_segment(
            [pos2(rect.left() + 6.0, y), pos2(rect.right() - 6.0, y)],
            Stroke::new(1.0_f32, palette.grid_color),
        );
    }

    let plot = rect.shrink2(vec2(6.0, 6.0));
    paint_spline_series(
        &painter,
        plot,
        values,
        max_val,
        accent,
        if palette.is_light() { 0.24 } else { 0.28 },
        2.0,
    );
}

/// Dual-series spline chart (e.g. Disk Read/Write or Network RX/TX).
#[allow(clippy::too_many_arguments)]
pub fn dual_spline_chart(
    ui: &mut Ui,
    palette: &ThemePalette,
    title: &str,
    values_a: &[f32],
    label_a: &str,
    color_a: Color32,
    values_b: &[f32],
    label_b: &str,
    color_b: Color32,
    height: f32,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(
            egui::RichText::new(title)
                .size(12.5)
                .strong()
                .color(palette.text),
        );
        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(label_a)
                .size(11.0)
                .monospace()
                .color(color_a),
        );
        ui.label(
            egui::RichText::new(label_b)
                .size(11.0)
                .monospace()
                .color(color_b),
        );
    });
    ui.add_space(6.0);

    let width = ui.available_width().max(80.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height.max(48.0)), Sense::hover());
    let painter = ui.painter().with_clip_rect(rect);

    painter.rect_filled(
        rect,
        Rounding::same(10.0),
        palette.track_bg.gamma_multiply(0.45),
    );
    painter.rect_stroke(
        rect,
        Rounding::same(10.0),
        Stroke::new(1.0_f32, palette.glass_border),
    );

    for frac in [0.33, 0.66] {
        let y = rect.bottom() - rect.height() * frac;
        painter.line_segment(
            [pos2(rect.left() + 6.0, y), pos2(rect.right() - 6.0, y)],
            Stroke::new(1.0_f32, palette.grid_color),
        );
    }

    let peak_a = values_a.iter().copied().fold(0.0_f32, f32::max);
    let peak_b = values_b.iter().copied().fold(0.0_f32, f32::max);
    let max_val = (peak_a.max(peak_b) * 1.15).max(1024.0);
    let plot = rect.shrink2(vec2(6.0, 6.0));
    paint_spline_series(&painter, plot, values_a, max_val, color_a, 0.20, 1.9);
    paint_spline_series(&painter, plot, values_b, max_val, color_b, 0.16, 1.8);
}

/// Compact mini sparkline for KPI stat cards.
pub fn mini_sparkline(
    painter: &Painter,
    rect: Rect,
    values: &[f32],
    max_val: f32,
    accent: Color32,
) {
    if values.len() < 2 || rect.width() < 8.0 || rect.height() < 6.0 {
        return;
    }
    let clipped = painter.with_clip_rect(rect);
    paint_spline_series(&clipped, rect, values, max_val, accent, 0.22, 1.5);
}

/// Per-core CPU utilization bar grid.
pub fn core_bar_grid(ui: &mut Ui, palette: &ThemePalette, cores: &[f32]) {
    if cores.is_empty() {
        return;
    }
    let cols = if cores.len() <= 4 {
        cores.len()
    } else if cores.len() <= 8 {
        4
    } else {
        8
    };
    let gap = 8.0;
    let avail = (ui.available_width() - 4.0).max(120.0);
    let cell_w = ((avail - gap * (cols.saturating_sub(1) as f32)) / cols as f32).max(52.0);
    let cell_h = 40.0;

    for row_chunk in cores.chunks(cols).enumerate() {
        let (row_idx, chunk) = row_chunk;
        ui.horizontal(|ui| {
            for (c_idx, &pct) in chunk.iter().enumerate() {
                let core_num = row_idx * cols + c_idx;
                let (rect, _) = ui.allocate_exact_size(Vec2::new(cell_w, cell_h), Sense::hover());
                let painter = ui.painter();
                painter.rect_filled(
                    rect,
                    Rounding::same(8.0),
                    palette.track_bg.gamma_multiply(0.55),
                );
                painter.rect_stroke(
                    rect,
                    Rounding::same(8.0),
                    Stroke::new(1.0_f32, palette.glass_border),
                );

                let norm = (pct / 100.0).clamp(0.0, 1.0);
                let fill_color = if pct >= 85.0 {
                    palette.red
                } else if pct >= 60.0 {
                    palette.warn
                } else {
                    lerp_color(palette.accent, palette.accent2, norm)
                };
                let bar_rect = Rect::from_min_size(
                    pos2(rect.left() + 6.0, rect.bottom() - 9.0),
                    vec2((rect.width() - 12.0).max(1.0), 4.0),
                );
                painter.rect_filled(bar_rect, Rounding::same(2.0), palette.track_bg);
                painter.rect_filled(
                    Rect::from_min_size(
                        bar_rect.min,
                        vec2(bar_rect.width() * norm, bar_rect.height()),
                    ),
                    Rounding::same(2.0),
                    fill_color,
                );
                painter.text(
                    pos2(rect.left() + 7.0, rect.top() + 7.0),
                    Align2::LEFT_TOP,
                    format!("C{core_num}"),
                    FontId::monospace(9.5),
                    palette.text_muted,
                );
                painter.text(
                    pos2(rect.right() - 7.0, rect.top() + 7.0),
                    Align2::RIGHT_TOP,
                    format!("{:.0}%", pct.clamp(0.0, 100.0)),
                    FontId::monospace(10.0),
                    palette.text,
                );
                if c_idx + 1 < chunk.len() {
                    ui.add_space(gap);
                }
            }
        });
        ui.add_space(4.0);
    }
}
