//! Easing curves, spring-eased numeric transitions and animation helpers.

/// Cubic ease-out curve (`0..=1 -> 0..=1`).
pub fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

/// Smooth cubic ease-in-out curve (`0..=1 -> 0..=1`).
pub fn ease_in_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    if t < 0.5 {
        4.0 * t * t * t
    } else {
        1.0 - (-2.0 * t + 2.0).powi(3) / 2.0
    }
}

/// Critically-damped spring integrator for smooth numeric transitions (e.g. Health Orb score).
#[derive(Debug, Clone, Copy)]
pub struct SpringValue {
    pub value: f32,
    pub target: f32,
    pub velocity: f32,
    pub stiffness: f32,
    pub damping: f32,
}

impl SpringValue {
    pub fn new(initial: f32) -> Self {
        Self {
            value: initial,
            target: initial,
            velocity: 0.0,
            stiffness: 160.0,
            damping: 22.0,
        }
    }

    pub fn set_target(&mut self, target: f32) {
        self.target = target;
    }

    pub fn snap(&mut self, value: f32) {
        self.value = value;
        self.target = value;
        self.velocity = 0.0;
    }

    /// Step the spring forward by `dt` seconds. Returns `true` if still moving.
    pub fn step(&mut self, dt: f32) -> bool {
        let dt = dt.clamp(0.0, 0.05);
        if (self.target - self.value).abs() < 0.05 && self.velocity.abs() < 0.05 {
            self.value = self.target;
            self.velocity = 0.0;
            return false;
        }
        let force = (self.target - self.value) * self.stiffness;
        let drag = self.velocity * self.damping;
        self.velocity += (force - drag) * dt;
        self.value += self.velocity * dt;
        true
    }

    pub fn is_moving(&self) -> bool {
        (self.target - self.value).abs() >= 0.05 || self.velocity.abs() >= 0.05
    }
}

/// Page entrance fade (`0.25..=1.0` over ~180 ms).
pub fn page_fade(changed_at: f64, now: f64) -> f32 {
    let elapsed = (now - changed_at).max(0.0) as f32;
    let raw = (elapsed / 0.18).clamp(0.0, 1.0);
    0.25 + 0.75 * ease_out_cubic(raw)
}
