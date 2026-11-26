//! Tooltip formatting shared by the native tray icon and headless output.
//!
//! `Display.log` records the health value flowing through
//! `HealthLevel.ini` (`By_Service`, `By_ASC`) and the tray refresh. The
//! AegisCare tooltip is branded and has no edition badge or upsell.

use asc_core::Edition;

/// Format the tray tooltip with a clamped health percentage.
///
/// `edition` is kept in the signature for API compatibility; the internal
/// [`Edition`] enum never changes user-facing text.
pub fn format_tooltip(health: u8, _edition: &Edition) -> String {
    format!("{} · PC Health {}%", asc_core::APP_NAME, health.min(100))
}

/// Alias kept for callers that use the more explicit name.
pub fn format_health_tooltip(health: u8, edition: &Edition) -> String {
    format_tooltip(health, edition)
}

/// Health band shown on the tray flyout (`M_Tip_PCGood`, `M_Tip_PCFair`,
/// `M_Tip_PCPoor`).
pub fn health_label(health: u8) -> &'static str {
    match health {
        80..=u8::MAX => "Good",
        50..=79 => "Fair",
        _ => "Poor",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_branded_health_without_an_edition_badge() {
        assert_eq!(
            format_tooltip(87, &Edition::Pro),
            "AegisCare · PC Health 87%"
        );
        assert_eq!(
            format_tooltip(42, &Edition::Free),
            "AegisCare · PC Health 42%"
        );
        assert_eq!(
            format_tooltip(99, &Edition::Trial { days_left: 12 }),
            "AegisCare · PC Health 99%"
        );
        assert_eq!(
            format_health_tooltip(101, &Edition::Free),
            "AegisCare · PC Health 100%"
        );
        for text in [
            format_tooltip(87, &Edition::Pro),
            format_tooltip(42, &Edition::Free),
        ] {
            for forbidden in ["PRO", "FREE", "TRIAL", "Trial", "licence"] {
                assert!(!text.contains(forbidden), "{text} contains {forbidden}");
            }
        }
        assert_eq!(health_label(95), "Good");
        assert_eq!(health_label(60), "Fair");
        assert_eq!(health_label(12), "Poor");
    }
}
