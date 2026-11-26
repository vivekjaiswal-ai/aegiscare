//! Notification model and the deduplication/cooldown policy used by the tray.
//!
//! The shipped product keeps separate timers for the privacy tip, the scan
//! reminder and update offers (`AutoSweep.log` contains
//! `APrivacy_JunkFiles_Tip_Time`, `ASCTray_MainTip_A10`, ...).  The rebuild
//! models the observable behaviour: a notification is identified by a stable
//! key, and the same key is not shown again until its cooldown expires.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Stable keys for the notifications the tray produces.
pub const KEY_PRIVACY_TIP: &str = "privacy-tip";
pub const KEY_SCAN_REMINDER: &str = "scan-reminder";
pub const KEY_UPDATE_AVAILABLE: &str = "update-available";
pub const KEY_SCAN_FINISHED: &str = "scan-finished";
pub const KEY_FIX_FINISHED: &str = "fix-finished";
pub const KEY_AUTOCARE_FINISHED: &str = "autocare-finished";
pub const KEY_AUTOSWEEP_FINISHED: &str = "autosweep-finished";

/// Commands observed in `ASCTray.exe` and accepted by the main UI.
pub const CMD_SCAN: &str = "scan";
/// `/tray_health_scan` — scan started from the health tooltip/scan entry.
pub const CMD_SCAN_HEALTH: &str = "/tray_health_scan";
/// `/settings_notification` — notification-centre settings page.
pub const CMD_SETTINGS_NOTIFICATION: &str = "/settings_notification";
/// `/ShowLastFixInfo` — "Click here to view details" target.
pub const CMD_LAST_FIX_INFO: &str = "/ShowLastFixInfo";
pub const CMD_UPDATE: &str = "/showupdate";
/// `AutoSweepNotification` / `BackgroundNotification` payload marker.
pub const CMD_AUTOSWEEP: &str = "/SvcAutoClean";

/// Long-lived cooldowns observed in the product's tip settings.
pub const PRIVACY_TIP_COOLDOWN: Duration = Duration::from_secs(24 * 60 * 60);
pub const SCAN_REMINDER_COOLDOWN: Duration = Duration::from_secs(72 * 60 * 60);
pub const UPDATE_AVAILABLE_COOLDOWN: Duration = Duration::from_secs(12 * 60 * 60);
pub const RESULT_NOTIFICATION_COOLDOWN: Duration = Duration::from_secs(30);

/// Severity of a balloon/notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationLevel {
    Info,
    Success,
    Warning,
    Critical,
}

impl NotificationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// A button attached to a notification.  `command` uses the same logical page
/// names as the tray menu (`show:scan`, `show:results`, `show:update`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationAction {
    pub label: String,
    pub command: String,
}

impl NotificationAction {
    pub fn new(label: impl Into<String>, command: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            command: command.into(),
        }
    }
}

/// A balloon/toast shown by the tray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    pub title: String,
    pub body: String,
    pub level: NotificationLevel,
    pub actions: Vec<NotificationAction>,
}

impl Notification {
    pub fn new(
        title: impl Into<String>,
        body: impl Into<String>,
        level: NotificationLevel,
    ) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            level,
            actions: Vec::new(),
        }
    }

    pub fn with_action(mut self, label: impl Into<String>, command: impl Into<String>) -> Self {
        self.actions.push(NotificationAction::new(label, command));
        self
    }

    /// Privacy tip from `ASCTray.exe` (`APrivacy_JunkFiles_Tip_Time`).
    pub fn privacy_tip() -> Self {
        Self::new(
            "Protect your privacy",
            "Clear browser traces, cookies and history to keep your activity private.",
            NotificationLevel::Info,
        )
        .with_action("Review privacy", "privacy")
        .with_action("Change the settings", CMD_SETTINGS_NOTIFICATION)
    }

    /// Privacy prompt shown when a browser is holding traces open
    /// (`Close %s1 to clean up all the privacy traces scanned out.`).
    pub fn close_browsers_prompt(browser: &str) -> Self {
        Self::new(
            "Privacy traces are in use",
            format!(
                "Close {browser} to clean up all the privacy traces scanned out. Do you want to close it?"
            ),
            NotificationLevel::Warning,
        )
        .with_action("Close browser", "close-browsers")
        .with_action("Later", "dismiss")
    }

    /// Scan reminder shown when the last maintenance is too old.  The exact
    /// idle string comes from `ASCTray.exe` (`M_TipHint_A13`).
    pub fn scan_reminder(days: u32) -> Self {
        let body = if days == 0 {
            "Scan now to get a cleaner, faster, and safer PC!".to_string()
        } else {
            format!(
                "It has been over {days} days since the last maintenance. Scan now to get a cleaner, faster, and safer PC!"
            )
        };
        Self::new(
            "It's time to check your PC health",
            body,
            NotificationLevel::Warning,
        )
        .with_action("Scan Now", CMD_SCAN)
        .with_action("Deep scan", CMD_SCAN_HEALTH)
    }

    /// `AutoUpdateNotification`: the updater found a newer build.
    pub fn update_available(version: &str) -> Self {
        Self::new(
            "Update available",
            format!("AegisCare {version} is ready to install."),
            NotificationLevel::Info,
        )
        .with_action("View update", CMD_UPDATE)
        .with_action("Later", "dismiss")
    }

    /// Notification emitted when the UI reports `ScanEnd`.
    pub fn scan_finished(problems: u64, bytes: u64) -> Self {
        let (body, level) = if problems == 0 {
            (
                "Your PC is running well. No issues found.".to_string(),
                NotificationLevel::Success,
            )
        } else {
            (
                format!(
                    "Scan found {problems} issue{} ({}).",
                    if problems == 1 { "" } else { "s" },
                    format_bytes(bytes)
                ),
                NotificationLevel::Info,
            )
        };
        let mut notification =
            Self::new("Scan complete", body, level).with_action("View results", CMD_LAST_FIX_INFO);
        if problems > 0 {
            notification = notification.with_action("Scan more issues", CMD_SCAN);
        }
        notification
    }

    /// Notification emitted when the UI reports `FixEnd`.
    pub fn fix_finished(fixed: u64, failed: u64, bytes: u64) -> Self {
        let body = if failed > 0 {
            format!(
                "{fixed} item{} fixed, {failed} failed. {} freed.",
                if fixed == 1 { "" } else { "s" },
                format_bytes(bytes)
            )
        } else {
            format!(
                "{fixed} item{} fixed. {} freed.",
                if fixed == 1 { "" } else { "s" },
                format_bytes(bytes)
            )
        };
        let level = if failed > 0 {
            NotificationLevel::Warning
        } else {
            NotificationLevel::Success
        };
        Self::new("Fix complete", body, level)
            .with_action("View details", CMD_LAST_FIX_INFO)
            .with_action("Scan more issues", CMD_SCAN)
    }

    /// `AutoCare finished. Click here to view details.` from `ASCTray.exe`.
    pub fn autocare_finished() -> Self {
        Self::new(
            "AutoCare completed",
            "AutoCare finished. Click here to view details.",
            NotificationLevel::Success,
        )
        .with_action("View details", CMD_LAST_FIX_INFO)
        .with_action("AutoCare settings", CMD_SETTINGS_NOTIFICATION)
    }

    /// `AutoSweepNotification` / `BackgroundNotification`: a scheduled
    /// background clean finished.
    pub fn autosweep_finished() -> Self {
        Self::new(
            "AutoClean finished",
            "AutoClean finished. Click here to view details.",
            NotificationLevel::Success,
        )
        .with_action("View details", CMD_LAST_FIX_INFO)
        .with_action("Settings", CMD_SETTINGS_NOTIFICATION)
    }
}

/// Human-readable byte size using the same compact style as the UI.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let bytes_f = bytes as f64;
    if bytes_f >= GB {
        format!("{:.2} GB", bytes_f / GB)
    } else if bytes_f >= MB {
        format!("{:.2} MB", bytes_f / MB)
    } else if bytes_f >= KB {
        format!("{:.2} KB", bytes_f / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Tracks per-key cooldowns and suppresses duplicate balloons.
#[derive(Debug, Clone)]
pub struct NotificationCenter {
    default_cooldown: Duration,
    cooldowns: HashMap<String, Duration>,
    last_shown: HashMap<String, Instant>,
}

impl Default for NotificationCenter {
    fn default() -> Self {
        Self::with_default_cooldowns()
    }
}

impl NotificationCenter {
    /// A centre with a 10 minute default cooldown.  `Default` adds the product
    /// specific privacy/scan/update windows on top.
    pub fn new(default_cooldown: Duration) -> Self {
        Self {
            default_cooldown,
            cooldowns: HashMap::new(),
            last_shown: HashMap::new(),
        }
    }

    pub fn with_default_cooldowns() -> Self {
        Self::new(Duration::from_secs(10 * 60))
            .with_cooldown(KEY_PRIVACY_TIP, PRIVACY_TIP_COOLDOWN)
            .with_cooldown(KEY_SCAN_REMINDER, SCAN_REMINDER_COOLDOWN)
            .with_cooldown(KEY_UPDATE_AVAILABLE, UPDATE_AVAILABLE_COOLDOWN)
            .with_cooldown(KEY_SCAN_FINISHED, RESULT_NOTIFICATION_COOLDOWN)
            .with_cooldown(KEY_FIX_FINISHED, RESULT_NOTIFICATION_COOLDOWN)
            .with_cooldown(KEY_AUTOCARE_FINISHED, RESULT_NOTIFICATION_COOLDOWN)
            .with_cooldown(KEY_AUTOSWEEP_FINISHED, RESULT_NOTIFICATION_COOLDOWN)
    }

    pub fn with_cooldown(mut self, key: impl Into<String>, cooldown: Duration) -> Self {
        self.cooldowns.insert(key.into(), cooldown);
        self
    }

    pub fn set_cooldown(&mut self, key: impl Into<String>, cooldown: Duration) {
        self.cooldowns.insert(key.into(), cooldown);
    }

    pub fn default_cooldown(&self) -> Duration {
        self.default_cooldown
    }

    pub fn cooldown_for(&self, key: &str) -> Duration {
        self.cooldowns
            .get(key)
            .copied()
            .unwrap_or(self.default_cooldown)
    }

    pub fn last_shown(&self, key: &str) -> Option<Instant> {
        self.last_shown.get(key).copied()
    }

    pub fn should_show_at(&self, key: &str, now: Instant) -> bool {
        match self.last_shown.get(key) {
            Some(last) => now
                .checked_duration_since(*last)
                .map(|elapsed| elapsed >= self.cooldown_for(key))
                .unwrap_or(false),
            None => true,
        }
    }

    /// Returns `Some(notification)` when it was shown and `None` when the key
    /// is still inside its cooldown window.
    pub fn offer_at(
        &mut self,
        key: impl AsRef<str>,
        notification: Notification,
        now: Instant,
    ) -> Option<Notification> {
        let key = key.as_ref().trim();
        if key.is_empty() {
            return Some(notification);
        }
        if !self.should_show_at(key, now) {
            return None;
        }
        self.last_shown.insert(key.to_string(), now);
        Some(notification)
    }

    pub fn offer(
        &mut self,
        key: impl AsRef<str>,
        notification: Notification,
    ) -> Option<Notification> {
        self.offer_at(key, notification, Instant::now())
    }

    /// Forget a key (used by "Do not show again" / settings changes).
    pub fn reset(&mut self, key: &str) {
        self.last_shown.remove(key);
    }

    pub fn clear(&mut self) {
        self.last_shown.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_dedup_within_cooldown() {
        let mut center = NotificationCenter::new(Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(center
            .offer_at(KEY_PRIVACY_TIP, Notification::privacy_tip(), t0)
            .is_some());
        assert!(center
            .offer_at(
                KEY_PRIVACY_TIP,
                Notification::privacy_tip(),
                t0 + Duration::from_secs(59)
            )
            .is_none());
        assert!(center
            .offer_at(
                KEY_PRIVACY_TIP,
                Notification::privacy_tip(),
                t0 + Duration::from_secs(60)
            )
            .is_some());
    }

    #[test]
    fn notification_keys_have_independent_cooldowns() {
        let mut center = NotificationCenter::with_default_cooldowns();
        let t0 = Instant::now();
        assert!(center
            .offer_at(KEY_SCAN_REMINDER, Notification::scan_reminder(3), t0)
            .is_some());
        assert!(center
            .offer_at(
                KEY_UPDATE_AVAILABLE,
                Notification::update_available("1.0.1"),
                t0
            )
            .is_some());
        assert_eq!(
            center.cooldown_for(KEY_SCAN_REMINDER),
            SCAN_REMINDER_COOLDOWN
        );
        assert_eq!(
            center.cooldown_for(KEY_UPDATE_AVAILABLE),
            UPDATE_AVAILABLE_COOLDOWN
        );
        assert!(center.should_show_at(KEY_PRIVACY_TIP, t0));
        assert!(!center.should_show_at(KEY_SCAN_REMINDER, t0 + Duration::from_secs(1)));
    }

    #[test]
    fn observed_tray_strings_are_preserved() {
        let reminder = Notification::scan_reminder(0);
        assert!(reminder
            .body
            .contains("Scan now to get a cleaner, faster, and safer PC!"));
        assert_eq!(reminder.actions[0].command, CMD_SCAN);
        assert_eq!(reminder.actions[1].label, "Deep scan");

        let autocare = Notification::autocare_finished();
        assert!(autocare
            .body
            .contains("AutoCare finished. Click here to view details."));
        assert_eq!(autocare.actions[0].command, CMD_LAST_FIX_INFO);

        let privacy = Notification::close_browsers_prompt("Chrome");
        assert!(privacy.body.contains("clean up all the privacy traces"));
        assert!(privacy.body.contains("Chrome"));

        let settings = Notification::privacy_tip();
        assert_eq!(settings.actions[1].command, CMD_SETTINGS_NOTIFICATION);
        assert_eq!(
            Notification::update_available("1.0.1").actions[0].command,
            CMD_UPDATE
        );
    }

    #[test]
    fn result_notifications_can_be_disabled_and_replayed() {
        let mut center = NotificationCenter::new(Duration::from_secs(30));
        let t0 = Instant::now();
        assert!(center
            .offer_at(KEY_SCAN_FINISHED, Notification::scan_finished(4, 2_048), t0)
            .is_some());
        center.reset(KEY_SCAN_FINISHED);
        let shown = center
            .offer_at(
                KEY_SCAN_FINISHED,
                Notification::scan_finished(0, 0),
                t0 + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(shown.level, NotificationLevel::Success);
        assert!(shown.body.contains("running well"));
    }
}
