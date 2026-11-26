//! Platform-independent tray state machine.
//!
//! The Windows tray and the headless event loop both drive this controller.
//! It owns the menu mapping, health/edition tooltip state, IPC commands and the
//! notification de-duplication policy, so behaviour can be tested without a
//! desktop session.

use std::time::Duration;

use asc_core::ipc::{IpcCommand, IpcMessage, PROTOCOL_VERSION};
use asc_core::{AppPaths, Edition, Result};

use crate::ipc_client::IpcClient;
use crate::menu::{MenuCommand, MenuId};
use crate::notification::{
    Notification, NotificationCenter, KEY_AUTOSWEEP_FINISHED, KEY_FIX_FINISHED, KEY_SCAN_FINISHED,
};
use crate::tooltip::format_tooltip;
use crate::TrayOptions;

/// Scriptable events understood by the headless loop and the Windows event
/// loop adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    /// A menu command was activated (`MenuId::id`).
    Menu(u32),
    /// Periodic timer tick: drain IPC and refresh health.
    Tick,
    /// Stop the event loop without sending an IPC `Exit` (tests).
    Quit,
}

impl TrayEvent {
    pub fn menu(menu: MenuId) -> Self {
        Self::Menu(menu.id())
    }
}

/// A user-visible tray action. `OpenMain` is also the result of a left click.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    OpenMain { page: Option<String> },
    Scan,
    CleanRam,
    ProcessManager,
    TurboBoost { enabled: bool },
    Toolbox,
    Settings,
    Exit,
}

impl TrayAction {
    /// Branded aliases for unit-style actions.
    #[allow(non_upper_case_globals)]
    pub const Dashboard: TrayAction = Self::OpenMain { page: None };
    #[allow(non_upper_case_globals)]
    pub const SmartScan: TrayAction = Self::Scan;
    #[allow(non_upper_case_globals)]
    pub const Protect: TrayAction = Self::Toolbox;

    /// The Speed Up action toggles the turbo boost.
    pub fn speed_up(enabled: bool) -> Self {
        Self::TurboBoost { enabled }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::OpenMain { page: Some(page) } => {
                format!("open AegisCare (page={page})")
            }
            Self::OpenMain { page: None } => "open AegisCare".into(),
            Self::Scan => "smart scan".into(),
            Self::CleanRam => "clean ram".into(),
            Self::ProcessManager => "process manager".into(),
            Self::TurboBoost { enabled: true } => "speed up on".into(),
            Self::TurboBoost { enabled: false } => "speed up off".into(),
            Self::Toolbox => "protect".into(),
            Self::Settings => "settings".into(),
            Self::Exit => "exit".into(),
        }
    }

    pub fn page(&self) -> Option<&str> {
        match self {
            Self::OpenMain { page } => page.as_deref(),
            Self::Scan => Some("scan"),
            Self::CleanRam => Some("speedup"),
            Self::ProcessManager => Some("process"),
            Self::TurboBoost { .. } => Some("speedup"),
            Self::Toolbox => Some("protect"),
            Self::Settings => Some("settings"),
            Self::Exit => None,
        }
    }
}

/// Result of handling one event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrayOutcome {
    pub action: Option<TrayAction>,
    pub exit: bool,
    /// True when the corresponding IPC command was written to a live peer.
    pub ipc_sent: bool,
}

impl TrayOutcome {
    pub fn idle() -> Self {
        Self::default()
    }
}

/// Shared tray controller.
pub struct TrayController {
    options: TrayOptions,
    paths: AppPaths,
    edition: Edition,
    health: u8,
    turbo_boost: bool,
    running: bool,
    ipc: IpcClient,
    notifications: NotificationCenter,
    pending_notifications: Vec<Notification>,
    history: Vec<TrayAction>,
}

impl TrayController {
    pub fn new(options: TrayOptions, paths: AppPaths, edition: Edition) -> Self {
        let ipc = IpcClient::from_paths(&paths);
        Self::with_ipc(options, paths, edition, ipc)
    }

    pub fn with_ipc(
        options: TrayOptions,
        paths: AppPaths,
        edition: Edition,
        ipc: IpcClient,
    ) -> Self {
        let health = read_health(&paths).unwrap_or(0);
        Self {
            options,
            paths,
            edition,
            health,
            turbo_boost: false,
            running: true,
            ipc,
            notifications: NotificationCenter::with_default_cooldowns(),
            pending_notifications: Vec::new(),
            history: Vec::new(),
        }
    }

    pub fn options(&self) -> &TrayOptions {
        &self.options
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn edition(&self) -> &Edition {
        &self.edition
    }

    pub fn health(&self) -> u8 {
        self.health
    }

    pub fn set_health(&mut self, level: u8) {
        self.health = level.min(100);
    }

    pub fn turbo_boost_enabled(&self) -> bool {
        self.turbo_boost
    }

    pub fn tooltip(&self) -> String {
        format_tooltip(self.health, &self.edition)
    }

    pub fn menu(&self) -> &'static [MenuId] {
        &MenuId::ALL
    }

    pub fn ipc(&self) -> &IpcClient {
        &self.ipc
    }

    pub fn ipc_mut(&mut self) -> &mut IpcClient {
        &mut self.ipc
    }

    pub fn notifications(&self) -> &[Notification] {
        &self.pending_notifications
    }

    pub fn take_notifications(&mut self) -> Vec<Notification> {
        std::mem::take(&mut self.pending_notifications)
    }

    pub fn drain_actions(&mut self) -> Vec<TrayAction> {
        std::mem::take(&mut self.history)
    }

    pub fn should_exit(&self) -> bool {
        !self.running
    }

    /// Apply `TrayOptions::start_minimized` at startup.  When the app should
    /// not start minimized the main window is opened (or asked to show).
    pub fn startup(&mut self) -> Result<TrayOutcome> {
        if self.options.start_minimized {
            return Ok(TrayOutcome::idle());
        }
        self.handle_menu(MenuId::Open.id())
    }

    pub fn handle_event(&mut self, event: TrayEvent) -> Result<TrayOutcome> {
        match event {
            TrayEvent::Menu(id) => self.handle_menu(id),
            TrayEvent::Tick => {
                self.tick()?;
                Ok(TrayOutcome::idle())
            }
            TrayEvent::Quit => {
                self.running = false;
                Ok(TrayOutcome {
                    action: None,
                    exit: true,
                    ipc_sent: false,
                })
            }
        }
    }

    pub fn handle_menu(&mut self, id: u32) -> Result<TrayOutcome> {
        let Some(menu) = MenuId::from_id(id) else {
            return Ok(TrayOutcome::idle());
        };
        let mut outcome = TrayOutcome::default();
        match menu.command() {
            MenuCommand::OpenMain => {
                let page = self.options.open_page.clone();
                outcome.ipc_sent = self.ipc.send_show_main(page.clone()).unwrap_or(false);
                outcome.action = Some(TrayAction::OpenMain { page });
            }
            MenuCommand::Scan => {
                outcome.ipc_sent = self
                    .ipc
                    .send_show_main(Some("scan".into()))
                    .unwrap_or(false);
                outcome.action = Some(TrayAction::Scan);
            }
            MenuCommand::CleanRam => {
                outcome.ipc_sent = self
                    .ipc
                    .send_show_main(Some("speedup".into()))
                    .unwrap_or(false);
                outcome.action = Some(TrayAction::CleanRam);
            }
            MenuCommand::ProcessManager => {
                outcome.ipc_sent = self
                    .ipc
                    .send_show_main(Some("process".into()))
                    .unwrap_or(false);
                outcome.action = Some(TrayAction::ProcessManager);
            }
            MenuCommand::TurboBoost => {
                self.turbo_boost = !self.turbo_boost;
                outcome.ipc_sent = self
                    .ipc
                    .send_show_main(Some("speedup".into()))
                    .unwrap_or(false);
                outcome.action = Some(TrayAction::TurboBoost {
                    enabled: self.turbo_boost,
                });
            }
            MenuCommand::Toolbox => {
                outcome.ipc_sent = self
                    .ipc
                    .send_show_main(Some("protect".into()))
                    .unwrap_or(false);
                outcome.action = Some(TrayAction::Toolbox);
            }
            MenuCommand::Settings => {
                outcome.ipc_sent = self
                    .ipc
                    .send_show_main(Some("settings".into()))
                    .unwrap_or(false);
                outcome.action = Some(TrayAction::Settings);
            }
            MenuCommand::Exit => {
                outcome.ipc_sent = self.ipc.send_exit().unwrap_or(false);
                outcome.action = Some(TrayAction::Exit);
                outcome.exit = true;
                self.running = false;
            }
        }
        if let Some(action) = &outcome.action {
            self.history.push(action.clone());
        }
        Ok(outcome)
    }

    /// Periodic work: consume IPC frames and refresh health from
    /// `HealthLevel.ini` (the file written by the service and the main UI).
    pub fn tick(&mut self) -> Result<()> {
        let messages = self.ipc.poll()?;
        for message in messages {
            self.handle_ipc(message)?;
        }
        if let Some(level) = read_health(&self.paths) {
            self.set_health(level);
        }
        Ok(())
    }

    /// Process a frame from the service/UI.  Returns an action when the frame
    /// changes tray state (currently only `Exit`).
    pub fn handle_ipc(&mut self, message: IpcMessage) -> Result<Option<TrayAction>> {
        match message.command {
            IpcCommand::HealthChanged { level } => {
                self.set_health(level);
                Ok(None)
            }
            IpcCommand::ScanEnd { problems, bytes } => {
                self.notify_scan_finished(problems, bytes);
                Ok(None)
            }
            IpcCommand::FixEnd {
                fixed,
                failed,
                bytes,
            } => {
                self.notify_fix_finished(fixed, failed, bytes);
                Ok(None)
            }
            IpcCommand::Ping => {
                let _ = self.ipc.send(IpcCommand::Pong {
                    version: PROTOCOL_VERSION,
                });
                Ok(None)
            }
            IpcCommand::AutoClean { reason } => {
                // `AutoSweepNotification` / `BackgroundNotification`.
                let _ = reason;
                self.notify_autosweep_finished();
                Ok(None)
            }
            IpcCommand::Exit => {
                self.running = false;
                let action = TrayAction::Exit;
                self.history.push(action.clone());
                Ok(Some(action))
            }
            _ => Ok(None),
        }
    }

    /// Offer a notification through the deduplication/cooldown policy.  It is
    /// dropped when notifications are disabled in [`TrayOptions`].
    pub fn offer_notification(
        &mut self,
        key: &str,
        notification: Notification,
    ) -> Option<Notification> {
        if !self.options.show_notifications {
            return None;
        }
        let shown = self.notifications.offer(key, notification)?;
        self.pending_notifications.push(shown.clone());
        Some(shown)
    }

    pub fn notify_scan_finished(&mut self, problems: u64, bytes: u64) -> Option<Notification> {
        self.offer_notification(
            KEY_SCAN_FINISHED,
            Notification::scan_finished(problems, bytes),
        )
    }

    pub fn notify_fix_finished(
        &mut self,
        fixed: u64,
        failed: u64,
        bytes: u64,
    ) -> Option<Notification> {
        self.offer_notification(
            KEY_FIX_FINISHED,
            Notification::fix_finished(fixed, failed, bytes),
        )
    }

    pub fn notify_privacy_tip(&mut self) -> Option<Notification> {
        self.offer_notification(
            crate::notification::KEY_PRIVACY_TIP,
            Notification::privacy_tip(),
        )
    }

    pub fn notify_scan_reminder(&mut self, days: u32) -> Option<Notification> {
        self.offer_notification(
            crate::notification::KEY_SCAN_REMINDER,
            Notification::scan_reminder(days),
        )
    }

    pub fn notify_update_available(&mut self, version: &str) -> Option<Notification> {
        self.offer_notification(
            crate::notification::KEY_UPDATE_AVAILABLE,
            Notification::update_available(version),
        )
    }

    pub fn notify_autocare_finished(&mut self) -> Option<Notification> {
        self.offer_notification(
            crate::notification::KEY_AUTOCARE_FINISHED,
            Notification::autocare_finished(),
        )
    }

    pub fn notify_autosweep_finished(&mut self) -> Option<Notification> {
        self.offer_notification(KEY_AUTOSWEEP_FINISHED, Notification::autosweep_finished())
    }

    /// Change the notification cooldown for a key (used by settings changes).
    pub fn set_notification_cooldown(&mut self, key: &str, cooldown: Duration) {
        self.notifications.set_cooldown(key, cooldown);
    }
}

fn read_health(paths: &AppPaths) -> Option<u8> {
    let ini = asc_core::ini::Ini::load(paths.health_ini()).ok()?;
    for section in ["Health", "HealthLevel", "Main", "General"] {
        for key in ["Level", "Health", "HealthLevel", "Value", "Score"] {
            if let Some(value) = ini.get_i64(section, key) {
                if (0..=100).contains(&value) {
                    return Some(value as u8);
                }
            }
        }
    }
    // The product also writes the level as a bare key when the file is new.
    for (_, values) in ini.sections() {
        for value in values.values() {
            if let Ok(level) = value.trim().parse::<i64>() {
                if (0..=100).contains(&level) {
                    return Some(level as u8);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_controller(options: TrayOptions) -> TrayController {
        TrayController::new(options, AppPaths::discover(), Edition::Pro)
    }

    #[test]
    fn menu_actions_are_mapped_and_turbo_toggles() {
        let mut controller = test_controller(TrayOptions {
            show_notifications: false,
            ..TrayOptions::default()
        });
        let outcome = controller.handle_menu(MenuId::Scan.id()).unwrap();
        assert_eq!(outcome.action, Some(TrayAction::Scan));
        assert!(!outcome.exit);

        let first = controller.handle_menu(MenuId::TurboBoost.id()).unwrap();
        assert_eq!(first.action, Some(TrayAction::TurboBoost { enabled: true }));
        let second = controller.handle_menu(MenuId::TurboBoost.id()).unwrap();
        assert_eq!(
            second.action,
            Some(TrayAction::TurboBoost { enabled: false })
        );

        let exit = controller.handle_menu(MenuId::Exit.id()).unwrap();
        assert_eq!(exit.action, Some(TrayAction::Exit));
        assert!(exit.exit);
        assert!(controller.should_exit());
        assert_eq!(controller.drain_actions().len(), 4);
    }

    #[test]
    fn health_frame_updates_tooltip_and_scan_finish_notifies_once() {
        let mut controller = test_controller(TrayOptions {
            show_notifications: true,
            ..TrayOptions::default()
        });
        controller
            .handle_ipc(IpcMessage::new(1, IpcCommand::HealthChanged { level: 87 }))
            .unwrap();
        assert_eq!(controller.health(), 87);
        assert_eq!(controller.tooltip(), "AegisCare · PC Health 87%");

        assert!(controller.notify_scan_finished(3, 1_048_576).is_some());
        assert!(controller.notify_scan_finished(3, 1_048_576).is_none());
        let pending = controller.take_notifications();
        assert_eq!(pending.len(), 1);
        assert!(pending[0].body.contains("3 issues"));
        assert_eq!(
            pending[0].level,
            crate::notification::NotificationLevel::Info
        );
    }

    #[test]
    fn notifications_disabled_produces_nothing() {
        let mut controller = test_controller(TrayOptions {
            show_notifications: false,
            ..TrayOptions::default()
        });
        assert!(controller.notify_privacy_tip().is_none());
        assert!(controller.notify_update_available("1.0.1").is_none());
        assert!(controller.take_notifications().is_empty());
    }
}
