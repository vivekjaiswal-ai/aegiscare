//! Native Windows notification-area implementation.
//!
//! `tray-icon` owns the icon and popup menu, winit provides the event loop and
//! a hidden window used for `Shell_NotifyIconW` balloons. The single-instance
//! guard is the AegisCare tray mutex from [`crate::TRAY_MUTEX_NAME`].

use std::ffi::c_void;
use std::time::{Duration, Instant};

use asc_core::{AppPaths, AscError, Edition, Result};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use winit::window::{Window, WindowId};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, BOOL, ERROR_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{LoadIconW, HICON, IDI_APPLICATION};

use crate::controller::{TrayAction, TrayController, TrayOutcome};
use crate::menu::MenuId;
use crate::notification::{Notification, NotificationLevel};
use crate::{launch_main_ui, TrayOptions, TRAY_MUTEX_NAME};

const BALLOON_ICON_ID: u32 = 0xA5C7;
const TICK_INTERVAL: Duration = Duration::from_secs(2);
const BALLOON_LIFETIME: Duration = Duration::from_secs(10);

/// Enter the native tray loop.
pub fn run(options: TrayOptions) -> Result<()> {
    let paths = AppPaths::native();
    let Some(guard) = SingleInstance::acquire(TRAY_MUTEX_NAME)? else {
        // Another AegisTray is already alive: ask the main UI to surface
        // instead of creating a second icon.
        let mut ipc = crate::IpcClient::from_paths(&paths);
        let _ = ipc.send_show_main(options.open_page.clone());
        return Ok(());
    };

    let edition = Edition::detect(&paths);
    let controller = TrayController::new(options, paths, edition);
    let event_loop = EventLoop::<UserEvent>::with_user_event()
        .build()
        .map_err(|error| AscError::Other(format!("create tray event loop: {error}")))?;
    event_loop.set_control_flow(ControlFlow::Wait);

    let proxy = event_loop.create_proxy();
    MenuEvent::set_event_handler(Some(move |event| {
        let _ = proxy.send_event(UserEvent::Menu(event));
    }));
    let proxy = event_loop.create_proxy();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = proxy.send_event(UserEvent::Tray(event));
    }));

    let mut app = TrayApp::new(controller, guard);
    event_loop
        .run_app(&mut app)
        .map_err(|error| AscError::Other(format!("tray event loop: {error}")))?;
    Ok(())
}

enum UserEvent {
    Menu(MenuEvent),
    Tray(TrayIconEvent),
}

struct TrayApp {
    controller: TrayController,
    _guard: SingleInstance,
    tray_icon: Option<TrayIcon>,
    // Declared before `window` so its `Drop` removes the balloon icon while
    // the hidden HWND is still alive.
    balloon: Option<BalloonNotifier>,
    window: Option<Window>,
    next_tick: Instant,
}

impl TrayApp {
    fn new(controller: TrayController, guard: SingleInstance) -> Self {
        Self {
            controller,
            _guard: guard,
            tray_icon: None,
            window: None,
            balloon: None,
            next_tick: Instant::now(),
        }
    }

    fn create_tray(&mut self, event_loop: &ActiveEventLoop) {
        if self.tray_icon.is_some() {
            return;
        }

        // A hidden window receives the balloon notification area messages.
        match event_loop.create_window(Window::default_attributes().with_visible(false)) {
            Ok(window) => {
                if let Ok(handle) = window.window_handle() {
                    if let RawWindowHandle::Win32(win32) = handle.as_raw() {
                        let hwnd = HWND(win32.hwnd.get() as *mut c_void);
                        self.balloon = Some(BalloonNotifier::new(hwnd));
                    }
                }
                self.window = Some(window);
            }
            Err(error) => {
                eprintln!("AegisTray: hidden window unavailable: {error}");
            }
        }

        let menu = Menu::new();
        for menu_id in MenuId::ALL {
            if menu_id == MenuId::Exit {
                let _ = menu.append(&PredefinedMenuItem::separator());
            }
            let item = MenuItem::with_id(menu_id.id().to_string(), menu_id.label(), true, None);
            if let Err(error) = menu.append(&item) {
                eprintln!("AegisTray: cannot append menu item: {error}");
                event_loop.exit();
                return;
            }
        }

        let tooltip = self.controller.tooltip();
        match TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(&tooltip)
            .with_icon(default_icon())
            .with_menu_on_left_click(false)
            .build()
        {
            Ok(icon) => self.tray_icon = Some(icon),
            Err(error) => {
                eprintln!("AegisTray: cannot create notification icon: {error}");
                event_loop.exit();
                return;
            }
        }

        if !self.controller.options().start_minimized {
            if let Ok(outcome) = self.controller.startup() {
                self.after_outcome(outcome, event_loop);
            }
        }
        self.next_tick = Instant::now() + TICK_INTERVAL;
    }

    fn activate(&mut self, id: u32, event_loop: &ActiveEventLoop) {
        match self.controller.handle_menu(id) {
            Ok(outcome) => self.after_outcome(outcome, event_loop),
            Err(error) => eprintln!("AegisTray: menu action failed: {error}"),
        }
    }

    fn after_outcome(&mut self, outcome: TrayOutcome, event_loop: &ActiveEventLoop) {
        if let Some(action) = &outcome.action {
            let (should_launch, launch_page) = match action {
                TrayAction::OpenMain { page } => (true, page.as_deref()),
                TrayAction::Exit => (false, None),
                other => (true, other.page()),
            };
            if should_launch && !outcome.ipc_sent {
                if let Err(error) = launch_main_ui(self.controller.paths(), launch_page) {
                    eprintln!("AegisTray: {error}");
                }
            }
        }

        self.refresh_tooltip();
        self.flush_notifications();
        if outcome.exit || self.controller.should_exit() {
            event_loop.exit();
        }
    }

    fn refresh_tooltip(&mut self) {
        if let Some(icon) = &self.tray_icon {
            let tooltip = self.controller.tooltip();
            let _ = icon.set_tooltip(Some(tooltip));
        }
    }

    fn flush_notifications(&mut self) {
        let notifications = self.controller.take_notifications();
        if !self.controller.options().show_notifications {
            return;
        }
        let Some(balloon) = self.balloon.as_mut() else {
            return;
        };
        for notification in notifications {
            balloon.show(&notification);
        }
    }

    fn tick(&mut self, event_loop: &ActiveEventLoop) {
        if let Err(error) = self.controller.tick() {
            eprintln!("AegisTray: IPC tick failed: {error}");
        }
        if let Some(balloon) = self.balloon.as_mut() {
            balloon.tick();
        }
        self.refresh_tooltip();
        self.flush_notifications();
        if self.controller.should_exit() {
            event_loop.exit();
            return;
        }
        self.next_tick = Instant::now() + TICK_INTERVAL;
    }
}

impl ApplicationHandler<UserEvent> for TrayApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        self.create_tray(event_loop);
        event_loop.set_control_flow(ControlFlow::WaitUntil(self.next_tick));
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UserEvent) {
        match event {
            UserEvent::Menu(event) => {
                if let Ok(id) = event.id.0.parse::<u32>() {
                    self.activate(id, event_loop);
                }
            }
            UserEvent::Tray(event) => match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => self.activate(MenuId::Open.id(), event_loop),
                _ => {}
            },
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        if matches!(event, WindowEvent::CloseRequested) {
            event_loop.exit();
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if Instant::now() >= self.next_tick {
            self.tick(event_loop);
        }
        event_loop.set_control_flow(ControlFlow::WaitUntil(self.next_tick));
    }
}

/// Named mutex guard.  `None` from [`SingleInstance::acquire`] means another
/// process already owns the name.
struct SingleInstance(HANDLE);

impl SingleInstance {
    fn acquire(name: &str) -> Result<Option<Self>> {
        let name = wide(name);
        // `CreateMutexW` returns a valid handle for the existing object too;
        // `GetLastError` distinguishes the two cases.
        let handle = unsafe { CreateMutexW(None, BOOL(0), PCWSTR(name.as_ptr())) }
            .map_err(|error| AscError::Other(format!("create tray mutex: {error}")))?;
        let already_exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if already_exists {
            unsafe {
                let _ = CloseHandle(handle);
            }
            Ok(None)
        } else {
            Ok(Some(Self(handle)))
        }
    }
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Balloon notifications via `Shell_NotifyIconW` on the hidden window.
struct BalloonNotifier {
    hwnd: HWND,
    icon: Option<HICON>,
    visible_until: Option<Instant>,
}

impl BalloonNotifier {
    fn new(hwnd: HWND) -> Self {
        let icon = unsafe { LoadIconW(HINSTANCE(std::ptr::null_mut()), IDI_APPLICATION).ok() };
        Self {
            hwnd,
            icon,
            visible_until: None,
        }
    }

    fn show(&mut self, notification: &Notification) {
        let mut data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: BALLOON_ICON_ID,
            uFlags: NIF_INFO | NIF_ICON | NIF_TIP,
            ..Default::default()
        };
        if let Some(icon) = self.icon {
            data.hIcon = icon;
        }
        copy_wide(&mut data.szTip, asc_core::APP_NAME);
        copy_wide(&mut data.szInfoTitle, &notification.title);
        copy_wide(&mut data.szInfo, &notification.body);
        data.dwInfoFlags = match notification.level {
            NotificationLevel::Info | NotificationLevel::Success => NIIF_INFO,
            NotificationLevel::Warning => NIIF_WARNING,
            NotificationLevel::Critical => NIIF_ERROR,
        };

        let operation = if self.visible_until.is_some() {
            NIM_MODIFY
        } else {
            NIM_ADD
        };
        let ok = unsafe { Shell_NotifyIconW(operation, &data) }.as_bool();
        if !ok {
            // An icon with the same id may survive an explorer restart.
            let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
        }
        self.visible_until = Some(Instant::now() + BALLOON_LIFETIME);
    }

    fn tick(&mut self) {
        let Some(until) = self.visible_until else {
            return;
        };
        if Instant::now() < until {
            return;
        }
        let data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: BALLOON_ICON_ID,
            ..Default::default()
        };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &data);
        }
        self.visible_until = None;
    }
}

impl Drop for BalloonNotifier {
    fn drop(&mut self) {
        if self.visible_until.is_some() {
            let data = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: self.hwnd,
                uID: BALLOON_ICON_ID,
                ..Default::default()
            };
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &data);
            }
        }
    }
}

fn copy_wide(destination: &mut [u16], text: &str) {
    destination.fill(0);
    for (slot, unit) in destination.iter_mut().zip(text.encode_utf16()) {
        *slot = unit;
    }
    if let Some(last) = destination.last_mut() {
        *last = 0;
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A small original shield/check icon drawn at runtime using the shared
/// cross-platform AegisCare vector/RGBA generator.
fn default_icon() -> Icon {
    let (rgba, width, height) = crate::platform::build_tray_icon_rgba();
    Icon::from_rgba(rgba, width, height).expect("32x32 RGBA icon is valid")
}
