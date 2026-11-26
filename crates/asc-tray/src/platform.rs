//! Cross-platform tray readiness helpers for Linux (StatusNotifier / AppIndicator),
//! macOS (`NSStatusItem`), and Windows, plus shared AegisCare shield RGBA icon
//! generation and Unix single-instance lockfile guard.

use std::path::{Path, PathBuf};

use asc_core::{AppPaths, Result};

use crate::notification::Notification;

/// Detected desktop tray backend capabilities on the current host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayBackendKind {
    /// Windows native `Shell_NotifyIconW` + `tray-icon`.
    WindowsNative,
    /// Linux StatusNotifier / AppIndicator desktop session (`DISPLAY` or `WAYLAND_DISPLAY`).
    LinuxDesktop,
    /// macOS `NSStatusItem` desktop session.
    MacOsDesktop,
    /// Headless / CI / server environment without a graphical tray.
    Headless,
}

impl TrayBackendKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::WindowsNative => "Windows Notification Area",
            Self::LinuxDesktop => "Linux StatusNotifier / AppIndicator",
            Self::MacOsDesktop => "macOS Menu Bar (NSStatusItem)",
            Self::Headless => "Headless Fallback",
        }
    }
}

/// Detect the best available tray backend on the current host.
pub fn detect_backend() -> TrayBackendKind {
    #[cfg(target_os = "windows")]
    {
        TrayBackendKind::WindowsNative
    }
    #[cfg(target_os = "macos")]
    {
        if std::env::var_os("SSH_CONNECTION").is_none() {
            TrayBackendKind::MacOsDesktop
        } else {
            TrayBackendKind::Headless
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let has_display =
            std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
        if has_display {
            TrayBackendKind::LinuxDesktop
        } else {
            TrayBackendKind::Headless
        }
    }
}

/// Render an original 32x32 RGBA AegisCare shield + check icon for tray hosts.
pub fn build_tray_icon_rgba() -> (Vec<u8>, u32, u32) {
    const SIZE: u32 = 32;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let nx = (x as f32 + 0.5) / SIZE as f32;
            let ny = (y as f32 + 0.5) / SIZE as f32;
            let dx = (nx - 0.5).abs();
            // Shield silhouette approximation in unit coords
            let half_w = if ny < 0.22 {
                0.42 * (0.4 + 0.6 * (ny / 0.22))
            } else if ny < 0.56 {
                0.42 - 0.04 * ((ny - 0.22) / 0.34)
            } else {
                (0.38 * (1.0 - ((ny - 0.56) / 0.40)).max(0.0)).max(0.0)
            };
            let inside = (0.06..=0.94).contains(&ny) && dx <= half_w;
            if !inside {
                continue;
            }
            let idx = ((y * SIZE + x) * 4) as usize;
            // Cyan (#3DDCFF) -> Violet (#8B5CF6) gradient
            let t = ny.clamp(0.0, 1.0);
            let r = (0x3D as f32 + (0x8B - 0x3D) as f32 * t) as u8;
            let g = (0xDC as f32 + (0x5C as f32 - 0xDC as f32) * t) as u8;
            let b = (0xFF as f32 + (0xF6 as f32 - 0xFF as f32) * t) as u8;
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = 0xFF;

            // Crisp white checkmark inside the shield
            let ix = x as i32;
            let iy = y as i32;
            let leg1 = (10..=15).contains(&ix) && (iy - (ix + 5)).abs() <= 1;
            let leg2 = (15..=23).contains(&ix) && (iy - (35 - ix)).abs() <= 1;
            if leg1 || leg2 {
                rgba[idx] = 0xFF;
                rgba[idx + 1] = 0xFF;
                rgba[idx + 2] = 0xFF;
            }
        }
    }
    (rgba, SIZE, SIZE)
}

/// Best-effort native desktop notification dispatch on Linux (`notify-send`) and
/// macOS (`osascript`). Never blocks tests or headless runs.
pub fn dispatch_desktop_notification(notification: &Notification) -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if detect_backend() != TrayBackendKind::LinuxDesktop {
            return false;
        }
        std::process::Command::new("notify-send")
            .arg("--app-name=AegisCare")
            .arg(&notification.title)
            .arg(&notification.body)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    {
        if detect_backend() != TrayBackendKind::MacOsDesktop {
            return false;
        }
        let script = format!(
            "display notification \"{}\" with title \"{}\"",
            notification.body.replace('"', "'"),
            notification.title.replace('"', "'")
        );
        std::process::Command::new("osascript")
            .arg("-e")
            .arg(script)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        let _ = notification;
        false
    }
}

/// File-based single-instance guard for Unix/macOS tray sessions.
#[derive(Debug)]
pub struct SingleInstanceFile {
    path: PathBuf,
}

impl SingleInstanceFile {
    pub fn lock_path(paths: &AppPaths) -> PathBuf {
        paths.data_dir.join("aegis-tray.lock")
    }

    pub fn acquire(path: &Path) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        for attempt in 0..2 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(mut file) => {
                    use std::io::Write;
                    let _ = writeln!(file, "{}", std::process::id());
                    return Ok(Some(Self {
                        path: path.to_path_buf(),
                    }));
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if attempt == 0 && is_stale_lockfile(path) {
                        let _ = std::fs::remove_file(path);
                        continue;
                    }
                    return Ok(None);
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(None)
    }
}

fn is_stale_lockfile(path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<u32>() else {
        return true;
    };
    if pid == 0 {
        return true;
    }
    !is_pid_alive(pid)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

impl Drop for SingleInstanceFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_icon_rgba_has_expected_dimensions_and_non_empty_pixels() {
        let (rgba, w, h) = build_tray_icon_rgba();
        assert_eq!((w, h), (32, 32));
        assert_eq!(rgba.len(), 32 * 32 * 4);
        assert!(rgba.as_chunks::<4>().0.iter().any(|px| px[3] == 255));
    }

    #[test]
    fn single_instance_lock_prevents_duplicates_and_cleans_up_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("tray.lock");
        {
            let guard = SingleInstanceFile::acquire(&lock).unwrap();
            assert!(guard.is_some());
            assert!(SingleInstanceFile::acquire(&lock).unwrap().is_none());
        }
        assert!(!lock.exists());
        assert!(SingleInstanceFile::acquire(&lock).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn single_instance_lock_recovers_from_dead_pid_lockfile() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("stale-tray.lock");
        std::fs::write(&lock, "999999999\n").unwrap();
        let guard = SingleInstanceFile::acquire(&lock).unwrap();
        assert!(
            guard.is_some(),
            "stale lockfile with dead PID must be recovered"
        );
        let content = std::fs::read_to_string(&lock).unwrap();
        assert_eq!(content.trim(), std::process::id().to_string());
    }

    #[test]
    fn backend_detection_returns_a_labeled_variant() {
        assert!(!detect_backend().label().is_empty());
    }
}
