#[cfg_attr(not(windows), allow(unused_imports))]
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{AscError, Result};

/// Filesystem layout of an Advanced SystemCare installation.
///
/// The paths are taken from the live installation (`C:\Program Files
/// (x86)\IObit\Advanced SystemCare`) and from the log lines in `ASC.log`,
/// `Display.log`, `startupInfo.log`, `AutoSweep.log` and `License.log`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPaths {
    pub install_dir: PathBuf,
    pub data_dir: PathBuf,
    pub local_low_dir: PathBuf,
    pub common_app_data: PathBuf,
    pub program_files: PathBuf,
    pub program_files_x86: PathBuf,
    pub windows_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub user_profile: PathBuf,
}

impl AppPaths {
    /// The hermetic simulation layout used by unit tests and fixture runs.
    ///
    /// Production callers (GUI, CLI, service, tray) use [`AppPaths::native`].
    /// `ASC_ROOT` selects the simulation root and defaults to `$HOME/.asc-rs`.
    pub fn discover() -> Self {
        Self::simulation()
    }

    /// Resolve paths for the real host, or the `ASC_ROOT` simulation when that
    /// variable is set.
    pub fn native() -> Self {
        if std::env::var_os("ASC_ROOT").is_some() {
            return Self::simulation();
        }
        #[cfg(windows)]
        let paths = Self::native_windows();
        #[cfg(all(unix, not(target_os = "macos")))]
        let paths = Self::native_linux();
        #[cfg(target_os = "macos")]
        let paths = Self::native_macos();
        #[cfg(not(any(unix, windows)))]
        let paths = Self::simulation();
        // Keep `doctor` and first-run flows honest: the writable user layout
        // exists before a scan or backup is attempted. Failure is left to the
        // explicit `ensure_dirs()` call so a read-only host can still report.
        let _ = paths.ensure_dirs();
        paths
    }

    /// The isolated `ASC_ROOT` layout used by tests and fixture runs.
    ///
    /// The root defaults to `$HOME/.asc-rs` when `ASC_ROOT` is not set, which
    /// keeps the function total for callers that explicitly want it.
    pub fn simulation() -> Self {
        let home = home_dir();
        let root = std::env::var_os("ASC_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".asc-rs"));
        let install_dir = install_dir_override().unwrap_or_else(|| {
            let candidate = std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("resources");
            if candidate.exists() {
                candidate
            } else {
                root.join("install")
            }
        });
        let common_app_data =
            if !root.join("programdata").exists() && root.join("ProgramData").exists() {
                root.join("ProgramData")
            } else {
                root.join("programdata")
            };
        let windows_dir = if !root.join("windows").exists() && root.join("Windows").exists() {
            root.join("Windows")
        } else {
            root.join("windows")
        };
        Self {
            install_dir,
            data_dir: root
                .join("appdata")
                .join("IObit")
                .join("Advanced SystemCare"),
            local_low_dir: root
                .join("locallow")
                .join("IObit")
                .join("Advanced SystemCare"),
            common_app_data,
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir,
            temp_dir: std::env::temp_dir().join("asc-rs"),
            user_profile: home,
        }
    }

    /// True when these paths describe the real host rather than a simulation
    /// root. Fixture paths built by tests (or a CLI `--root`) report `false`.
    pub fn is_native(&self) -> bool {
        if std::env::var_os("ASC_ROOT").is_some() {
            return false;
        }
        self.data_dir == Self::native_config_dir()
    }

    /// Native per-user configuration directory for the app.
    pub fn native_config_dir() -> PathBuf {
        #[cfg(windows)]
        {
            let profile = home_dir();
            std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| profile.join("AppData").join("Roaming"))
                .join("AegisCare")
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            xdg_dir("XDG_CONFIG_HOME", &home_dir().join(".config")).join("aegiscare")
        }
        #[cfg(target_os = "macos")]
        {
            home_dir()
                .join("Library")
                .join("Application Support")
                .join("AegisCare")
        }
        #[cfg(not(any(unix, windows)))]
        {
            home_dir().join(".config").join("aegiscare")
        }
    }

    /// Native per-user data/cache directory for the app.
    pub fn native_data_dir() -> PathBuf {
        #[cfg(windows)]
        {
            let profile = home_dir();
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| profile.join("AppData").join("Local"))
                .join("AegisCare")
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            xdg_dir("XDG_DATA_HOME", &home_dir().join(".local").join("share")).join("aegiscare")
        }
        #[cfg(target_os = "macos")]
        {
            home_dir().join("Library").join("Caches").join("AegisCare")
        }
        #[cfg(not(any(unix, windows)))]
        {
            home_dir().join(".local").join("share").join("aegiscare")
        }
    }

    /// Root below which per-user configuration lives (`~/.config`,
    /// `%APPDATA%`, `~/Library/Application Support`).
    pub fn user_config_root(&self) -> PathBuf {
        if self.is_native() {
            return Self::native_config_dir()
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.user_profile.clone());
        }
        self.user_profile.join(".config")
    }

    /// Root below which per-user data lives (`~/.local/share`, `%APPDATA%`,
    /// `~/Library/Application Support`).
    pub fn user_data_root(&self) -> PathBuf {
        if self.is_native() {
            #[cfg(target_os = "macos")]
            {
                return self
                    .user_profile
                    .join("Library")
                    .join("Application Support");
            }
            #[cfg(not(target_os = "macos"))]
            {
                return Self::native_data_dir()
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| self.user_profile.clone());
            }
        }
        self.user_profile.join(".local").join("share")
    }

    /// Root below which per-user caches live (`~/.cache`,
    /// `%LOCALAPPDATA%`, `~/Library/Caches`).
    pub fn user_cache_root(&self) -> PathBuf {
        if self.is_native() {
            #[cfg(windows)]
            {
                return Self::native_data_dir()
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| self.user_profile.clone());
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                return xdg_dir("XDG_CACHE_HOME", &self.user_profile.join(".cache"));
            }
            #[cfg(target_os = "macos")]
            {
                return self.user_profile.join("Library").join("Caches");
            }
            #[cfg(not(any(unix, windows)))]
            {
                return self.user_profile.join(".cache");
            }
        }
        self.user_profile.join(".cache")
    }

    #[cfg(windows)]
    fn native_windows() -> Self {
        let profile = home_dir();
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| profile.join("AppData").join("Roaming"));
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| profile.join("AppData").join("Local"));
        let common = std::env::var_os("ALLUSERSPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let pf = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let pfx86 = std::env::var_os("ProgramFiles(x86)")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
        let windir = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let install_dir = install_dir_override()
            .or_else(executable_dir)
            .unwrap_or_else(|| pf.join("AegisCare"));
        Self {
            install_dir,
            data_dir: appdata.join("AegisCare"),
            local_low_dir: local.join("AegisCare"),
            common_app_data: common,
            program_files: pf,
            program_files_x86: pfx86,
            windows_dir: windir,
            temp_dir: std::env::temp_dir(),
            user_profile: profile,
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn native_linux() -> Self {
        let home = home_dir();
        let config = xdg_dir("XDG_CONFIG_HOME", &home.join(".config"));
        let data = xdg_dir("XDG_DATA_HOME", &home.join(".local").join("share"));
        let install_dir = install_dir_override().unwrap_or_else(|| {
            executable_dir()
                .or_else(|| Some(PathBuf::from("/usr/lib/aegiscare")))
                .unwrap_or_else(|| PathBuf::from("/usr/lib/aegiscare"))
        });
        Self {
            install_dir,
            data_dir: config.join("aegiscare"),
            local_low_dir: data.join("aegiscare"),
            common_app_data: PathBuf::from("/var/lib"),
            program_files: PathBuf::from("/usr"),
            program_files_x86: PathBuf::from("/usr"),
            // Never `/`: `windows_dir` is treated as critical by the cleaner,
            // so a root here would make every path an ancestor of a protected
            // location and refuse all native deletes.
            windows_dir: PathBuf::from("/var/tmp"),
            temp_dir: temp_dir_for_host(),
            user_profile: home,
        }
    }

    #[cfg(target_os = "macos")]
    fn native_macos() -> Self {
        let home = home_dir();
        let install_dir = install_dir_override().unwrap_or_else(|| {
            executable_dir()
                .or_else(|| Some(PathBuf::from("/Applications/AegisCare.app")))
                .unwrap_or_else(|| PathBuf::from("/Applications/AegisCare.app"))
        });
        Self {
            install_dir,
            data_dir: home
                .join("Library")
                .join("Application Support")
                .join("AegisCare"),
            local_low_dir: home.join("Library").join("Caches").join("AegisCare"),
            common_app_data: PathBuf::from("/Library/Application Support"),
            program_files: PathBuf::from("/Applications"),
            program_files_x86: PathBuf::from("/Applications"),
            // `windows_dir` is a critical root; `/` would block every delete.
            windows_dir: PathBuf::from("/private/var/tmp"),
            temp_dir: temp_dir_for_host(),
            user_profile: home,
        }
    }

    pub fn config_dir(&self) -> PathBuf {
        self.install_dir.join("Config")
    }
    pub fn database_dir(&self) -> PathBuf {
        self.install_dir.join("Database")
    }
    pub fn language_dir(&self) -> PathBuf {
        self.install_dir.join("Language")
    }
    pub fn toolbox_language_dir(&self) -> PathBuf {
        self.install_dir.join("Toolbox_Language")
    }
    pub fn history_dir(&self) -> PathBuf {
        if self.is_native() {
            self.data_dir.join("History")
        } else {
            self.install_dir.join("History")
        }
    }
    pub fn scan_data_dir(&self) -> PathBuf {
        if self.is_native() {
            self.local_low_dir.join("ScanData")
        } else {
            self.install_dir.join("ScanData")
        }
    }
    pub fn update_dir(&self) -> PathBuf {
        self.install_dir.join("Update")
    }
    pub fn update_cache_dir(&self) -> PathBuf {
        if self.is_native() {
            self.local_low_dir.join("UpdateCache")
        } else {
            self.install_dir.join("Update")
        }
    }
    pub fn skin_dir(&self) -> PathBuf {
        self.install_dir.join("skin")
    }
    pub fn backup_dir(&self) -> PathBuf {
        if self.is_native() {
            // The installation directory is normally read-only for a regular
            // user; native backups belong in the writable per-user data dir.
            self.data_dir.join("Backup")
        } else {
            self.install_dir.join("Backup")
        }
    }
    pub fn service_log_dir(&self) -> PathBuf {
        if self.is_native() {
            // Program Files is normally read-only for the user; logs belong
            // next to the other writable per-user data.
            self.local_low_dir.join("ASCServiceLog")
        } else {
            self.install_dir.join("ASCServiceLog")
        }
    }
    pub fn surfing_dir(&self) -> PathBuf {
        self.install_dir.join("Surfing Protection")
    }
    pub fn main_ini(&self) -> PathBuf {
        self.data_dir.join("Main.ini")
    }
    /// Simulated startup folder used by the non-Windows runtime.
    pub fn simulated_startup_dir(&self) -> PathBuf {
        self.data_dir.join("startup")
    }
    pub fn ignore_ini(&self) -> PathBuf {
        self.data_dir.join("Ignore.ini")
    }
    pub fn health_ini(&self) -> PathBuf {
        self.local_low_dir.join("HealthLevel.ini")
    }
    pub fn scan_cache(&self) -> PathBuf {
        self.scan_data_dir().join("cache.dat")
    }
    pub fn log_file(&self, name: &str) -> PathBuf {
        if self.is_native() {
            self.service_log_dir().join(name)
        } else {
            self.install_dir.join(name)
        }
    }

    /// Create the writable directories that the app expects to exist.
    ///
    /// Native installations never try to write below the installation
    /// directory: configuration, data, backups and logs all live in the
    /// per-user layout.
    pub fn ensure_dirs(&self) -> Result<()> {
        let mut dirs = vec![
            self.data_dir.clone(),
            self.local_low_dir.clone(),
            self.backup_dir(),
            self.service_log_dir(),
            self.history_dir(),
            self.scan_data_dir(),
            self.update_cache_dir(),
        ];
        if self.is_native() {
            dirs.push(self.user_cache_root().join("aegiscare"));
        }
        for dir in dirs {
            std::fs::create_dir_all(&dir).map_err(|e| AscError::io(&dir, e))?;
        }
        Ok(())
    }

    /// Windows fixed drives as `C:`, `D:`, ...; on Linux the root filesystem
    /// is exposed as `C:` so the simulated scanner still has data to inspect.
    pub fn fixed_drives(&self) -> Vec<String> {
        #[cfg(windows)]
        {
            let mut out = Vec::new();
            for letter in b'A'..=b'Z' {
                let root = format!("{}:\\", letter as char);
                let path = Path::new(&root);
                if path.exists() {
                    // GetDriveTypeW == DRIVE_FIXED (3)
                    out.push(format!("{}:", letter as char));
                }
            }
            if out.is_empty() {
                out.push("C:".to_string());
            }
            out
        }
        #[cfg(not(windows))]
        {
            vec!["C:".to_string()]
        }
    }

    pub fn drive_root(&self, drive: &str) -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(format!("{}\\", drive.trim_end_matches('\\')))
        }
        #[cfg(not(windows))]
        {
            let _ = drive;
            PathBuf::from("/")
        }
    }

    /// Expand `%APPDATA%`-style variables and `~` in a configured path.
    pub fn expand(&self, input: &str) -> PathBuf {
        let mut out = input.to_string();
        let vars: &[(&str, PathBuf)] = &[
            (
                "%APPDATA%",
                self.data_dir
                    .parent()
                    .unwrap_or(&self.data_dir)
                    .to_path_buf(),
            ),
            (
                "%LOCALAPPDATA%",
                self.local_low_dir
                    .parent()
                    .unwrap_or(&self.local_low_dir)
                    .to_path_buf(),
            ),
            ("%USERPROFILE%", self.user_profile.clone()),
            ("%PROGRAMFILES(X86)%", self.program_files_x86.clone()),
            ("%PROGRAMFILES%", self.program_files.clone()),
            ("%WINDIR%", self.windows_dir.clone()),
            ("%TEMP%", self.temp_dir.clone()),
            ("%ALLUSERSPROFILE%", self.common_app_data.clone()),
            ("%COMMONAPPDATA%", self.common_app_data.clone()),
            ("%DATAPATH%", self.data_dir.clone()),
        ];
        for (needle, value) in vars {
            let replacement = value.to_string_lossy();
            let needle_bytes = needle.as_bytes();
            let mut search_from = 0usize;
            while search_from < out.len() {
                let bytes = out.as_bytes();
                let Some(rel_pos) = bytes[search_from..]
                    .windows(needle_bytes.len())
                    .position(|win| win.eq_ignore_ascii_case(needle_bytes))
                else {
                    break;
                };
                let pos = search_from + rel_pos;
                out.replace_range(pos..pos + needle_bytes.len(), &replacement);
                search_from = pos + replacement.len();
            }
        }
        if let Some(rest) = out.strip_prefix("~/") {
            out = self.user_profile.join(rest).to_string_lossy().into_owned();
        }
        PathBuf::from(out)
    }

    /// Best-effort free space in bytes for a drive root.
    pub fn free_space(&self, drive: &str) -> Option<u64> {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let root = self.drive_root(drive);
            let mut wide: Vec<u16> = root.as_os_str().encode_wide().collect();
            wide.push(0);
            let mut free = 0u64;
            let mut total = 0u64;
            let mut avail = 0u64;
            let ok = unsafe {
                windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                    windows::core::PCWSTR(wide.as_ptr()),
                    Some(&mut avail),
                    Some(&mut total),
                    Some(&mut free),
                )
            };
            if ok.is_ok() {
                Some(avail)
            } else {
                None
            }
        }
        #[cfg(not(windows))]
        {
            let _ = drive;
            None
        }
    }

    /// A directory that bundled read-only resources live in.
    ///
    /// Precedence: `ASC_RESOURCES_DIR`, the installation directory, the
    /// executable's sibling `resources/`, then the executable directory.
    pub fn resources_dir(&self) -> PathBuf {
        if let Some(dir) = std::env::var_os("ASC_RESOURCES_DIR") {
            return PathBuf::from(dir);
        }
        let mut candidates = vec![self.install_dir.clone()];
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                candidates.push(parent.join("resources"));
                candidates.push(parent.to_path_buf());
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("resources"));
        }
        if let Some(candidate) = candidates.iter().find(|c| c.join("rules").is_dir()) {
            return candidate.clone();
        }
        if let Some(candidate) = candidates.iter().find(|c| c.join("Language").is_dir()) {
            return candidate.clone();
        }
        self.install_dir.clone()
    }
}

/// Home directory from the usual environment variables, falling back to the
/// current directory so a stripped-down service environment still resolves a
/// deterministic layout.
fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// XDG base directory. Per the specification a relative value is ignored.
#[cfg(all(unix, not(target_os = "macos")))]
fn xdg_dir(variable: &str, fallback: &Path) -> PathBuf {
    std::env::var_os(variable)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| fallback.to_path_buf())
}

#[cfg(unix)]
fn temp_dir_for_host() -> PathBuf {
    std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

fn absolutize(path: PathBuf) -> PathBuf {
    if path.is_relative() {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    } else {
        path
    }
}

/// Explicit installation/resource directory override.
fn install_dir_override() -> Option<PathBuf> {
    for variable in ["AEGIS_INSTALL_DIR", "ASC_INSTALL_DIR"] {
        if let Some(value) = std::env::var_os(variable).filter(|value| !value.is_empty()) {
            return Some(absolutize(PathBuf::from(value)));
        }
    }
    None
}

/// Best installation/resource directory for the running executable.
///
/// A bundled build keeps `resources/` next to the executable; a development
/// build run from the repository has no sibling resources, so the current
/// directory's `resources/` tree is used. The executable directory is the
/// final fallback so `resources_dir()` still has something to inspect.
fn executable_dir() -> Option<PathBuf> {
    let exe_parent = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    if let Some(parent) = &exe_parent {
        for candidate in [parent.join("resources"), parent.clone()] {
            if candidate.join("rules").is_dir() || candidate.join("Language").is_dir() {
                return Some(candidate);
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let resources = cwd.join("resources");
        if resources.is_dir() {
            return Some(resources);
        }
    }
    exe_parent
}

impl Default for AppPaths {
    fn default() -> Self {
        Self::discover()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::ffi::OsString;
    #[cfg(unix)]
    use std::sync::Mutex;

    #[cfg(unix)]
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(unix)]
    struct EnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    #[cfg(unix)]
    impl EnvGuard {
        fn capture(names: &[&'static str]) -> Self {
            let saved = names
                .iter()
                .map(|name| (*name, std::env::var_os(name)))
                .collect();
            Self { saved }
        }
    }

    #[cfg(unix)]
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (name, value) in &self.saved {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn simulation_root_is_returned_when_asc_root_is_set() {
        let _lock = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("asc-root");
        let _env = EnvGuard::capture(&[
            "ASC_ROOT",
            "ASC_INSTALL_DIR",
            "AEGIS_INSTALL_DIR",
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        ]);
        std::env::set_var("ASC_ROOT", &root);
        std::env::set_var("HOME", temp.path().join("home"));
        std::env::remove_var("ASC_INSTALL_DIR");
        std::env::remove_var("AEGIS_INSTALL_DIR");

        let paths = AppPaths::discover();
        assert!(!paths.is_native());
        assert_eq!(
            paths.data_dir,
            root.join("appdata")
                .join("IObit")
                .join("Advanced SystemCare")
        );
        assert_eq!(paths.backup_dir(), paths.install_dir.join("Backup"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn native_paths_use_xdg_layout_without_asc_root() {
        let _lock = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let config = temp.path().join("xdg-config");
        let data = temp.path().join("xdg-data");
        let cache = temp.path().join("xdg-cache");
        let _env = EnvGuard::capture(&[
            "ASC_ROOT",
            "ASC_INSTALL_DIR",
            "AEGIS_INSTALL_DIR",
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
        ]);
        std::env::remove_var("ASC_ROOT");
        std::env::remove_var("ASC_INSTALL_DIR");
        std::env::remove_var("AEGIS_INSTALL_DIR");
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", &config);
        std::env::set_var("XDG_DATA_HOME", &data);
        std::env::set_var("XDG_CACHE_HOME", &cache);

        let paths = AppPaths::native();
        assert!(paths.is_native());
        assert_eq!(paths.user_profile, home);
        assert_ne!(paths.windows_dir, PathBuf::from("/"));
        assert_eq!(paths.data_dir, config.join("aegiscare"));
        assert_eq!(paths.local_low_dir, data.join("aegiscare"));
        assert_eq!(paths.user_config_root(), config);
        assert_eq!(paths.user_data_root(), data);
        assert_eq!(paths.user_cache_root(), cache);
        assert_eq!(paths.backup_dir(), paths.data_dir.join("Backup"));
        assert_eq!(paths.resources_dir(), paths.install_dir);

        paths.ensure_dirs().unwrap();
        assert!(paths.backup_dir().is_dir());
        assert!(paths.service_log_dir().is_dir());
        assert!(paths.history_dir().is_dir());
        assert!(paths.scan_data_dir().is_dir());
        assert!(paths.update_cache_dir().is_dir());
        assert!(paths.backup_dir().starts_with(&config));
        assert!(paths.history_dir().starts_with(&config));
        assert!(paths.scan_data_dir().starts_with(&data));
        assert!(paths.update_cache_dir().starts_with(&data));
        assert!(paths.log_file("ASC.log").starts_with(&data));
    }

    #[test]
    fn expand_replaces_multiple_and_unicode_safe() {
        let mut paths = AppPaths::simulation();
        paths.temp_dir = PathBuf::from("/tmp/tést");
        let expanded = paths.expand("/İstanbul/%TEMP%/mid/%temp%/end");
        assert_eq!(
            expanded,
            PathBuf::from("/İstanbul//tmp/tést/mid//tmp/tést/end")
        );
    }

    #[cfg(unix)]
    #[test]
    fn install_override_is_resolved_for_native_paths() {
        let _lock = ENV_LOCK.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("install");
        let _env = EnvGuard::capture(&[
            "ASC_ROOT",
            "ASC_INSTALL_DIR",
            "AEGIS_INSTALL_DIR",
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        ]);
        std::env::remove_var("ASC_ROOT");
        std::env::set_var("HOME", temp.path().join("home"));
        std::env::remove_var("XDG_CONFIG_HOME");
        std::env::remove_var("XDG_DATA_HOME");
        std::env::set_var("ASC_INSTALL_DIR", &install);

        let paths = AppPaths::native();
        assert_eq!(paths.install_dir, install);
        // The install override does not turn a fixture layout into a native
        // one; `data_dir` still comes from the real XDG location.
        assert!(paths.is_native());
    }
}
