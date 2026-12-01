use std::path::{Path, PathBuf};

use asc_core::config::AppConfig;
use asc_core::ini::Ini;
use asc_core::ipc::UNIX_SOCKET_NAME;
use asc_core::paths::AppPaths;
use serde::{Deserialize, Serialize};

/// Default maintenance cadence. `history.ini` shows the service writing a
/// health sample roughly every 30 minutes (`02:40:54`, `03:11:06`,
/// `03:41:17`, `04:11:29`, ...), so that is the service tick.
pub const DEFAULT_INTERVAL_SECS: u64 = 30 * 60;

/// Service name installed in the Windows Service Control Manager.
pub const DEFAULT_SERVICE_NAME: &str = asc_core::ipc::SERVICE_NAME;

/// Canonical Unix / systemd service name.
pub const DEFAULT_UNIX_SERVICE_NAME: &str = asc_core::ipc::UNIX_SERVICE_NAME;

/// Human readable service description shown by `services.msc`.
pub const DEFAULT_DISPLAY_NAME: &str = "AegisCare Service";

/// Service configuration file read from the shared application-data folder.
pub const SERVICE_CONFIG_FILE: &str = "AegisService.ini";

/// Legacy configuration file kept readable for upgrades from the old build.
pub const LEGACY_SERVICE_CONFIG_FILE: &str = "AscService.ini";

/// Service log file written below the service data directory.
pub const SERVICE_LOG_FILE: &str = "AegisService.log";

/// Last-run persistence for the scheduler.
pub const SCHEDULER_STATE_FILE: &str = "scheduler-state.json";

/// Runtime counters persisted by the service.
pub const SERVICE_STATE_FILE: &str = "service-state.json";

/// Configuration of the AegisService host.
///
/// The fields mirror the switches read from `AegisService.ini` and
/// `AutoSweep.log` (`AutoCleanTime=3`, `AutoCleanNum=150`,
/// `AutoCleanSize=524288000`) and the 30-minute tick visible in
/// `ASCServiceLog/history.ini`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceConfig {
    pub name: String,
    pub display_name: String,
    /// Run the `/SvcAutoClean` equivalent (junk sweep) on the maintenance tick.
    pub auto_clean: bool,
    /// Run the `AutoCare.exe /autorun /AdvanceScan` equivalent.
    pub auto_care: bool,
    /// Run the `AutoRamClean.exe` equivalent when enabled by the user.
    pub auto_ram_clean: bool,
    /// Seconds between maintenance ticks (1800 by default).
    pub interval_secs: u64,
    /// Writable application data directory (`%APPDATA%\AegisCare`).
    pub data_dir: PathBuf,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            name: DEFAULT_SERVICE_NAME.to_string(),
            display_name: DEFAULT_DISPLAY_NAME.to_string(),
            auto_clean: false,
            auto_care: false,
            auto_ram_clean: false,
            interval_secs: DEFAULT_INTERVAL_SECS,
            data_dir: Self::data_dir_for(&AppPaths::native()),
        }
    }
}

impl ServiceConfig {
    /// Resolve the AegisCare service data directory for `paths`.
    ///
    /// Native layouts already end in `AegisCare`. The `ASC_ROOT` simulation
    /// still uses the historical `IObit/Advanced System Care` leaf, so the
    /// final brand directory is substituted without changing the root itself.
    pub fn data_dir_for(paths: &AppPaths) -> PathBuf {
        let data = &paths.data_dir;
        let branded = data
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("aegiscare"));
        if branded {
            return data.clone();
        }
        if data
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("advanced systemcare"))
        {
            if let Some(parent) = data.parent().and_then(Path::parent) {
                return parent.join("AegisCare");
            }
        }
        data.clone()
    }

    /// A configuration rooted in `data_dir` with product defaults.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            ..Self::default()
        }
    }

    /// Take the user's AutoCare/AutoRamClean preferences from `Main.ini`
    /// while keeping the service identity and cadence.
    pub fn from_app_config(app: &AppConfig, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            auto_care: app.auto_care,
            auto_clean: app.auto_sweep,
            auto_ram_clean: app.auto_ram_clean,
            data_dir: data_dir.into(),
            ..Self::default()
        }
    }

    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.data_dir = data_dir.into();
        self
    }

    /// Effective tick in seconds, never zero (a zero interval would spin).
    pub fn tick_interval_secs(&self) -> u64 {
        self.interval_secs.max(1)
    }

    pub fn service_state_path(&self) -> PathBuf {
        self.data_dir.join(SERVICE_STATE_FILE)
    }

    pub fn scheduler_state_path(&self) -> PathBuf {
        self.data_dir.join(SCHEDULER_STATE_FILE)
    }

    /// `ASCServiceLog/history.ini` inside the writable AegisCare data directory.
    ///
    /// The directory name is kept from the original format so existing health
    /// history remains readable; the rebuild keeps all mutable state under
    /// `data_dir` so tests and portable installs never touch a read-only
    /// installation tree.
    pub fn history_path(&self) -> PathBuf {
        self.data_dir.join("ASCServiceLog").join("history.ini")
    }

    pub fn service_log_path(&self) -> PathBuf {
        self.data_dir.join(SERVICE_LOG_FILE)
    }

    /// Unix socket used instead of the Windows named pipe.
    ///
    /// Uses [`asc_core::ipc::default_ipc_socket`] when this configuration targets
    /// the native user data directory, and keeps `data_dir/asc-rs-ipc.sock` for
    /// custom/test directories so hermetic runs stay isolated.
    pub fn ipc_socket_path(&self) -> PathBuf {
        let native_paths = AppPaths::native();
        if native_paths.is_native() && self.data_dir == Self::data_dir_for(&native_paths) {
            return asc_core::ipc::default_ipc_socket(&native_paths);
        }
        self.data_dir.join(UNIX_SOCKET_NAME)
    }

    /// Canonical IPC socket path for an explicit [`AppPaths`] layout.
    pub fn ipc_socket_path_for(&self, paths: &AppPaths) -> PathBuf {
        if paths.is_native() || self.data_dir == paths.data_dir {
            asc_core::ipc::default_ipc_socket(paths)
        } else {
            self.data_dir.join(UNIX_SOCKET_NAME)
        }
    }

    /// Create the directories the service writes to.
    pub fn ensure_dirs(&self) -> asc_core::Result<()> {
        for dir in [self.data_dir.clone(), self.data_dir.join("ASCServiceLog")] {
            std::fs::create_dir_all(&dir).map_err(|e| asc_core::AscError::io(&dir, e))?;
        }
        Ok(())
    }

    /// Verify that all path-bearing fields are absolute; used by `--install`
    /// so an SCM-launched service does not depend on the current directory.
    pub fn validate(&self) -> asc_core::Result<()> {
        if self.name.trim().is_empty() {
            return Err(asc_core::AscError::Config(
                "service name must not be empty".into(),
            ));
        }
        if self.name.len() > 256 {
            return Err(asc_core::AscError::Config(
                "service name exceeds the SCM limit of 256 characters".into(),
            ));
        }
        if !self.data_dir.is_absolute() {
            return Err(asc_core::AscError::Config(format!(
                "data_dir must be absolute: {}",
                self.data_dir.display()
            )));
        }
        if self.interval_secs == 0 {
            return Err(asc_core::AscError::Config(
                "interval_secs must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Path used by the portable (non-Windows) install helper.
    pub fn systemd_unit_path(&self) -> PathBuf {
        self.data_dir
            .join(format!("{DEFAULT_UNIX_SERVICE_NAME}.service"))
    }

    /// Whether `data_dir` looks like an AegisCare user-data directory.
    pub fn is_initialised(data_dir: impl AsRef<Path>) -> bool {
        data_dir.as_ref().join(SERVICE_STATE_FILE).exists()
            || data_dir.as_ref().join("Main.ini").exists()
    }
}

/// Settings from `AegisService.ini` in the shared application-data folder.
///
/// The key names and millisecond representation are unchanged from the
/// original service log (`Timer_CheckUpdate.Interval=142000`,
/// `Timer_CheckUseASC.Interval=60000`, `AutoCleanTime=13000`,
/// `AAutoCare_SecurityHole_Time=10000`, `AAutoCare_AdvanceScan_Time=56000`),
/// so an old `AscService.ini` can still be read during an upgrade.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceSettings {
    pub timer_check_update_interval_ms: u64,
    pub timer_check_use_asc_interval_ms: u64,
    pub auto_clean_time_ms: u64,
    pub auto_care_security_hole_time_ms: u64,
    pub auto_care_advance_scan_time_ms: u64,
    pub check_update_time: Option<String>,
    pub start_service_timeout_ms: u64,
    pub http_server: String,
    pub http_port: u16,
    pub http_account: String,
    pub http_password: String,
    pub http_ssl: bool,
    pub upload_via_http: bool,
}

impl Default for ServiceSettings {
    fn default() -> Self {
        Self {
            timer_check_update_interval_ms: 142_000,
            timer_check_use_asc_interval_ms: 90_000,
            auto_clean_time_ms: 13_000,
            auto_care_security_hole_time_ms: 10_000,
            auto_care_advance_scan_time_ms: 56_000,
            check_update_time: None,
            start_service_timeout_ms: 30_000,
            http_server: String::new(),
            http_port: 0,
            http_account: String::new(),
            http_password: String::new(),
            http_ssl: false,
            upload_via_http: false,
        }
    }
}

impl ServiceSettings {
    /// The service configuration lives in the shared application-data folder,
    /// under the AegisCare directory.
    pub fn default_path(paths: &AppPaths) -> PathBuf {
        paths
            .common_app_data
            .join("AegisCare")
            .join(SERVICE_CONFIG_FILE)
    }

    /// Pre-rebrand location retained only so an upgrade can read the old file.
    pub fn legacy_path(paths: &AppPaths) -> PathBuf {
        paths
            .common_app_data
            .join("IObit")
            .join("Advanced SystemCare")
            .join(LEGACY_SERVICE_CONFIG_FILE)
    }

    pub fn load(path: impl AsRef<Path>) -> Self {
        Self::from_ini(&Ini::load_or_default(path))
    }

    /// Load the AegisCare config, falling back to the pre-rebrand file when the
    /// new location does not exist yet. This keeps upgrades harmless without
    /// ever writing the old name.
    pub fn load_for(paths: &AppPaths) -> Self {
        let current = Self::default_path(paths);
        if current.is_file() {
            return Self::load(current);
        }
        let sibling = paths
            .common_app_data
            .join("AegisCare")
            .join(LEGACY_SERVICE_CONFIG_FILE);
        if sibling.is_file() {
            return Self::load(sibling);
        }
        let legacy = Self::legacy_path(paths);
        if legacy.is_file() {
            return Self::load(legacy);
        }
        Self::default()
    }

    pub fn from_ini(ini: &Ini) -> Self {
        let mut settings = Self::default();
        if let Some(v) = ini.get_u64("Service", "Timer_CheckUpdate.Interval") {
            settings.timer_check_update_interval_ms = v;
        }
        if let Some(v) = ini.get_u64("Service", "Timer_CheckUseASC.Interval") {
            settings.timer_check_use_asc_interval_ms = v;
        }
        for section in ["Service", "Main", "AutoCare"] {
            if let Some(v) = ini.get_u64(section, "AutoCleanTime") {
                settings.auto_clean_time_ms = v;
            }
            if let Some(v) = ini.get_u64(section, "AAutoCare_SecurityHole_Time") {
                settings.auto_care_security_hole_time_ms = v;
            }
            if let Some(v) = ini.get_u64(section, "AAutoCare_AdvanceScan_Time") {
                settings.auto_care_advance_scan_time_ms = v;
            }
            if let Some(v) = ini.get_u64(section, "EStartServiceTimeout") {
                settings.start_service_timeout_ms = v;
            }
            if let Some(v) = ini.get(section, "CheckUpdateTime") {
                settings.check_update_time = Some(v.to_string());
            }
            if let Some(v) = ini.get(section, "HttpServer") {
                settings.http_server = v.to_string();
            }
            if let Some(v) = ini.get_u64(section, "HttpPort") {
                settings.http_port = v.min(u16::MAX as u64) as u16;
            }
            if let Some(v) = ini.get(section, "HttpAccount") {
                settings.http_account = v.to_string();
            }
            if let Some(v) = ini.get(section, "HttpPassword") {
                settings.http_password = v.to_string();
            }
            if let Some(v) = ini.get_bool(section, "HttpSsl") {
                settings.http_ssl = v;
            }
            if let Some(v) = ini.get_bool(section, "UploadViaHttp") {
                settings.upload_via_http = v;
            }
        }
        settings
    }

    pub fn to_ini(&self) -> Ini {
        let mut ini = Ini::new();
        ini.set(
            "Service",
            "Timer_CheckUpdate.Interval",
            self.timer_check_update_interval_ms.to_string(),
        );
        ini.set(
            "Service",
            "Timer_CheckUseASC.Interval",
            self.timer_check_use_asc_interval_ms.to_string(),
        );
        ini.set(
            "Service",
            "AutoCleanTime",
            self.auto_clean_time_ms.to_string(),
        );
        ini.set(
            "Service",
            "AAutoCare_SecurityHole_Time",
            self.auto_care_security_hole_time_ms.to_string(),
        );
        ini.set(
            "Service",
            "AAutoCare_AdvanceScan_Time",
            self.auto_care_advance_scan_time_ms.to_string(),
        );
        ini.set(
            "Service",
            "EStartServiceTimeout",
            self.start_service_timeout_ms.to_string(),
        );
        if let Some(time) = &self.check_update_time {
            ini.set("Service", "CheckUpdateTime", time.clone());
        }
        ini.set("Service", "HttpServer", self.http_server.clone());
        ini.set("Service", "HttpPort", self.http_port.to_string());
        ini.set("Service", "HttpAccount", self.http_account.clone());
        ini.set("Service", "HttpPassword", self.http_password.clone());
        ini.set("Service", "HttpSsl", bool_str(self.http_ssl));
        ini.set("Service", "UploadViaHttp", bool_str(self.upload_via_http));
        ini
    }

    pub fn save(&self, path: impl AsRef<Path>) -> asc_core::Result<()> {
        self.to_ini().save(path)
    }

    /// `Timer_CheckUpdate.Interval` expressed in seconds.
    pub fn check_update_interval_secs(&self) -> u64 {
        self.timer_check_update_interval_ms.div_ceil(1000).max(1)
    }

    pub fn check_use_asc_interval_secs(&self) -> u64 {
        self.timer_check_use_asc_interval_ms.div_ceil(1000).max(1)
    }
}

fn bool_str(value: bool) -> &'static str {
    if value {
        "1"
    } else {
        "0"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_aegiscare_service() {
        let cfg = ServiceConfig::default();
        assert_eq!(cfg.name, asc_core::ipc::SERVICE_NAME);
        assert_eq!(cfg.display_name, "AegisCare Service");
        assert_eq!(cfg.interval_secs, 1800);
        assert!(!cfg.auto_clean);
        assert!(!cfg.auto_care);
        assert!(!cfg.auto_ram_clean);
        assert!(cfg.data_dir.is_absolute());
        assert!(cfg
            .data_dir
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains("aegiscare"));
    }

    #[test]
    fn simulated_data_dir_is_rebranded_to_aegiscare() {
        let mut paths = AppPaths::discover();
        paths.data_dir = PathBuf::from("/tmp/asc-root/appdata/IObit/Advanced SystemCare");
        assert_eq!(
            ServiceConfig::data_dir_for(&paths),
            PathBuf::from("/tmp/asc-root/appdata/AegisCare")
        );
        paths.data_dir = PathBuf::from("/tmp/asc-root/appdata/AegisCare");
        assert_eq!(
            ServiceConfig::data_dir_for(&paths),
            PathBuf::from("/tmp/asc-root/appdata/AegisCare")
        );
    }

    #[test]
    fn paths_live_under_data_dir() {
        let cfg = ServiceConfig::new("/tmp/asc-test");
        assert_eq!(
            cfg.service_state_path(),
            PathBuf::from("/tmp/asc-test/service-state.json")
        );
        assert_eq!(
            cfg.scheduler_state_path(),
            PathBuf::from("/tmp/asc-test/scheduler-state.json")
        );
        assert_eq!(
            cfg.history_path(),
            PathBuf::from("/tmp/asc-test/ASCServiceLog/history.ini")
        );
        assert_eq!(
            cfg.ipc_socket_path(),
            PathBuf::from("/tmp/asc-test/asc-rs-ipc.sock")
        );
        assert_eq!(
            cfg.service_log_path(),
            PathBuf::from("/tmp/asc-test/AegisService.log")
        );
        assert_eq!(
            cfg.systemd_unit_path(),
            PathBuf::from("/tmp/asc-test/aegiscare.service")
        );
    }

    #[test]
    fn service_config_path_uses_aegiscare_and_reads_the_legacy_location() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths {
            common_app_data: dir.path().to_path_buf(),
            ..AppPaths::discover()
        };
        assert_eq!(
            ServiceSettings::default_path(&paths),
            dir.path().join("AegisCare").join("AegisService.ini")
        );

        let legacy_dir = dir.path().join("IObit").join("Advanced SystemCare");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        std::fs::write(
            legacy_dir.join("AscService.ini"),
            "[Service]\r\nTimer_CheckUpdate.Interval=99000\r\n",
        )
        .unwrap();
        let settings = ServiceSettings::load_for(&paths);
        assert_eq!(settings.timer_check_update_interval_ms, 99_000);

        let current_dir = dir.path().join("AegisCare");
        std::fs::create_dir_all(&current_dir).unwrap();
        std::fs::write(
            current_dir.join("AegisService.ini"),
            "[Service]\r\nTimer_CheckUpdate.Interval=123000\r\n",
        )
        .unwrap();
        let settings = ServiceSettings::load_for(&paths);
        assert_eq!(settings.timer_check_update_interval_ms, 123_000);
    }

    #[test]
    fn app_config_preferences_are_honoured() {
        let app = AppConfig {
            auto_care: false,
            auto_sweep: false,
            auto_ram_clean: true,
            ..AppConfig::default()
        };
        let cfg = ServiceConfig::from_app_config(&app, "/tmp/asc-test");
        assert!(!cfg.auto_care);
        assert!(!cfg.auto_clean);
        assert!(cfg.auto_ram_clean);
    }

    #[test]
    fn asc_service_ini_round_trips_timer_and_http_settings() {
        let mut ini = Ini::new();
        ini.set("Service", "Timer_CheckUpdate.Interval", "142000");
        ini.set("Service", "Timer_CheckUseASC.Interval", "60000");
        ini.set("Service", "AAutoCare_AdvanceScan_Time", "56000");
        ini.set("Service", "AAutoCare_SecurityHole_Time", "10000");
        ini.set("Service", "CheckUpdateTime", "11-24-2026 01:30:53");
        ini.set("Service", "HttpServer", "upload.example.invalid");
        ini.set("Service", "HttpPort", "443");
        ini.set("Service", "HttpAccount", "acct");
        ini.set("Service", "HttpPassword", "secret");
        ini.set("Service", "HttpSsl", "1");
        ini.set("Service", "UploadViaHttp", "1");

        let settings = ServiceSettings::from_ini(&ini);
        assert_eq!(settings.timer_check_update_interval_ms, 142_000);
        assert_eq!(settings.timer_check_use_asc_interval_ms, 60_000);
        assert_eq!(settings.auto_care_advance_scan_time_ms, 56_000);
        assert_eq!(settings.auto_care_security_hole_time_ms, 10_000);
        assert_eq!(
            settings.check_update_time.as_deref(),
            Some("11-24-2026 01:30:53")
        );
        assert_eq!(settings.http_port, 443);
        assert!(settings.http_ssl);
        assert!(settings.upload_via_http);
        assert_eq!(settings.check_update_interval_secs(), 142);
        assert_eq!(settings.check_use_asc_interval_secs(), 60);

        let reparsed = ServiceSettings::from_ini(&settings.to_ini());
        assert_eq!(reparsed, settings);
    }
}
