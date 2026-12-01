use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::edition::Edition;
use crate::error::Result;
use crate::ini::Ini;
use crate::model::ModuleId;
use crate::paths::AppPaths;

/// Persistent application settings, stored in
/// `%APPDATA%\IObit\Advanced SystemCare\Main.ini` (observed in
/// `SecurityHoleScanNew.log`) with operational values mirrored from
/// `AutoSweep.log` and `Update/*.ini`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub language: String,
    pub skin: String,
    pub edition: Edition,
    pub auto_care: bool,
    pub auto_sweep: bool,
    pub auto_clean_time: u32,
    pub auto_clean_num: u64,
    pub auto_clean_size: u64,
    pub deep_scan: bool,
    pub backup_before_fix: bool,
    pub notify: bool,
    pub minimize_to_tray: bool,
    pub start_with_windows: bool,
    pub auto_ram_clean: bool,
    pub auto_ram_threshold: u8,
    pub browser_protection: bool,
    pub dns_protect: bool,
    pub realtime_protect: bool,
    pub proxy_server: String,
    pub proxy_port: u16,
    pub proxy_user: String,
    pub proxy_password: String,
    pub ignored_ids: Vec<String>,
    pub scan_modules: Vec<ModuleId>,
    pub first_install: Option<chrono::DateTime<chrono::Utc>>,
    pub last_scan: Option<chrono::DateTime<chrono::Utc>>,
    pub last_update_check: Option<chrono::DateTime<chrono::Utc>>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: "English".into(),
            skin: "classic".into(),
            edition: Edition::Pro,
            auto_care: false,
            auto_sweep: false,
            // Defaults observed in AutoSweep.log:
            // "AutoCleanTime=3, AutoCleanNum=150, AutoCleanSize=524288000".
            auto_clean_time: 3,
            auto_clean_num: 150,
            auto_clean_size: 524_288_000,
            deep_scan: false,
            backup_before_fix: true,
            notify: true,
            minimize_to_tray: true,
            start_with_windows: true,
            auto_ram_clean: false,
            auto_ram_threshold: 80,
            browser_protection: true,
            dns_protect: false,
            realtime_protect: true,
            proxy_server: String::new(),
            proxy_port: 0,
            proxy_user: String::new(),
            proxy_password: String::new(),
            ignored_ids: Vec::new(),
            scan_modules: ModuleId::ALL.to_vec(),
            first_install: None,
            last_scan: None,
            last_update_check: None,
        }
    }
}

impl AppConfig {
    pub fn load(paths: &AppPaths) -> Self {
        let mut cfg = Self::default();
        let ini = Ini::load_or_default(paths.main_ini());
        cfg.apply_ini(&ini);
        let ignore = Ini::load_or_default(paths.ignore_ini());
        if let Some(list) = ignore.get("Ignore", "IDs") {
            cfg.ignored_ids = list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        cfg
    }

    fn apply_ini(&mut self, ini: &Ini) {
        if let Some(v) = ini.get("Main", "Language") {
            self.language = v.to_string();
        }
        if let Some(v) = ini.get("Main", "Skin") {
            self.skin = v.to_string();
        }
        if let Some(v) = ini.get("Main", "Edition") {
            self.edition = Edition::parse(v);
        }
        if let Some(v) = ini.get_bool("Main", "AutoCare") {
            self.auto_care = v;
        }
        if let Some(v) = ini.get_bool("Main", "AutoSweep") {
            self.auto_sweep = v;
        }
        if let Some(v) = ini.get_u64("Main", "AutoCleanTime") {
            self.auto_clean_time = v as u32;
        }
        if let Some(v) = ini.get_u64("Main", "AutoCleanNum") {
            self.auto_clean_num = v;
        }
        if let Some(v) = ini.get_u64("Main", "AutoCleanSize") {
            self.auto_clean_size = v;
        }
        if let Some(v) = ini.get_bool("Main", "DeepScan") {
            self.deep_scan = v;
        }
        if let Some(v) = ini.get_bool("Main", "BackupBeforeFix") {
            self.backup_before_fix = v;
        }
        if let Some(v) = ini.get_bool("Main", "Notify") {
            self.notify = v;
        }
        if let Some(v) = ini.get_bool("Main", "MinimizeToTray") {
            self.minimize_to_tray = v;
        }
        if let Some(v) = ini.get_bool("Main", "StartWithWindows") {
            self.start_with_windows = v;
        }
        if let Some(v) = ini.get_bool("Main", "AutoRamClean") {
            self.auto_ram_clean = v;
        }
        if let Some(v) = ini.get_u64("Main", "AutoRamThreshold") {
            self.auto_ram_threshold = v.min(100) as u8;
        }
        if let Some(v) = ini.get_bool("Protect", "BrowserProtection") {
            self.browser_protection = v;
        }
        if let Some(v) = ini.get_bool("Protect", "DNSProtect") {
            self.dns_protect = v;
        }
        if let Some(v) = ini.get_bool("Protect", "RealTimeProtect") {
            self.realtime_protect = v;
        }
        if let Some(v) = ini.get("Proxy", "ProxyServer") {
            self.proxy_server = v.to_string();
        }
        if let Some(v) = ini.get_u64("Proxy", "ProxyPort") {
            self.proxy_port = v as u16;
        }
        if let Some(v) = ini.get("Proxy", "ProxyUser") {
            self.proxy_user = v.to_string();
        }
        if let Some(v) = ini.get("Proxy", "ProxyPWD") {
            self.proxy_password = v.to_string();
        }
        if let Some(v) = ini.get("Update", "LastCheck") {
            self.last_update_check = chrono::DateTime::parse_from_rfc3339(v)
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc));
        }
        if let Some(v) = ini.get("Main", "FirstInstall") {
            self.first_install = chrono::DateTime::parse_from_rfc3339(v)
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc));
        }
        if let Some(v) = ini.get("Main", "LastScan") {
            self.last_scan = chrono::DateTime::parse_from_rfc3339(v)
                .ok()
                .map(|d| d.with_timezone(&chrono::Utc));
        }
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        let mut ini = Ini::load_or_default(paths.main_ini());
        ini.set("Main", "Language", self.language.clone());
        ini.set("Main", "Skin", self.skin.clone());
        ini.set("Main", "Edition", self.edition.as_str());
        ini.set("Main", "AutoCare", bool_str(self.auto_care));
        ini.set("Main", "AutoSweep", bool_str(self.auto_sweep));
        ini.set("Main", "AutoCleanTime", self.auto_clean_time.to_string());
        ini.set("Main", "AutoCleanNum", self.auto_clean_num.to_string());
        ini.set("Main", "AutoCleanSize", self.auto_clean_size.to_string());
        ini.set("Main", "DeepScan", bool_str(self.deep_scan));
        ini.set("Main", "BackupBeforeFix", bool_str(self.backup_before_fix));
        ini.set("Main", "Notify", bool_str(self.notify));
        ini.set("Main", "MinimizeToTray", bool_str(self.minimize_to_tray));
        ini.set(
            "Main",
            "StartWithWindows",
            bool_str(self.start_with_windows),
        );
        ini.set("Main", "AutoRamClean", bool_str(self.auto_ram_clean));
        ini.set(
            "Main",
            "AutoRamThreshold",
            self.auto_ram_threshold.to_string(),
        );
        ini.set(
            "Protect",
            "BrowserProtection",
            bool_str(self.browser_protection),
        );
        ini.set("Protect", "DNSProtect", bool_str(self.dns_protect));
        ini.set(
            "Protect",
            "RealTimeProtect",
            bool_str(self.realtime_protect),
        );
        ini.set("Proxy", "ProxyServer", self.proxy_server.clone());
        ini.set("Proxy", "ProxyPort", self.proxy_port.to_string());
        ini.set("Proxy", "ProxyUser", self.proxy_user.clone());
        ini.set("Proxy", "ProxyPWD", self.proxy_password.clone());
        if let Some(t) = self.first_install {
            ini.set("Main", "FirstInstall", t.to_rfc3339());
        }
        if let Some(t) = self.last_scan {
            ini.set("Main", "LastScan", t.to_rfc3339());
        }
        if let Some(t) = self.last_update_check {
            ini.set("Update", "LastCheck", t.to_rfc3339());
        }
        ini.save(paths.main_ini())?;
        let mut ignore = Ini::load_or_default(paths.ignore_ini());
        ignore.set("Ignore", "IDs", self.ignored_ids.join(","));
        ignore.save(paths.ignore_ini())?;
        Ok(())
    }

    pub fn is_ignored(&self, id: &str) -> bool {
        self.ignored_ids.iter().any(|x| x == id)
    }

    pub fn ignore(&mut self, id: impl Into<String>) {
        let id = id.into();
        if !self.ignored_ids.contains(&id) {
            self.ignored_ids.push(id);
        }
    }

    /// First installation timestamp used by `startupInfo.log`
    /// (`GetFirstInstallTime`, submitted weekly).
    pub fn ensure_first_install(&mut self) {
        if self.first_install.is_none() {
            self.first_install = Some(chrono::Utc::now());
        }
    }

    pub fn load_from(path: impl AsRef<Path>) -> Self {
        let mut cfg = Self::default();
        cfg.apply_ini(&Ini::load_or_default(path));
        cfg
    }
}

fn bool_str(v: bool) -> &'static str {
    if v {
        "1"
    } else {
        "0"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_observed_autosweep_values() {
        let c = AppConfig::default();
        assert_eq!(c.auto_clean_time, 3);
        assert_eq!(c.auto_clean_num, 150);
        assert_eq!(c.auto_clean_size, 524_288_000);
    }

    #[test]
    fn round_trip_ini() {
        let cfg = AppConfig {
            language: "German".into(),
            deep_scan: true,
            ignored_ids: vec!["abc".into()],
            ..AppConfig::default()
        };
        let _ = cfg;
        let mut ini = Ini::new();
        ini.set("Main", "Language", "German");
        ini.set("Main", "DeepScan", "1");
        let mut parsed = AppConfig::default();
        parsed.apply_ini(&ini);
        assert_eq!(parsed.language, "German");
        assert!(parsed.deep_scan);
    }

    #[test]
    fn defaults_are_safe_opt_in_and_clearing_ignored_ids_updates_ignore_ini() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = AppPaths::discover();
        paths.data_dir = dir.path().join("appdata");
        paths.local_low_dir = dir.path().join("locallow");

        let mut cfg = AppConfig::default();
        assert!(!cfg.auto_care);
        assert!(!cfg.auto_sweep);

        cfg.ignored_ids = vec!["id-1".into(), "id-2".into()];
        cfg.save(&paths).unwrap();
        assert_eq!(
            AppConfig::load(&paths).ignored_ids,
            vec!["id-1".to_string(), "id-2".to_string()]
        );

        cfg.ignored_ids.clear();
        cfg.save(&paths).unwrap();
        assert!(AppConfig::load(&paths).ignored_ids.is_empty());
    }
}
