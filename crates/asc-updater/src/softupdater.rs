use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use asc_core::ini::Ini;
use asc_core::AppPaths;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ini_util::{get_any, parse_flag, parse_i64, read_ini};

/// Per-language download information for a Software Health entry.
///
/// `Update/SoftUpdater.ini` stores these as `en-US_dl`, `en-US_dl_md5`,
/// `en-US_dl_64`, `en-US_dl_64_md5`, `en-US_web` and `en-US_web_64`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftUpdaterDownload {
    pub language: String,
    pub url: String,
    pub md5: String,
    pub url64: String,
    pub md5_64: String,
    pub web: String,
    pub web64: String,
}

/// One supported third-party application from `Update/SoftUpdater.ini`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftUpdaterApp {
    pub section: String,
    pub name: String,
    pub tj_name: String,
    pub main_name: String,
    pub version: String,
    pub version64: String,
    pub suver: String,
    pub update_type: String,
    pub plat_flag: i64,
    pub chkreg1: String,
    pub chkreg2: String,
    pub chkreg3: String,
    pub regver: String,
    pub is_major_ver_limit: bool,
    pub appver_list: Vec<String>,
    pub pmt: String,
    pub restart: String,
    pub is_country: bool,
    pub country: String,
    pub min_os_ver: String,
    pub max_os_ver: String,
    pub show_name: String,
    pub level: String,
    pub dl_use_def: bool,
    pub web_use_def: bool,
    pub chk_for_silent: bool,
    pub require_sp: String,
    pub run_no_admin: bool,
    pub downloads: BTreeMap<String, SoftUpdaterDownload>,
}

impl SoftUpdaterApp {
    /// Download entry for a language such as `en-US`, falling back to the
    /// first entry when the requested language is absent.
    pub fn download(&self, language: &str) -> Option<&SoftUpdaterDownload> {
        self.downloads
            .get(language)
            .or_else(|| self.downloads.values().next())
    }

    pub fn is_enabled_candidate(&self) -> bool {
        self.is_major_ver_limit || !self.show_name.is_empty() || !self.pmt.is_empty()
    }
}

/// Parsed `Update/SoftUpdater.ini`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftUpdaterCatalog {
    pub main_version: String,
    pub enable: bool,
    pub tj_enable: bool,
    /// `[AppList]` switches keyed by product name.
    pub app_list: BTreeMap<String, bool>,
    pub apps: Vec<SoftUpdaterApp>,
}

impl SoftUpdaterCatalog {
    pub fn by_name(&self, name: &str) -> Option<&SoftUpdaterApp> {
        self.apps
            .iter()
            .find(|app| app.section.eq_ignore_ascii_case(name))
            .or_else(|| {
                self.apps
                    .iter()
                    .find(|app| app.name.eq_ignore_ascii_case(name))
            })
    }

    /// Section names whose `[AppList]` switch is enabled.
    pub fn enabled_apps(&self) -> Vec<&SoftUpdaterApp> {
        self.app_list
            .iter()
            .filter(|(_, enabled)| **enabled)
            .filter_map(|(name, _)| self.by_name(name))
            .collect()
    }
}

pub fn soft_updater_path(paths: &AppPaths) -> PathBuf {
    paths.update_dir().join("SoftUpdater.ini")
}

/// Read `Update/SoftUpdater.ini`. A missing catalog is not an error.
pub fn read_soft_updater(paths: &AppPaths) -> Result<SoftUpdaterCatalog> {
    read_soft_updater_from(soft_updater_path(paths))
}

pub fn read_soft_updater_from(path: impl AsRef<Path>) -> Result<SoftUpdaterCatalog> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(SoftUpdaterCatalog::default());
    }
    let ini = read_ini(path)?;
    Ok(soft_updater_from_ini(&ini))
}

pub(crate) fn soft_updater_from_ini(ini: &Ini) -> SoftUpdaterCatalog {
    let main_version = get_any(ini, &["main", "Main"], "version")
        .unwrap_or("")
        .trim()
        .to_string();
    let enable = parse_flag(get_any(ini, &["main", "Main"], "enable"));
    let tj_enable = parse_flag(get_any(ini, &["main", "Main"], "TJENable"));

    let mut app_list = BTreeMap::new();
    if let Some((_, values)) = ini
        .sections()
        .find(|(name, _)| name.eq_ignore_ascii_case("AppList"))
    {
        for (name, value) in values {
            app_list.insert(name.clone(), parse_flag(Some(value)));
        }
    }

    let mut apps = Vec::new();
    for (section, values) in ini.sections() {
        if section.eq_ignore_ascii_case("main")
            || section.eq_ignore_ascii_case("AppList")
            || (section.eq_ignore_ascii_case("General") && values.is_empty())
        {
            continue;
        }
        apps.push(soft_app_from_section(section, values));
    }
    apps.sort_by_key(|app| app.section.to_ascii_lowercase());

    SoftUpdaterCatalog {
        main_version,
        enable,
        tj_enable,
        app_list,
        apps,
    }
}

fn soft_app_from_section(section: &str, values: &BTreeMap<String, String>) -> SoftUpdaterApp {
    let mut downloads: BTreeMap<String, SoftUpdaterDownload> = BTreeMap::new();
    for (key, value) in values {
        let Some((language, field)) = download_key(key) else {
            continue;
        };
        let entry = downloads
            .entry(language.to_string())
            .or_insert_with(|| SoftUpdaterDownload {
                language: language.to_string(),
                ..SoftUpdaterDownload::default()
            });
        let value = value.trim();
        match field {
            DownloadField::Url => entry.url = value.to_string(),
            DownloadField::Md5 => entry.md5 = value.to_string(),
            DownloadField::Url64 => entry.url64 = value.to_string(),
            DownloadField::Md5_64 => entry.md5_64 = value.to_string(),
            DownloadField::Web => entry.web = value.to_string(),
            DownloadField::Web64 => entry.web64 = value.to_string(),
        }
    }

    let show_name = val(values, "ShowName").trim().to_string();
    let tj_name = val(values, "TJName").trim().to_string();
    let name = if !show_name.is_empty() {
        show_name.clone()
    } else if !tj_name.is_empty() {
        tj_name.clone()
    } else {
        section.to_string()
    };

    SoftUpdaterApp {
        section: section.to_string(),
        name,
        tj_name,
        main_name: val(values, "MainName").trim().to_string(),
        version: val(values, "ver").trim().to_string(),
        version64: val(values, "ver64").trim().to_string(),
        suver: val(values, "suver").trim().to_string(),
        update_type: val(values, "UpdateType").trim().to_string(),
        plat_flag: parse_i64(Some(val(values, "PlatFlag"))).unwrap_or(0),
        chkreg1: val(values, "chkreg1").trim().to_string(),
        chkreg2: val(values, "chkreg2").trim().to_string(),
        chkreg3: val(values, "chkreg3").trim().to_string(),
        regver: val(values, "regver").trim().to_string(),
        is_major_ver_limit: parse_flag(Some(val(values, "IsMajorVerLimit"))),
        appver_list: val(values, "appverlist")
            .split(';')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        pmt: val(values, "pmt").trim().to_string(),
        restart: val(values, "restart").trim().to_string(),
        is_country: parse_flag(Some(val(values, "IsCountry"))),
        country: val(values, "Country").trim().to_string(),
        min_os_ver: val(values, "minOSver").trim().to_string(),
        max_os_ver: val(values, "maxOSver").trim().to_string(),
        show_name,
        level: val(values, "Level").trim().to_string(),
        dl_use_def: parse_flag(Some(val(values, "DLUseDef"))),
        web_use_def: parse_flag(Some(val(values, "WebUseDef"))),
        chk_for_silent: parse_flag(Some(val(values, "ChkForSilent"))),
        require_sp: val(values, "RequireSP").trim().to_string(),
        run_no_admin: parse_flag(Some(val(values, "RunNoAdmin"))),
        downloads,
    }
}

fn val<'a>(values: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    values
        .get(key)
        .map(String::as_str)
        .or_else(|| {
            values
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| value.as_str())
        })
        .unwrap_or("")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DownloadField {
    Url,
    Md5,
    Url64,
    Md5_64,
    Web,
    Web64,
}

fn download_key(key: &str) -> Option<(&str, DownloadField)> {
    const SUFFIXES: &[(&str, DownloadField)] = &[
        ("_dl_64_md5", DownloadField::Md5_64),
        ("_dl_64", DownloadField::Url64),
        ("_dl_md5", DownloadField::Md5),
        ("_web_64", DownloadField::Web64),
        ("_web", DownloadField::Web),
        ("_dl", DownloadField::Url),
    ];
    for (suffix, field) in SUFFIXES {
        if let Some(language) = key.strip_suffix(suffix) {
            if !language.is_empty() {
                return Some((language, *field));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::reference_paths;

    fn requires_reference() -> bool {
        if crate::test_support::reference_available() {
            true
        } else {
            eprintln!("skipping: external reference corpus is not available");
            false
        }
    }

    #[test]
    fn parses_the_real_soft_updater_catalog() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let catalog = read_soft_updater(&paths).expect("SoftUpdater.ini parses");
        assert_eq!(catalog.main_version, "2026112310000");
        assert!(catalog.enable);
        assert!(!catalog.tj_enable);
        assert!(catalog.app_list.len() > 70);
        assert!(catalog.apps.len() > 80);
        assert_eq!(
            catalog.app_list.get("Chrome(CurrentUser)").copied(),
            Some(true)
        );

        let chrome = catalog.by_name("Chrome(CurrentUser)").expect("Chrome");
        assert_eq!(chrome.show_name, "Google Chrome (Current User)");
        assert_eq!(chrome.main_name, "chrome.exe");
        assert_eq!(chrome.version, "158.0.8127.37");
        assert_eq!(chrome.update_type, "2");
        assert_eq!(
            chrome.chkreg1,
            r"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome|InstallLocation"
        );
        let download = chrome.download("en-US").expect("en-US download");
        assert!(download
            .url
            .ends_with("ChromeCurrentuser-x86-158.0.8127.37.exe"));
        assert_eq!(download.md5, "c24f3c8e6e1fcd7872a66764ce090607");
        assert!(download
            .url64
            .ends_with("ChromeCurrentuser-x64-158.0.8127.37.exe"));
        assert_eq!(download.md5_64, "eba18411b19cc6d20ae9e905e60b6800");
    }

    #[test]
    fn parses_multi_version_and_silent_entries() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let catalog = read_soft_updater(&paths).expect("SoftUpdater.ini parses");

        let jre = catalog.by_name("JRE").expect("JRE");
        assert_eq!(jre.appver_list, vec!["jre6", "jre7", "jre8"]);
        assert!(jre.is_major_ver_limit);
        assert_eq!(jre.update_type, "1");
        assert_eq!(jre.pmt, "/s");

        let seven_zip = catalog.by_name("7-Zip").expect("7-Zip");
        assert_eq!(seven_zip.version, "26.02");
        assert_eq!(seven_zip.pmt, "/S");
        assert!(seven_zip.chk_for_silent);
        assert_eq!(
            seven_zip.download("en-US").map(|d| d.md5.as_str()),
            Some("fa89dc6f1409a181e896daa5840756f1")
        );
    }

    #[test]
    fn missing_soft_updater_is_empty() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();
        let catalog = read_soft_updater(&paths).expect("missing catalog");
        assert!(catalog.apps.is_empty());
        assert!(catalog.app_list.is_empty());
    }
}
