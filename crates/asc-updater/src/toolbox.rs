use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use asc_core::ini::Ini;
use asc_core::AppPaths;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ini_util::{get_any, parse_flag, parse_i64, parse_u64, read_ini, split_list};

/// One download entry from `File_1=URL:...|NAME:...|CMD:...|SIZE:...|MD5:...`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolboxFile {
    pub url: String,
    pub name: String,
    pub cmd: String,
    pub md5: String,
    pub size: u64,
}

/// A promoted tool from a `[Toolbox_<id>]` section.
///
/// Both the canonical sections (`Toolbox_102`) and the reduced `_APP` variants
/// (`Toolbox_102_APP`) are parsed; [`ToolboxCatalog::by_group`] prefers the
/// canonical entry when an AppID appears twice.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolboxApp {
    pub section: String,
    pub app_id: i64,
    pub app_name: String,
    pub app_name_id: String,
    pub app_desc: String,
    pub app_desc_id: String,
    pub run_file: String,
    pub run_cmd: String,
    /// `CMD` from the first `File_n` entry.
    pub cmd: String,
    pub md5: String,
    pub size: u64,
    pub url: String,
    pub install_check: String,
    pub group_id: i64,
    pub order: i64,
    pub is_new: bool,
    pub is_show: bool,
    pub show_os_ver: Vec<String>,
    pub is_country: bool,
    pub black_country: Vec<String>,
    pub image_name: String,
    pub use_stats_id: String,
    pub is_language: bool,
    pub black_language: Vec<String>,
    pub setup_param: String,
    pub update: bool,
    pub verify: bool,
    pub is_product: bool,
    pub is_hot: bool,
    pub is_utm: bool,
    pub show_ver_over: String,
    pub file_count: i64,
    pub files: Vec<ToolboxFile>,
}

impl ToolboxApp {
    /// `Toolbox_102_APP` is a reduced duplicate of `Toolbox_102`.
    pub fn is_variant(&self) -> bool {
        self.section.to_ascii_lowercase().ends_with("_app")
    }

    pub fn first_file(&self) -> Option<&ToolboxFile> {
        self.files.first()
    }
}

/// A `[ToolBoxGroup]` entry (`0=Featured Products;M_IObitProduct0;1`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolboxGroup {
    pub id: i64,
    pub name: String,
    pub icon: String,
    pub order: i64,
}

/// Parsed `Update/Toolbox.ini`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolboxCatalog {
    pub main_version: String,
    pub groups: Vec<ToolboxGroup>,
    pub apps: Vec<ToolboxApp>,
}

impl ToolboxCatalog {
    /// Canonical apps in a group, ordered like the Toolbox UI. Duplicate AppIDs
    /// (base section plus `_APP`) are collapsed in favour of the base section.
    pub fn by_group(&self, group_id: i64) -> Vec<&ToolboxApp> {
        let mut best: BTreeMap<i64, &ToolboxApp> = BTreeMap::new();
        for app in self.apps.iter().filter(|app| app.group_id == group_id) {
            match best.get(&app.app_id) {
                Some(existing) if !existing.is_variant() => {}
                Some(_) if !app.is_variant() => {
                    best.insert(app.app_id, app);
                }
                None => {
                    best.insert(app.app_id, app);
                }
                _ => {}
            }
        }
        let mut apps: Vec<&ToolboxApp> = best.into_values().collect();
        apps.sort_by_key(|app| (app.order, app.app_id));
        apps
    }

    /// All entries in a group without collapsing `_APP` variants.
    pub fn by_group_all(&self, group_id: i64) -> Vec<&ToolboxApp> {
        let mut apps: Vec<&ToolboxApp> = self
            .apps
            .iter()
            .filter(|app| app.group_id == group_id)
            .collect();
        apps.sort_by_key(|app| (app.order, app.app_id));
        apps
    }

    /// Look up the canonical app with `app_id`.
    pub fn by_id(&self, app_id: i64) -> Option<&ToolboxApp> {
        self.apps
            .iter()
            .find(|app| app.app_id == app_id && !app.is_variant())
            .or_else(|| self.apps.iter().find(|app| app.app_id == app_id))
    }

    pub fn by_section(&self, section: &str) -> Option<&ToolboxApp> {
        self.apps
            .iter()
            .find(|app| app.section.eq_ignore_ascii_case(section))
    }

    /// Groups sorted by their `Order` field, then by id.
    pub fn groups_in_order(&self) -> Vec<&ToolboxGroup> {
        let mut groups: Vec<&ToolboxGroup> = self.groups.iter().collect();
        groups.sort_by_key(|group| (group.order, group.id));
        groups
    }

    /// Canonical app ids, useful for de-duplicating UI tiles.
    pub fn app_ids(&self) -> BTreeSet<i64> {
        self.apps
            .iter()
            .filter(|app| !app.is_variant())
            .map(|app| app.app_id)
            .collect()
    }

    /// Canonical (non-`_APP`) entries in catalog order.
    pub fn canonical_apps(&self) -> Vec<&ToolboxApp> {
        self.apps.iter().filter(|app| !app.is_variant()).collect()
    }
}

pub fn toolbox_path(paths: &AppPaths) -> PathBuf {
    paths.update_dir().join("Toolbox.ini")
}

/// Read `Update/Toolbox.ini`. A missing catalog is not an error.
pub fn read_toolbox(paths: &AppPaths) -> Result<ToolboxCatalog> {
    read_toolbox_from(toolbox_path(paths))
}

pub fn read_toolbox_from(path: impl AsRef<Path>) -> Result<ToolboxCatalog> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(ToolboxCatalog::default());
    }
    let ini = read_ini(path)?;
    Ok(toolbox_from_ini(&ini))
}

pub(crate) fn toolbox_from_ini(ini: &Ini) -> ToolboxCatalog {
    let main_version = get_any(ini, &["Main"], "Version")
        .unwrap_or("")
        .trim()
        .to_string();

    let mut groups = Vec::new();
    if let Some((_, values)) = ini
        .sections()
        .find(|(name, _)| name.eq_ignore_ascii_case("ToolBoxGroup"))
    {
        for (key, value) in values {
            let mut parts = value.split(';');
            let name = parts.next().unwrap_or("").trim().to_string();
            let icon = parts.next().unwrap_or("").trim().to_string();
            let order = parse_i64(parts.next()).unwrap_or(0);
            let id = key.trim().parse::<i64>().unwrap_or(0);
            groups.push(ToolboxGroup {
                id,
                name,
                icon,
                order,
            });
        }
    }
    groups.sort_by_key(|group| (group.order, group.id));

    let mut apps = Vec::new();
    for (section, values) in ini.sections() {
        if section.to_ascii_lowercase().starts_with("toolbox_") {
            apps.push(toolbox_app_from_section(section, values));
        }
    }
    apps.sort_by_key(|app| (app.group_id, app.order, app.app_id));

    ToolboxCatalog {
        main_version,
        groups,
        apps,
    }
}

fn val<'a>(values: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(value) = values.get(key) {
        return Some(value.as_str());
    }
    values
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.as_str())
}

fn toolbox_app_from_section(section: &str, values: &BTreeMap<String, String>) -> ToolboxApp {
    let mut files: Vec<(u32, ToolboxFile)> = values
        .iter()
        .filter_map(|(key, value)| {
            let lower = key.to_ascii_lowercase();
            let index = lower.strip_prefix("file_")?.parse::<u32>().ok()?;
            Some((index, parse_toolbox_file(value)))
        })
        .collect();
    files.sort_by_key(|(index, _)| *index);
    let files: Vec<ToolboxFile> = files.into_iter().map(|(_, file)| file).collect();

    let first_md5 = files
        .iter()
        .find(|file| !file.md5.trim().is_empty())
        .map(|file| file.md5.clone());
    let first_size = files
        .iter()
        .find(|file| file.size > 0)
        .map(|file| file.size);
    let first_url = files
        .iter()
        .find(|file| !file.url.trim().is_empty())
        .map(|file| file.url.clone());
    let first_cmd = files
        .iter()
        .find(|file| !file.cmd.trim().is_empty())
        .map(|file| file.cmd.clone());

    ToolboxApp {
        section: section.to_string(),
        app_id: parse_i64(val(values, "AppID")).unwrap_or(0),
        app_name: val(values, "AppName").unwrap_or("").trim().to_string(),
        app_name_id: val(values, "AppNameID").unwrap_or("").trim().to_string(),
        app_desc: val(values, "AppDesc").unwrap_or("").trim().to_string(),
        app_desc_id: val(values, "AppDescID").unwrap_or("").trim().to_string(),
        run_file: val(values, "RunFile").unwrap_or("").trim().to_string(),
        run_cmd: val(values, "RunCMD").unwrap_or("").trim().to_string(),
        cmd: first_cmd.unwrap_or_default(),
        md5: first_md5
            .or_else(|| val(values, "MD5").map(|v| v.trim().to_string()))
            .unwrap_or_default(),
        size: first_size
            .or_else(|| parse_u64(val(values, "SIZE")))
            .unwrap_or(0),
        url: first_url
            .or_else(|| val(values, "URL").map(|v| v.trim().to_string()))
            .unwrap_or_default(),
        install_check: val(values, "InstallCheck").unwrap_or("").trim().to_string(),
        group_id: parse_i64(val(values, "GroupID")).unwrap_or(0),
        order: parse_i64(val(values, "Order")).unwrap_or(0),
        is_new: parse_flag(val(values, "IsNew")),
        is_show: parse_flag(val(values, "IsShow")),
        show_os_ver: split_list(val(values, "ShowOSver")),
        is_country: parse_flag(val(values, "IsCountry")),
        black_country: split_list(val(values, "BlackCountry")),
        image_name: val(values, "ImageName").unwrap_or("").trim().to_string(),
        use_stats_id: val(values, "UseStatsID").unwrap_or("").trim().to_string(),
        is_language: parse_flag(val(values, "IsLanguage")),
        black_language: split_list(val(values, "BlackLanguage")),
        setup_param: val(values, "SetupParam").unwrap_or("").trim().to_string(),
        update: parse_flag(val(values, "Update")),
        verify: parse_flag(val(values, "Verify")),
        is_product: parse_flag(val(values, "IsProduct")),
        is_hot: parse_flag(val(values, "IsHot")),
        is_utm: parse_flag(val(values, "IsUTMT")),
        show_ver_over: val(values, "IsShowVerOver")
            .unwrap_or("")
            .trim()
            .to_string(),
        file_count: parse_i64(val(values, "FileCount")).unwrap_or(files.len() as i64),
        files,
    }
}

fn parse_toolbox_file(raw: &str) -> ToolboxFile {
    let mut file = ToolboxFile::default();
    for part in raw.split('|') {
        let Some((key, value)) = part.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "url" => file.url = value.to_string(),
            "name" => file.name = value.to_string(),
            "cmd" => file.cmd = value.to_string(),
            "size" => file.size = parse_u64(Some(value)).unwrap_or(0),
            "md5" => file.md5 = value.to_string(),
            _ => {}
        }
    }
    file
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
    fn parses_the_real_toolbox_catalog() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let catalog = read_toolbox(&paths).expect("Toolbox.ini parses");
        assert_eq!(catalog.main_version, "202609301352");
        assert_eq!(catalog.groups.len(), 5);
        assert_eq!(catalog.apps.len(), 41, "20 canonical + 21 _APP sections");

        let app = catalog.by_id(108).expect("iTop VPN");
        assert_eq!(app.app_name, "iTop VPN");
        assert_eq!(app.run_file, "iTopVPN.exe");
        assert_eq!(app.install_check, "iTop VPN_is1");
        assert_eq!(app.group_id, 0);
        assert_eq!(app.order, 0);
        assert!(!app.is_new);
        assert!(!app.is_show);
        assert_eq!(app.show_os_ver, vec!["110", "100", "63", "62", "61"]);
        assert!(app.is_country);
        assert_eq!(app.black_country, vec!["2052"]);
        assert!(app.is_language);
        assert_eq!(app.black_language, vec!["2052"]);
        assert_eq!(app.use_stats_id, "709");
        assert_eq!(app.image_name, "ico_vpnservices.png");
        assert_eq!(
            app.first_file().map(|f| f.name.as_str()),
            Some("iTopVPN.exe")
        );
        assert_eq!(
            app.url,
            "https://download.iobit.com/toolbox/iobitapps/itop-setup.exe"
        );
    }

    #[test]
    fn toolbox_reads_md5_and_size_from_file_entries() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let catalog = read_toolbox(&paths).expect("Toolbox.ini parses");
        let app = catalog.by_id(201).expect("Registry Cleaner");
        assert_eq!(app.size, 3_240_392);
        assert_eq!(app.md5, "ed6f140468f497626e17a383788df19d");
        assert!(app.url.ends_with("RegistryCleaner.exe"));
    }

    #[test]
    fn toolbox_groups_are_ordered_and_deduplicated() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let catalog = read_toolbox(&paths).expect("Toolbox.ini parses");
        let apps = catalog.by_group(0);
        assert!(!apps.is_empty());
        assert!(apps.iter().all(|app| !app.is_variant()));
        assert!(apps
            .windows(2)
            .all(|pair| { (pair[0].order, pair[0].app_id) <= (pair[1].order, pair[1].app_id) }));
        let unique: BTreeSet<i64> = catalog
            .apps
            .iter()
            .filter(|app| app.group_id == 0)
            .map(|app| app.app_id)
            .collect();
        assert_eq!(apps.len(), unique.len());
        assert_eq!(
            catalog.groups_in_order().first().map(|group| group.id),
            Some(0)
        );
    }

    #[test]
    fn parses_synthetic_toolbox_flags_and_lists() {
        let ini = Ini::parse_str(
            "[Main]\nVersion=42\n[ToolBoxGroup]\n7=Extras;M_Extras;3\n\
             [Toolbox_7]\nAppID=7\nAppName=Demo\nRunFile=demo.exe\nRunCMD=demo\n\
             GroupID=7\nOrder=2\nIsNew=1\nIsShow=true\nShowOSver=110;100\n\
             IsCountry=1\nBlackCountry=2052;1041\nIsLanguage=1\nBlackLanguage=2052\n\
             ImageName=demo.png\nUseStatsID=99\nFileCount=2\n\
             File_1=URL:https://example.invalid/demo.exe|NAME:demo.exe|CMD:demo|SIZE:10|MD5:abc\n\
             File_2=URL:https://example.invalid/demo64.exe|NAME:demo64.exe|CMD:|SIZE:20|MD5:def\n",
        );
        let catalog = toolbox_from_ini(&ini);
        assert_eq!(catalog.main_version, "42");
        let app = catalog.by_id(7).expect("demo");
        assert!(app.is_new && app.is_show && app.is_country && app.is_language);
        assert_eq!(app.show_os_ver, vec!["110", "100"]);
        assert_eq!(app.black_country, vec!["2052", "1041"]);
        assert_eq!(app.black_language, vec!["2052"]);
        assert_eq!(app.cmd, "demo");
        assert_eq!(app.md5, "abc");
        assert_eq!(app.size, 10);
        assert_eq!(app.files.len(), 2);
        assert_eq!(catalog.by_group(7).len(), 1);
    }

    #[test]
    fn handles_malformed_file_specs_and_missing_catalog() {
        let ini = Ini::parse_str(
            "[Toolbox_9]\nAppID=9\nAppName=Broken\nFile_1=not-a-spec|URL|SIZE:nope\n",
        );
        let catalog = toolbox_from_ini(&ini);
        let app = catalog.by_id(9).expect("app");
        assert_eq!(app.app_name, "Broken");
        assert_eq!(app.size, 0);
        assert_eq!(app.first_file().map(|file| file.url.as_str()), Some(""));

        let temp = tempfile::tempdir().expect("tempdir");
        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();
        assert!(read_toolbox(&paths)
            .expect("missing is empty")
            .apps
            .is_empty());
    }
}
