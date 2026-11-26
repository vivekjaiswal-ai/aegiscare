use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use asc_core::AppPaths;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ini_util::{get_any, parse_flag, parse_i64, read_ini};

/// `[ActionCenterGroup]` entry from `Update/Freeware.ini`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreewareGroup {
    pub id: i64,
    pub name: String,
    pub icon: String,
    pub order: i64,
}

/// Parsed `Update/Freeware.ini`.
///
/// Recommendations are kept as raw sections because the action-center payload
/// is bilingual and intentionally open-ended; typed accessors cover the main
/// switches and groups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreewareCatalog {
    pub main_version: String,
    pub is_enable: bool,
    pub is_freeware_enable: bool,
    pub tj_is_enable: bool,
    pub product: String,
    pub max_recommendations: i64,
    pub groups: Vec<FreewareGroup>,
    pub sections: BTreeMap<String, BTreeMap<String, String>>,
}

impl FreewareCatalog {
    pub fn recommendation(&self, name: &str) -> Option<&BTreeMap<String, String>> {
        self.sections
            .iter()
            .find(|(section, _)| section.eq_ignore_ascii_case(name))
            .map(|(_, values)| values)
    }

    pub fn groups_in_order(&self) -> Vec<&FreewareGroup> {
        let mut groups: Vec<&FreewareGroup> = self.groups.iter().collect();
        groups.sort_by_key(|group| (group.order, group.id));
        groups
    }
}

pub fn freeware_path(paths: &AppPaths) -> PathBuf {
    paths.update_dir().join("Freeware.ini")
}

/// Read `Update/Freeware.ini`. A missing file yields an empty catalog.
pub fn read_freeware(paths: &AppPaths) -> Result<FreewareCatalog> {
    read_freeware_from(freeware_path(paths))
}

pub fn read_freeware_from(path: impl AsRef<Path>) -> Result<FreewareCatalog> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(FreewareCatalog::default());
    }
    let ini = read_ini(path)?;

    let mut groups = Vec::new();
    if let Some((_, values)) = ini
        .sections()
        .find(|(name, _)| name.eq_ignore_ascii_case("ActionCenterGroup"))
    {
        for (key, value) in values {
            let mut parts = value.split(';');
            groups.push(FreewareGroup {
                id: key.trim().parse().unwrap_or(0),
                name: parts.next().unwrap_or("").trim().to_string(),
                icon: parts.next().unwrap_or("").trim().to_string(),
                order: parse_i64(parts.next()).unwrap_or(0),
            });
        }
    }
    groups.sort_by_key(|group| (group.order, group.id));

    let mut sections = BTreeMap::new();
    for (name, values) in ini.sections() {
        if name.eq_ignore_ascii_case("Main") || name.eq_ignore_ascii_case("ActionCenterGroup") {
            continue;
        }
        sections.insert(name.to_string(), values.clone());
    }

    Ok(FreewareCatalog {
        main_version: get_any(&ini, &["Main"], "Version")
            .unwrap_or("")
            .trim()
            .to_string(),
        is_enable: parse_flag(get_any(&ini, &["Main"], "IsEnable")),
        is_freeware_enable: parse_flag(get_any(&ini, &["Main"], "IsFreewareEnable")),
        tj_is_enable: parse_flag(get_any(&ini, &["Main"], "TJIsEnable")),
        product: get_any(&ini, &["Main"], "Product")
            .unwrap_or("")
            .trim()
            .to_string(),
        max_recommendations: parse_i64(get_any(&ini, &["Main"], "MaxRecommendations")).unwrap_or(0),
        groups,
        sections,
    })
}

/// Parsed `Update/WindowsAppsUpdater.ini`. Windows Store package ids are kept
/// as category -> `package = store-id` maps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsAppsCatalog {
    /// `[Main]` switches keyed by category name.
    pub enabled_categories: BTreeSet<String>,
    pub categories: BTreeMap<String, BTreeMap<String, String>>,
}

impl WindowsAppsCatalog {
    pub fn packages(&self, category: &str) -> Option<&BTreeMap<String, String>> {
        self.categories
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(category))
            .map(|(_, values)| values)
    }

    pub fn is_enabled(&self, category: &str) -> bool {
        self.enabled_categories
            .iter()
            .any(|name| name.eq_ignore_ascii_case(category))
    }
}

pub fn windows_apps_path(paths: &AppPaths) -> PathBuf {
    paths.update_dir().join("WindowsAppsUpdater.ini")
}

/// Read `Update/WindowsAppsUpdater.ini`. A missing file yields an empty catalog.
pub fn read_windows_apps(paths: &AppPaths) -> Result<WindowsAppsCatalog> {
    read_windows_apps_from(windows_apps_path(paths))
}

pub fn read_windows_apps_from(path: impl AsRef<Path>) -> Result<WindowsAppsCatalog> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(WindowsAppsCatalog::default());
    }
    let ini = read_ini(path)?;
    let mut enabled_categories = BTreeSet::new();
    if let Some((_, values)) = ini
        .sections()
        .find(|(name, _)| name.eq_ignore_ascii_case("Main"))
    {
        for (category, value) in values {
            if parse_flag(Some(value)) {
                enabled_categories.insert(category.clone());
            }
        }
    }
    let mut categories = BTreeMap::new();
    for (name, values) in ini.sections() {
        if name.eq_ignore_ascii_case("Main") {
            continue;
        }
        categories.insert(name.to_string(), values.clone());
    }
    Ok(WindowsAppsCatalog {
        enabled_categories,
        categories,
    })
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
    fn reads_action_center_and_windows_app_catalogs() {
        if !requires_reference() {
            return;
        }
        let paths = reference_paths();
        let freeware = read_freeware(&paths).expect("Freeware.ini parses");
        assert_eq!(freeware.main_version, "202611102000");
        assert!(!freeware.is_enable);
        assert!(freeware.is_freeware_enable);
        assert_eq!(freeware.product, "ASC20");
        assert_eq!(freeware.max_recommendations, 7);
        assert_eq!(freeware.groups.len(), 5);
        assert_eq!(freeware.groups_in_order().first().map(|g| g.id), Some(0));
        let imf = freeware
            .recommendation("IObit Malware Fighter")
            .expect("IMF");
        assert_eq!(
            imf.get("md5").map(String::as_str),
            Some("7208899AE3845A622A47EFA1C676BBAF")
        );

        let apps = read_windows_apps(&paths).expect("WindowsAppsUpdater.ini parses");
        assert!(apps.is_enabled("books & reference"));
        assert!(apps.categories.len() > 20);
        assert!(apps.packages("Books & reference").is_some());
    }

    #[test]
    fn missing_optional_catalogs_are_empty() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();
        assert!(read_freeware(&paths)
            .expect("missing freeware")
            .sections
            .is_empty());
        assert!(read_windows_apps(&paths)
            .expect("missing windows apps")
            .categories
            .is_empty());
    }
}
