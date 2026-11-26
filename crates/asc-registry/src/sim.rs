//! File-backed registry simulation used on non-Windows hosts and in tests.
//!
//! State lives in a JSON document (default `ASC_ROOT/registry.json`) and is
//! written through on every mutation, so a scan or fix can be inspected with a
//! text editor after the process exits. Hives and views are separate
//! namespaces, matching the Windows registry redirector's behaviour.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde::{Deserialize, Serialize};

use asc_core::{AppPaths, AscError, Result};

use crate::backend::RegistryBackend;
use crate::key::{RegistryHive, RegistryKey, RegistryValue, RegistryView, DEFAULT_VALUE_NAME};

#[derive(Debug, Clone, Default)]
struct SimState {
    /// Canonical id -> key record.
    keys: BTreeMap<String, SimKey>,
}

#[derive(Debug, Clone)]
struct SimKey {
    hive: RegistryHive,
    view: RegistryView,
    /// Original (case-preserving) subkey path.
    path: String,
    /// Lower-case value name -> value record.
    values: BTreeMap<String, SimValue>,
}

#[derive(Debug, Clone)]
struct SimValue {
    name: String,
    value: RegistryValue,
}

#[derive(Debug, Serialize, Deserialize)]
struct SimDocument {
    #[serde(default)]
    version: u32,
    keys: Vec<SimKeyDoc>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SimKeyDoc {
    hive: String,
    #[serde(default = "default_view_name")]
    view: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    values: Vec<SimValueDoc>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SimValueDoc {
    name: String,
    value: RegistryValue,
}

fn default_view_name() -> String {
    "default".to_string()
}

fn key_id(hive: RegistryHive, view: RegistryView, path: &str) -> String {
    format!(
        "{}|{}|{}",
        hive.key(),
        view.key(),
        path.to_ascii_lowercase()
    )
}

fn children_prefix(hive: RegistryHive, view: RegistryView, path: &str) -> String {
    if path.is_empty() {
        format!("{}|{}|", hive.key(), view.key())
    } else {
        format!(
            "{}|{}|{}\\",
            hive.key(),
            view.key(),
            path.to_ascii_lowercase()
        )
    }
}

/// A simulated registry. Clones share the same state, like opening the same
/// hive from two processes.
#[derive(Clone)]
pub struct SimRegistry {
    state: Arc<RwLock<SimState>>,
    path: Option<PathBuf>,
}

impl fmt::Debug for SimRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimRegistry")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Default for SimRegistry {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl SimRegistry {
    /// An empty in-memory registry (alias for [`SimRegistry::in_memory`]).
    pub fn new() -> Self {
        Self::in_memory()
    }

    /// An empty registry that never touches disk.
    pub fn in_memory() -> Self {
        Self {
            state: Arc::new(RwLock::new(SimState::default())),
            path: None,
        }
    }

    /// Open a JSON registry file. A missing file yields an empty registry that
    /// will be created on the first mutation.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let state = match std::fs::read(&path) {
            Ok(bytes) => Self::parse_document(&bytes, &path)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => SimState::default(),
            Err(err) => return Err(AscError::io(&path, err)),
        };
        Ok(Self {
            state: Arc::new(RwLock::new(state)),
            path: Some(path),
        })
    }

    /// Alias for [`SimRegistry::open`].
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Self::open(path)
    }

    /// Open `ASC_ROOT/registry.json` (see [`SimRegistry::default_path`]).
    pub fn open_default() -> Result<Self> {
        Self::open(Self::default_path())
    }

    /// Open the registry for an application layout. When the file does not
    /// exist yet, a small healthy sample registry is seeded.
    pub fn bootstrap(paths: &AppPaths) -> Result<Self> {
        let path = Self::path_for(paths);
        let existed = path.exists();
        let registry = Self::open(&path)?;
        if !existed {
            registry.seed_sample()?;
        }
        Ok(registry)
    }

    /// `ASC_ROOT/registry.json` for an [`AppPaths`] layout.
    ///
    /// `ASC_ROOT` wins when set. Otherwise the simulation root is recovered
    /// from the `.../appdata/IObit/Advanced SystemCare` shape produced by
    /// `AppPaths::discover`.
    pub fn path_for(paths: &AppPaths) -> PathBuf {
        if let Some(root) = std::env::var_os("ASC_ROOT") {
            return PathBuf::from(root).join("registry.json");
        }
        for ancestor in paths.data_dir.ancestors() {
            if ancestor
                .file_name()
                .map(|name| name.eq_ignore_ascii_case("appdata"))
                .unwrap_or(false)
            {
                if let Some(root) = ancestor.parent() {
                    return root.join("registry.json");
                }
            }
        }
        paths.data_dir.join("registry.json")
    }

    /// Fallback location when no [`AppPaths`] is available.
    pub fn default_path() -> PathBuf {
        if let Some(root) = std::env::var_os("ASC_ROOT") {
            return PathBuf::from(root).join("registry.json");
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir());
        home.join(".asc-rs").join("registry.json")
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Persist the current state (no-op for in-memory registries).
    pub fn save(&self) -> Result<()> {
        self.persist()
    }

    /// Write the current state to an explicit path.
    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let document = self.document()?;
        write_document(path.as_ref(), &document)
    }

    /// Remove all keys.
    pub fn reset(&self) -> Result<()> {
        {
            let mut state = self.write_state()?;
            state.keys.clear();
        }
        self.persist()
    }

    /// Seed a small, healthy registry that exists in every Windows install.
    ///
    /// The sample intentionally avoids the locations inspected by the scanner
    /// (Run, SharedDLLs, Uninstall, App Paths, CLSID, installer folders, MUI
    /// cache, help files and software install paths), so a scan of a freshly
    /// bootstrapped simulation reports no problems.
    pub fn seed_sample(&self) -> Result<()> {
        {
            let mut state = self.write_state()?;
            seed(
                &mut state,
                RegistryHive::Hkcu,
                RegistryView::Default,
                r"Control Panel\Desktop",
                &[
                    ("Wallpaper", RegistryValue::String(String::new())),
                    ("WallpaperStyle", RegistryValue::String("10".into())),
                ],
            );
            seed(
                &mut state,
                RegistryHive::Hkcu,
                RegistryView::Default,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                &[
                    ("AppsUseLightTheme", RegistryValue::Dword(1)),
                    ("SystemUsesLightTheme", RegistryValue::Dword(0)),
                ],
            );
            seed(
                &mut state,
                RegistryHive::Hkcu,
                RegistryView::Default,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
                &[(
                    "Desktop",
                    RegistryValue::ExpandString(r"%USERPROFILE%\Desktop".into()),
                )],
            );
            seed(
                &mut state,
                RegistryHive::Hklm,
                RegistryView::Default,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                &[
                    (
                        "ProductName",
                        RegistryValue::String("Windows 11 Pro".into()),
                    ),
                    ("CurrentBuild", RegistryValue::String("22631".into())),
                    ("CurrentVersion", RegistryValue::String("6.3".into())),
                ],
            );
            seed(
                &mut state,
                RegistryHive::Hklm,
                RegistryView::Default,
                r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName",
                &[("ComputerName", RegistryValue::String("ASC-PC".into()))],
            );
            seed(
                &mut state,
                RegistryHive::Hkcr,
                RegistryView::Default,
                r".txt",
                &[(DEFAULT_VALUE_NAME, RegistryValue::String("txtfile".into()))],
            );
            seed(
                &mut state,
                RegistryHive::Hkcr,
                RegistryView::Default,
                r"txtfile\shell\open\command",
                &[(
                    DEFAULT_VALUE_NAME,
                    RegistryValue::String(r#"notepad.exe "%1""#.into()),
                )],
            );
        }
        self.persist()
    }

    fn read_state(&self) -> Result<RwLockReadGuard<'_, SimState>> {
        self.state
            .read()
            .map_err(|_| AscError::Other("simulated registry lock poisoned".into()))
    }

    fn write_state(&self) -> Result<RwLockWriteGuard<'_, SimState>> {
        self.state
            .write()
            .map_err(|_| AscError::Other("simulated registry lock poisoned".into()))
    }

    fn parse_document(bytes: &[u8], path: &Path) -> Result<SimState> {
        let document: SimDocument = serde_json::from_slice(bytes).map_err(|err| {
            AscError::InvalidData(format!(
                "invalid simulated registry {}: {err}",
                path.display()
            ))
        })?;
        let mut state = SimState::default();
        for record in document.keys {
            let hive = RegistryHive::parse(&record.hive).ok_or_else(|| {
                AscError::InvalidData(format!(
                    "invalid simulated registry {}: unknown hive {}",
                    path.display(),
                    record.hive
                ))
            })?;
            let view = RegistryView::parse(&record.view).ok_or_else(|| {
                AscError::InvalidData(format!(
                    "invalid simulated registry {}: unknown view {}",
                    path.display(),
                    record.view
                ))
            })?;
            let normalized = crate::key::normalize_registry_path(&record.path);
            ensure_ancestors(&mut state, hive, view, &normalized);
            let id = key_id(hive, view, &normalized);
            let entry = state.keys.entry(id).or_insert_with(|| SimKey {
                hive,
                view,
                path: normalized.clone(),
                values: BTreeMap::new(),
            });
            for value in record.values {
                entry.values.insert(
                    value.name.to_ascii_lowercase(),
                    SimValue {
                        name: value.name,
                        value: value.value,
                    },
                );
            }
        }
        Ok(state)
    }

    fn document(&self) -> Result<SimDocument> {
        let state = self.read_state()?;
        let mut keys = Vec::with_capacity(state.keys.len());
        for record in state.keys.values() {
            keys.push(SimKeyDoc {
                hive: record.hive.key().to_string(),
                view: record.view.key().to_string(),
                path: record.path.clone(),
                values: record
                    .values
                    .values()
                    .map(|value| SimValueDoc {
                        name: value.name.clone(),
                        value: value.value.clone(),
                    })
                    .collect(),
            });
        }
        Ok(SimDocument { version: 1, keys })
    }

    fn persist(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let document = self.document()?;
        write_document(path, &document)
    }

    fn ensure_key(&self, key: &RegistryKey) -> Result<()> {
        if self.key_exists(key)? {
            return Ok(());
        }
        let mut state = self.write_state()?;
        ensure_ancestors(&mut state, key.hive, key.view, &key.path);
        drop(state);
        self.persist()
    }
}

fn write_document(path: &Path, document: &SimDocument) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| AscError::io(parent, err))?;
        }
    }
    let bytes = serde_json::to_vec_pretty(document)
        .map_err(|err| AscError::InvalidData(format!("serialize simulated registry: {err}")))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes).map_err(|err| AscError::io(&tmp, err))?;
    #[cfg(windows)]
    {
        // `rename` does not replace an existing file on Windows.
        let _ = std::fs::remove_file(path);
    }
    std::fs::rename(&tmp, path).map_err(|err| AscError::io(path, err))
}

fn ensure_ancestors(state: &mut SimState, hive: RegistryHive, view: RegistryView, path: &str) {
    let normalized = crate::key::normalize_registry_path(path);
    if normalized.is_empty() {
        return;
    }
    let segments: Vec<&str> = normalized.split('\\').collect();
    let mut current = String::new();
    for segment in segments {
        if !current.is_empty() {
            current.push('\\');
        }
        current.push_str(segment);
        let id = key_id(hive, view, &current);
        state.keys.entry(id).or_insert_with(|| SimKey {
            hive,
            view,
            path: current.clone(),
            values: BTreeMap::new(),
        });
    }
}

fn seed(
    state: &mut SimState,
    hive: RegistryHive,
    view: RegistryView,
    path: &str,
    values: &[(&str, RegistryValue)],
) {
    ensure_ancestors(state, hive, view, path);
    let id = key_id(hive, view, path);
    let entry = state.keys.entry(id).or_insert_with(|| SimKey {
        hive,
        view,
        path: path.to_string(),
        values: BTreeMap::new(),
    });
    for (name, value) in values {
        entry.values.insert(
            name.to_ascii_lowercase(),
            SimValue {
                name: (*name).to_string(),
                value: value.clone(),
            },
        );
    }
}

fn not_found(key: &RegistryKey) -> AscError {
    AscError::NotFound(format!("registry key not found: {}", key.full_path()))
}

impl RegistryBackend for SimRegistry {
    fn name(&self) -> &'static str {
        "simulated"
    }

    fn open_key(&self, key: &RegistryKey) -> Result<()> {
        if self.key_exists(key)? {
            Ok(())
        } else {
            Err(not_found(key))
        }
    }

    fn create_key(&self, key: &RegistryKey) -> Result<()> {
        self.ensure_key(key)
    }

    fn enum_keys(&self, key: &RegistryKey) -> Result<Vec<String>> {
        let state = self.read_state()?;
        let id = key_id(key.hive, key.view, &key.path);
        if !key.path.is_empty() && !state.keys.contains_key(&id) {
            return Err(not_found(key));
        }
        let base_lower = key.path.to_ascii_lowercase();
        let base_depth = if base_lower.is_empty() {
            0
        } else {
            base_lower.split('\\').count()
        };
        let prefix = if base_lower.is_empty() {
            String::new()
        } else {
            format!("{base_lower}\\")
        };
        let mut children: BTreeMap<String, String> = BTreeMap::new();
        for record in state.keys.values() {
            if record.hive != key.hive || record.view != key.view {
                continue;
            }
            let record_lower = record.path.to_ascii_lowercase();
            let rest = if base_lower.is_empty() {
                record_lower.as_str()
            } else if let Some(rest) = record_lower.strip_prefix(&prefix) {
                rest
            } else {
                continue;
            };
            if rest.is_empty() || rest.contains('\\') {
                continue;
            }
            if let Some(display) = record.path.split('\\').nth(base_depth) {
                children
                    .entry(rest.to_string())
                    .or_insert_with(|| display.to_string());
            }
        }
        Ok(children.into_values().collect())
    }

    fn enum_values(&self, key: &RegistryKey) -> Result<Vec<String>> {
        let state = self.read_state()?;
        let id = key_id(key.hive, key.view, &key.path);
        if key.path.is_empty() {
            return Ok(state
                .keys
                .get(&id)
                .map(SimKey::value_names)
                .unwrap_or_default());
        }
        let record = state.keys.get(&id).ok_or_else(|| not_found(key))?;
        Ok(record.value_names())
    }

    fn read_value(&self, key: &RegistryKey, name: &str) -> Result<Option<RegistryValue>> {
        let state = self.read_state()?;
        let id = key_id(key.hive, key.view, &key.path);
        let Some(record) = state.keys.get(&id) else {
            return Ok(None);
        };
        Ok(record
            .values
            .get(&name.to_ascii_lowercase())
            .map(|value| value.value.clone()))
    }

    fn write_value(&self, key: &RegistryKey, name: &str, value: &RegistryValue) -> Result<()> {
        {
            let mut state = self.write_state()?;
            ensure_ancestors(&mut state, key.hive, key.view, &key.path);
            let id = key_id(key.hive, key.view, &key.path);
            if !state.keys.contains_key(&id) {
                // Hive root values have no ancestor record; create it lazily.
                state.keys.insert(
                    id.clone(),
                    SimKey {
                        hive: key.hive,
                        view: key.view,
                        path: key.path.clone(),
                        values: BTreeMap::new(),
                    },
                );
            }
            let record = state
                .keys
                .get_mut(&id)
                .expect("key record was inserted above");
            let lower = name.to_ascii_lowercase();
            match record.values.get_mut(&lower) {
                Some(existing) => existing.value = value.clone(),
                None => {
                    record.values.insert(
                        lower,
                        SimValue {
                            name: name.to_string(),
                            value: value.clone(),
                        },
                    );
                }
            }
        }
        self.persist()
    }

    fn delete_value(&self, key: &RegistryKey, name: &str) -> Result<()> {
        {
            let mut state = self.write_state()?;
            let id = key_id(key.hive, key.view, &key.path);
            let record = state.keys.get_mut(&id).ok_or_else(|| not_found(key))?;
            if record.values.remove(&name.to_ascii_lowercase()).is_none() {
                return Err(AscError::NotFound(format!(
                    "registry value not found: {}\\{}",
                    key.full_path(),
                    crate::key::display_value_name(name)
                )));
            }
        }
        self.persist()
    }

    fn delete_key(&self, key: &RegistryKey, recursive: bool) -> Result<()> {
        if key.path.is_empty() {
            return Err(AscError::Permission(
                "cannot delete a registry hive root".into(),
            ));
        }
        {
            let mut state = self.write_state()?;
            let id = key_id(key.hive, key.view, &key.path);
            if !state.keys.contains_key(&id) {
                return Err(not_found(key));
            }
            let prefix = children_prefix(key.hive, key.view, &key.path);
            let has_children = state
                .keys
                .keys()
                .any(|candidate| candidate.starts_with(&prefix));
            if has_children && !recursive {
                return Err(AscError::Fix(format!(
                    "registry key has subkeys: {}",
                    key.full_path()
                )));
            }
            state.keys.remove(&id);
            if recursive {
                state
                    .keys
                    .retain(|candidate, _| !candidate.starts_with(&prefix));
            }
        }
        self.persist()
    }

    fn key_exists(&self, key: &RegistryKey) -> Result<bool> {
        if key.path.is_empty() {
            return Ok(true);
        }
        let state = self.read_state()?;
        Ok(state
            .keys
            .contains_key(&key_id(key.hive, key.view, &key.path)))
    }
}

impl SimKey {
    fn value_names(&self) -> Vec<String> {
        self.values
            .values()
            .map(|value| value.name.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_for_uses_asc_root_layout() {
        let root = std::env::temp_dir().join("asc-registry-path-test");
        let mut paths = AppPaths::discover();
        paths.data_dir = root.join("appdata/IObit/Advanced SystemCare");
        assert_eq!(SimRegistry::path_for(&paths), root.join("registry.json"));
    }
}
