//! Registry scanner and fixer for `wmRegistryFix`.
//!
//! The category list follows `RegScan.log`, which walks
//! `ActiveXandComponentScan`, `RegistryIntegrityScanEx`,
//! `ApplicationPathsScanEx`, `HelpFilesScanEx`, `SharedFilesScanEx`,
//! `SoftwareScanEx`, `StartUpItemsScanEx`, `MUICacheScanEx`,
//! `FileExtendScanEx`, `Installer` references and the uninstall inventory.
//! `Registry fragements.log` additionally shows the hive files inspected by the
//! defrag module.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};
use asc_core::{AppPaths, AscError, Result};

use crate::backend::RegistryBackend;
use crate::command::{looks_like_path, split_command};
use crate::key::{
    display_value_name, RegistryHive, RegistryKey, RegistryValue, RegistryView, DEFAULT_VALUE_NAME,
};
use crate::rules::{
    PathSource, RegistryFixKind, RegistryRule, RegistryRuleCategory, RegistryRules,
    RuleEnumeration, SubkeySelect, ValueFilter,
};

/// Categories reported by the registry module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RegistryCategory {
    /// Broken `.ext`/ProgID associations and missing association commands.
    FileAssociation,
    /// `SharedDLLs` values whose DLL no longer exists.
    SharedDll,
    /// Broken `Run`/`RunOnce`/`RunServices` commands.
    StartupEntry,
    /// Uninstall inventory entries whose uninstaller/install folder is gone.
    UninstallEntry,
    /// `App Paths` entries whose executable is gone.
    AppPath,
    /// Orphaned COM `CLSID` and `TypeLib` registrations.
    ComComponent,
    /// `Installer\Folders` entries for deleted directories.
    InstallerFolder,
    /// Stale `MuiCache`/`MUICache` entries.
    MuiCache,
    /// `Windows\Help`/`HTML Help` entries for missing help files.
    HelpFile,
    /// Vendor/product keys whose install path no longer exists.
    ObsoleteSoftware,
}

impl RegistryCategory {
    pub const ALL: [RegistryCategory; 10] = [
        Self::FileAssociation,
        Self::SharedDll,
        Self::StartupEntry,
        Self::UninstallEntry,
        Self::AppPath,
        Self::ComComponent,
        Self::InstallerFolder,
        Self::MuiCache,
        Self::HelpFile,
        Self::ObsoleteSoftware,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::FileAssociation => "file_association",
            Self::SharedDll => "shared_dll",
            Self::StartupEntry => "startup_entry",
            Self::UninstallEntry => "uninstall_entry",
            Self::AppPath => "app_path",
            Self::ComComponent => "com_component",
            Self::InstallerFolder => "installer_folder",
            Self::MuiCache => "mui_cache",
            Self::HelpFile => "help_file",
            Self::ObsoleteSoftware => "obsolete_software",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::FileAssociation => "Invalid file associations",
            Self::SharedDll => "Missing shared DLLs",
            Self::StartupEntry => "Invalid startup entries",
            Self::UninstallEntry => "Invalid uninstall entries",
            Self::AppPath => "Invalid App Paths",
            Self::ComComponent => "Orphaned COM components",
            Self::InstallerFolder => "Invalid installer folders",
            Self::MuiCache => "Stale MUI cache",
            Self::HelpFile => "Missing help files",
            Self::ObsoleteSoftware => "Obsolete software keys",
        }
    }

    pub fn risk(self) -> Risk {
        match self {
            Self::FileAssociation => Risk::Medium,
            Self::SharedDll => Risk::Low,
            Self::StartupEntry => Risk::Medium,
            Self::UninstallEntry => Risk::Low,
            Self::AppPath => Risk::Low,
            Self::ComComponent => Risk::Medium,
            Self::InstallerFolder => Risk::Low,
            Self::MuiCache => Risk::Info,
            Self::HelpFile => Risk::Info,
            Self::ObsoleteSoftware => Risk::Low,
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|category| category.key() == key)
    }
}

/// Scan `wmRegistryFix` problems and apply the selected fixes.
#[derive(Clone)]
pub struct RegistryScanner {
    backend: Arc<dyn RegistryBackend>,
    categories: Vec<RegistryCategory>,
    views: Vec<RegistryView>,
    rules: Option<Arc<RegistryRules>>,
}

impl std::fmt::Debug for RegistryScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryScanner")
            .field("backend", &self.backend.name())
            .field("categories", &self.categories)
            .field("views", &self.views)
            .field(
                "rules",
                &self.rules.as_ref().map(|rules| {
                    if rules.is_builtin() {
                        "builtin"
                    } else {
                        "pack"
                    }
                }),
            )
            .finish()
    }
}

impl Default for RegistryScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryScanner {
    /// Platform default: the real registry on Windows, an empty in-memory
    /// simulation elsewhere. Use [`RegistryScanner::from_paths`] to bind the
    /// file-backed simulation on non-Windows hosts.
    pub fn new() -> Self {
        let paths = AppPaths::discover();
        Self::with_backend(crate::platform_backend_or_simulated())
            .with_registry_rules(RegistryRules::for_paths(&paths))
    }

    pub fn with_backend(backend: Arc<dyn RegistryBackend>) -> Self {
        Self {
            backend,
            categories: RegistryCategory::ALL.to_vec(),
            views: vec![RegistryView::Default],
            rules: None,
        }
    }

    pub fn from_paths(paths: &AppPaths) -> Result<Self> {
        Ok(Self::with_backend(crate::platform_backend_for(paths)?)
            .with_registry_rules(RegistryRules::for_paths(paths)))
    }

    /// Use an explicit registry rule pack. The built-in checks remain the
    /// fallback when the pack is missing or invalid.
    pub fn with_registry_rules(mut self, rules: RegistryRules) -> Self {
        self.rules = Some(Arc::new(rules));
        self
    }

    /// Alias for [`RegistryScanner::with_registry_rules`].
    pub fn with_rules(self, rules: RegistryRules) -> Self {
        self.with_registry_rules(rules)
    }

    /// The rule pack in effect, if one was installed.
    pub fn registry_rules(&self) -> Option<&RegistryRules> {
        self.rules.as_deref()
    }

    pub fn with_categories(mut self, categories: Vec<RegistryCategory>) -> Self {
        self.categories = categories;
        self
    }

    pub fn with_views(mut self, views: Vec<RegistryView>) -> Self {
        self.views = if views.is_empty() {
            vec![RegistryView::Default]
        } else {
            views
        };
        self
    }

    pub fn categories(&self) -> &[RegistryCategory] {
        &self.categories
    }

    pub fn views(&self) -> &[RegistryView] {
        &self.views
    }

    pub fn backend(&self) -> &Arc<dyn RegistryBackend> {
        &self.backend
    }

    fn keys(&self, key: &RegistryKey) -> Vec<String> {
        self.backend.enum_keys(key).unwrap_or_default()
    }

    fn values(&self, key: &RegistryKey) -> Vec<String> {
        self.backend.enum_values(key).unwrap_or_default()
    }

    fn exists(&self, key: &RegistryKey) -> bool {
        self.backend.key_exists(key).unwrap_or(false)
    }

    fn read(&self, key: &RegistryKey, name: &str) -> Option<RegistryValue> {
        self.backend.read_value(key, name).ok().flatten()
    }

    fn string(&self, key: &RegistryKey, name: &str) -> Option<String> {
        self.read(key, name)
            .and_then(|value| value.as_string().map(str::to_string))
    }

    fn expand(&self, ctx: &ScanContext, input: &str) -> String {
        expand_registry_path(&ctx.paths, input)
    }

    /// True when the value looks like an explicit path and that path is gone.
    /// Bare command names (`rundll32.exe`, `msiexec.exe`) are treated as valid
    /// so system components never become false positives.
    fn target_missing(&self, ctx: &ScanContext, target: &str) -> bool {
        let mut trimmed = target.trim().trim_matches('"');
        if trimmed.is_empty() {
            return false;
        }
        // Registry folder caches commonly store trailing separators; do not
        // turn them into a distinct (missing) file name on non-Windows.
        if trimmed.len() > 3 {
            trimmed = trimmed.trim_end_matches(['\\', '/']);
        }
        if trimmed.is_empty() {
            return false;
        }
        let expanded = self.expand(ctx, trimmed);
        if expanded.contains('%') || expanded.is_empty() {
            return false;
        }
        if !looks_like_path(&expanded) {
            return false;
        }
        !Path::new(&expanded).exists()
    }

    fn scan_file_associations(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            let roots = [
                RegistryKey::root(RegistryHive::Hkcr).with_view(*view),
                RegistryKey::new(RegistryHive::Hkcu, r"Software\Classes").with_view(*view),
            ];
            for root in roots {
                for extension in self.keys(&root) {
                    if !extension.starts_with('.') {
                        continue;
                    }
                    let extension_key = root.child(&extension);
                    let Some(prog_id) = self.string(&extension_key, DEFAULT_VALUE_NAME) else {
                        continue;
                    };
                    if prog_id.trim().is_empty() {
                        continue;
                    }
                    let prog_id_key = root.child(&prog_id);
                    if !self.exists(&prog_id_key) {
                        out.push(
                            Finding::new(
                                RegistryCategory::FileAssociation,
                                extension_key.clone(),
                                Some(DEFAULT_VALUE_NAME.to_string()),
                                prog_id.clone(),
                                format!(
                                    "Extension {extension} points to the missing program ID {prog_id}."
                                ),
                                FixAction::DeleteRegistryValue,
                            )
                            .subject(extension.clone()),
                        );
                    } else {
                        let command_key = prog_id_key.child("shell").child("open").child("command");
                        if self.exists(&command_key) {
                            if let Some(command) = self.string(&command_key, DEFAULT_VALUE_NAME) {
                                if let Some(parsed) = split_command(&command) {
                                    let executable = self.expand(ctx, &parsed.executable);
                                    if self.target_missing(ctx, &executable) {
                                        out.push(
                                            Finding::new(
                                                RegistryCategory::FileAssociation,
                                                command_key,
                                                Some(DEFAULT_VALUE_NAME.to_string()),
                                                executable.clone(),
                                                format!(
                                                    "The command registered for {extension} ({prog_id}) points to a missing executable: {executable}"
                                                ),
                                                FixAction::DeleteRegistryValue,
                                            )
                                            .subject(extension.clone()),
                                        );
                                    }
                                }
                            }
                        }
                    }

                    let open_with = extension_key.child("OpenWithProgids");
                    for name in self.values(&open_with) {
                        if name.is_empty() {
                            continue;
                        }
                        if !self.exists(&root.child(&name)) {
                            out.push(
                                Finding::new(
                                    RegistryCategory::FileAssociation,
                                    open_with.clone(),
                                    Some(name.clone()),
                                    name.clone(),
                                    format!(
                                        "{extension} lists the missing program ID {name} in OpenWithProgids."
                                    ),
                                    FixAction::DeleteRegistryValue,
                                )
                                .subject(extension.clone()),
                            );
                        }
                    }
                }
            }

            let file_exts = RegistryKey::new(
                RegistryHive::Hkcu,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts",
            )
            .with_view(*view);
            for extension in self.keys(&file_exts) {
                let user_choice = file_exts.child(&extension).child("UserChoice");
                let Some(prog_id) = self.string(&user_choice, "ProgId") else {
                    continue;
                };
                let registered = RegistryKey::root(RegistryHive::Hkcr)
                    .with_view(*view)
                    .child(&prog_id);
                let user_registered =
                    RegistryKey::new(RegistryHive::Hkcu, format!(r"Software\Classes\{prog_id}"))
                        .with_view(*view);
                if !self.exists(&registered) && !self.exists(&user_registered) {
                    out.push(
                        Finding::new(
                            RegistryCategory::FileAssociation,
                            user_choice,
                            None,
                            prog_id.clone(),
                            format!(
                                "The user choice for {extension} references the missing program ID {prog_id}."
                            ),
                            FixAction::DeleteRegistryKey,
                        )
                        .subject(format!("{extension} UserChoice")),
                    );
                }
            }
        }
    }

    fn scan_shared_dlls(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            let key = RegistryKey::new(
                RegistryHive::Hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
            )
            .with_view(*view);
            for name in self.values(&key) {
                if name.is_empty() || name.starts_with('@') {
                    continue;
                }
                if self.target_missing(ctx, &name) {
                    let expanded = self.expand(ctx, &name);
                    out.push(
                        Finding::new(
                            RegistryCategory::SharedDll,
                            key.clone(),
                            Some(name.clone()),
                            expanded.clone(),
                            format!("SharedDLLs references {expanded}, which no longer exists."),
                            FixAction::DeleteRegistryValue,
                        )
                        .subject(file_label(&name)),
                    );
                }
            }
        }
    }

    fn scan_startup(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        let paths = [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Software\Microsoft\Windows\CurrentVersion\RunServices",
            r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
            r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ];
        for view in &self.views {
            for hive in [RegistryHive::Hkcu, RegistryHive::Hklm] {
                for path in paths {
                    let key = RegistryKey::new(hive, path).with_view(*view);
                    if !self.exists(&key) {
                        continue;
                    }
                    for name in self.values(&key) {
                        let Some(command) = self.string(&key, &name) else {
                            continue;
                        };
                        if command.trim().is_empty() {
                            continue;
                        }
                        let Some(parsed) = split_command(&command) else {
                            continue;
                        };
                        let executable = self.expand(ctx, &parsed.executable);
                        if self.target_missing(ctx, &executable) {
                            out.push(
                                Finding::new(
                                    RegistryCategory::StartupEntry,
                                    key.clone(),
                                    Some(name.clone()),
                                    executable.clone(),
                                    format!(
                                        "The startup command for {} points to a missing executable: {executable}",
                                        display_value_name(&name)
                                    ),
                                    FixAction::DeleteRegistryValue,
                                )
                                .subject(display_value_name(&name).to_string()),
                            );
                        } else if ctx.deep
                            && !parsed.quoted
                            && parsed.executable.contains(' ')
                            && !parsed.arguments.is_empty()
                            && !self.target_missing(ctx, &executable)
                        {
                            let repaired =
                                format!("\"{}\" {}", parsed.executable, parsed.arguments);
                            out.push(
                                Finding::new(
                                    RegistryCategory::StartupEntry,
                                    key.clone(),
                                    Some(name.clone()),
                                    executable,
                                    format!(
                                        "The startup command for {} contains an unquoted path with spaces; Windows may resolve the wrong executable.",
                                        display_value_name(&name)
                                    ),
                                    FixAction::SetRegistryValue {
                                        name: name.clone(),
                                        value: repaired,
                                    },
                                )
                                .subject(format!("{} (unquoted)", display_value_name(&name)))
                                .title_override("Unquoted startup command"),
                            );
                        }
                    }
                }
            }
        }
    }

    fn scan_uninstall(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            for hive in [RegistryHive::Hkcu, RegistryHive::Hklm] {
                let root =
                    RegistryKey::new(hive, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
                        .with_view(*view);
                if !self.exists(&root) {
                    continue;
                }
                for child in self.keys(&root) {
                    let key = root.child(&child);
                    if let Some(system) = self.read(&key, "SystemComponent") {
                        if system.as_u32() == Some(1) {
                            continue;
                        }
                    }
                    if self.exists(&key.child("ParentKeyName")) {
                        continue;
                    }
                    if self.string(&key, "ParentKeyName").is_some() {
                        continue;
                    }
                    let display_name = self
                        .string(&key, "DisplayName")
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_else(|| child.clone());
                    if display_name.starts_with("KB") {
                        continue;
                    }

                    let mut missing_target = None;
                    for value_name in ["UninstallString", "QuietUninstallString"] {
                        let Some(command) = self.string(&key, value_name) else {
                            continue;
                        };
                        let Some(parsed) = split_command(&command) else {
                            continue;
                        };
                        let executable = self.expand(ctx, &parsed.executable);
                        if self.target_missing(ctx, &executable) {
                            missing_target = Some(executable);
                            break;
                        }
                    }
                    if missing_target.is_none() {
                        if let Some(location) = self
                            .string(&key, "InstallLocation")
                            .filter(|value| !value.trim().is_empty())
                        {
                            if self.target_missing(ctx, &location) {
                                missing_target = Some(self.expand(ctx, &location));
                            }
                        }
                    }
                    if let Some(target) = missing_target {
                        out.push(
                            Finding::new(
                                RegistryCategory::UninstallEntry,
                                key,
                                None,
                                target.clone(),
                                format!(
                                    "The uninstall entry for {display_name} points to a missing file or folder: {target}"
                                ),
                                FixAction::DeleteRegistryKey,
                            )
                            .subject(display_name),
                        );
                    }
                }
            }
        }
    }

    fn scan_app_paths(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            for hive in [RegistryHive::Hkcu, RegistryHive::Hklm] {
                let root =
                    RegistryKey::new(hive, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths")
                        .with_view(*view);
                if !self.exists(&root) {
                    continue;
                }
                for child in self.keys(&root) {
                    let key = root.child(&child);
                    let Some(executable) = self.string(&key, DEFAULT_VALUE_NAME) else {
                        continue;
                    };
                    if executable.trim().is_empty() {
                        continue;
                    }
                    let expanded = self.expand(ctx, &executable);
                    if self.target_missing(ctx, &expanded) {
                        out.push(
                            Finding::new(
                                RegistryCategory::AppPath,
                                key,
                                None,
                                expanded.clone(),
                                format!(
                                    "The App Paths registration for {child} points to a missing executable: {expanded}"
                                ),
                                FixAction::DeleteRegistryKey,
                            )
                            .subject(child.clone()),
                        );
                    } else if let Some(search_path) = self
                        .string(&key, "Path")
                        .filter(|value| !value.trim().is_empty())
                    {
                        if self.target_missing(ctx, &search_path) {
                            if let Some(parent) = Path::new(&expanded).parent() {
                                if !parent.as_os_str().is_empty() && parent.exists() {
                                    out.push(
                                        Finding::new(
                                            RegistryCategory::AppPath,
                                            key,
                                            Some("Path".to_string()),
                                            search_path.clone(),
                                            format!(
                                                "The App Paths search directory for {child} is missing ({search_path}); it can be repaired to {parent}.",
                                                parent = parent.display()
                                            ),
                                            FixAction::SetRegistryValue {
                                                name: "Path".to_string(),
                                                value: parent.to_string_lossy().into_owned(),
                                            },
                                        )
                                        .subject(child.clone()),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn scan_com(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            let clsid_root = RegistryKey::new(RegistryHive::Hkcr, "CLSID").with_view(*view);
            if self.exists(&clsid_root) {
                for guid in self.keys(&clsid_root) {
                    let key = clsid_root.child(&guid);
                    let mut found_any = false;
                    let mut valid = false;
                    let mut missing = String::new();
                    for server in ["InprocServer32", "LocalServer32", "InprocHandler32"] {
                        let Some(command) = self.string(&key.child(server), DEFAULT_VALUE_NAME)
                        else {
                            continue;
                        };
                        if command.trim().is_empty() {
                            found_any = true;
                            continue;
                        }
                        found_any = true;
                        let Some(parsed) = split_command(&command) else {
                            valid = true;
                            continue;
                        };
                        let executable = self.expand(ctx, &parsed.executable);
                        if self.target_missing(ctx, &executable) {
                            if missing.is_empty() {
                                missing = executable;
                            }
                        } else {
                            valid = true;
                        }
                    }
                    if found_any && !valid {
                        let target = if missing.is_empty() {
                            "an empty server path".to_string()
                        } else {
                            missing
                        };
                        out.push(
                            Finding::new(
                                RegistryCategory::ComComponent,
                                key,
                                None,
                                target.clone(),
                                format!(
                                    "The COM CLSID {guid} is registered but its server is missing: {target}"
                                ),
                                FixAction::DeleteRegistryKey,
                            )
                            .subject(guid),
                        );
                    }
                }
            }

            let typelib_root = RegistryKey::new(RegistryHive::Hkcr, "TypeLib").with_view(*view);
            if !self.exists(&typelib_root) {
                continue;
            }
            for guid in self.keys(&typelib_root) {
                let guid_key = typelib_root.child(&guid);
                let mut found_any = false;
                let mut valid = false;
                let mut missing = String::new();
                for version in self.keys(&guid_key) {
                    let version_key = guid_key.child(&version);
                    for lcid in self.keys(&version_key) {
                        let lcid_key = version_key.child(&lcid);
                        for platform in ["win32", "win64"] {
                            let platform_key = lcid_key.child(platform);
                            let Some(command) = self.string(&platform_key, DEFAULT_VALUE_NAME)
                            else {
                                continue;
                            };
                            if command.trim().is_empty() {
                                found_any = true;
                                continue;
                            }
                            found_any = true;
                            let Some(parsed) = split_command(&command) else {
                                valid = true;
                                continue;
                            };
                            let executable = self.expand(ctx, &parsed.executable);
                            if self.target_missing(ctx, &executable) {
                                if missing.is_empty() {
                                    missing = executable;
                                }
                            } else {
                                valid = true;
                            }
                        }
                    }
                }
                if found_any && !valid {
                    let target = if missing.is_empty() {
                        "an empty type library path".to_string()
                    } else {
                        missing
                    };
                    out.push(
                        Finding::new(
                            RegistryCategory::ComComponent,
                            guid_key,
                            None,
                            target.clone(),
                            format!(
                                "The type library {guid} is registered but its file is missing: {target}"
                            ),
                            FixAction::DeleteRegistryKey,
                        )
                        .subject(guid),
                    );
                }
            }
        }
    }

    fn scan_installer_folders(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            let key = RegistryKey::new(
                RegistryHive::Hklm,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders",
            )
            .with_view(*view);
            for name in self.values(&key) {
                if name.is_empty() || !looks_like_path(&name) {
                    continue;
                }
                if self.target_missing(ctx, &name) {
                    let expanded = self.expand(ctx, &name);
                    out.push(
                        Finding::new(
                            RegistryCategory::InstallerFolder,
                            key.clone(),
                            Some(name.clone()),
                            expanded.clone(),
                            format!(
                                "The Windows Installer folder cache references {expanded}, which no longer exists."
                            ),
                            FixAction::DeleteRegistryValue,
                        )
                        .subject(file_label(name.trim_end_matches('\\'))),
                    );
                }
            }
        }
    }

    fn scan_mui_cache(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            for path in [
                r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
                r"Software\Microsoft\Windows\ShellNoRoam\MUICache",
            ] {
                let key = RegistryKey::new(RegistryHive::Hkcu, path).with_view(*view);
                for name in self.values(&key) {
                    if name.is_empty() {
                        continue;
                    }
                    let Some(executable) = mui_executable(&name) else {
                        continue;
                    };
                    if self.target_missing(ctx, executable) {
                        let expanded = self.expand(ctx, executable);
                        out.push(
                            Finding::new(
                                RegistryCategory::MuiCache,
                                key.clone(),
                                Some(name.clone()),
                                expanded.clone(),
                                format!(
                                    "The MUI cache contains {expanded}, which no longer exists."
                                ),
                                FixAction::DeleteRegistryValue,
                            )
                            .subject(file_label(executable)),
                        );
                    }
                }
            }
        }
    }

    fn scan_help_files(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            for path in [
                r"SOFTWARE\Microsoft\Windows\Help",
                r"SOFTWARE\Microsoft\Windows\HTML Help",
            ] {
                let key = RegistryKey::new(RegistryHive::Hklm, path).with_view(*view);
                for name in self.values(&key) {
                    if name.is_empty() {
                        continue;
                    }
                    let Some(target) = self.string(&key, &name) else {
                        continue;
                    };
                    if target.trim().is_empty() || !looks_like_path(&target) {
                        continue;
                    }
                    if self.target_missing(ctx, &target) {
                        let expanded = self.expand(ctx, &target);
                        out.push(
                            Finding::new(
                                RegistryCategory::HelpFile,
                                key.clone(),
                                Some(name.clone()),
                                expanded.clone(),
                                format!(
                                    "The help file registration for {name} points to a missing location: {expanded}"
                                ),
                                FixAction::DeleteRegistryValue,
                            )
                            .subject(name),
                        );
                    }
                }
            }
        }
    }

    fn scan_obsolete_software(&self, ctx: &ScanContext, out: &mut Vec<Finding>) {
        for view in &self.views {
            for hive in [RegistryHive::Hkcu, RegistryHive::Hklm] {
                let root = RegistryKey::new(hive, "Software").with_view(*view);
                if !self.exists(&root) {
                    continue;
                }
                for vendor in self.keys(&root) {
                    let lower = vendor.to_ascii_lowercase();
                    let vendor_key = root.child(&vendor);
                    if lower == "wow6432node" {
                        for nested in self.keys(&vendor_key) {
                            if is_system_vendor(&nested) {
                                continue;
                            }
                            let nested_key = vendor_key.child(&nested);
                            self.check_software_key(ctx, &nested_key, out);
                            for product in self.keys(&nested_key) {
                                if is_software_container(&product) {
                                    continue;
                                }
                                self.check_software_key(ctx, &nested_key.child(&product), out);
                            }
                        }
                        continue;
                    }
                    if is_system_vendor(&vendor) {
                        continue;
                    }
                    self.check_software_key(ctx, &vendor_key, out);
                    for product in self.keys(&vendor_key) {
                        if is_software_container(&product) {
                            continue;
                        }
                        self.check_software_key(ctx, &vendor_key.child(&product), out);
                    }
                }
            }
        }
    }

    fn check_software_key(&self, ctx: &ScanContext, key: &RegistryKey, out: &mut Vec<Finding>) {
        for value_name in ["InstallPath", "InstallDir", "InstallLocation", "ExePath"] {
            let Some(value) = self.string(key, value_name) else {
                continue;
            };
            if value.trim().is_empty() || !looks_like_path(&value) {
                continue;
            }
            if !self.target_missing(ctx, &value) {
                continue;
            }
            let expanded = self.expand(ctx, &value);
            out.push(
                Finding::new(
                    RegistryCategory::ObsoleteSoftware,
                    key.clone(),
                    Some(value_name.to_string()),
                    expanded.clone(),
                    format!(
                        "{} records {} as its install location, but that path no longer exists.",
                        key.short_path(),
                        expanded
                    ),
                    FixAction::DeleteRegistryKey,
                )
                .subject(software_label(&key.path)),
            );
            return;
        }
    }

    // ---- data-driven pack checks ----------------------------------------

    fn scan_pack_category(
        &self,
        ctx: &ScanContext,
        category: RegistryCategory,
        rules: &RegistryRules,
        out: &mut Vec<Finding>,
    ) {
        let Some(category_rules) = rules.category(category) else {
            return;
        };
        for rule in &category_rules.rules {
            for view in &self.views {
                for key in self.pack_keys(rule, *view) {
                    if !self.exists(&key) {
                        continue;
                    }
                    self.scan_pack_rule(ctx, category_rules, rule, &key, out);
                }
            }
        }
    }

    fn pack_keys(&self, rule: &RegistryRule, view: RegistryView) -> Vec<RegistryKey> {
        let Some(template) = RegistryKey::parse(&rule.key_template).ok() else {
            return Vec::new();
        };
        match &rule.enumeration {
            None => vec![template.with_view(view)],
            Some(RuleEnumeration::Subkeys {
                root,
                placeholder,
                select,
            }) => {
                let root = root.clone().with_view(view);
                let mut keys = Vec::new();
                for name in self.keys(&root) {
                    if !select.matches(&name) {
                        continue;
                    }
                    if let Some(key) =
                        render_key_template(&rule.key_template, &[(placeholder.clone(), name)])
                    {
                        keys.push(key.with_view(view));
                    }
                }
                keys
            }
            Some(RuleEnumeration::NestedSubkeys {
                root,
                placeholders,
                select,
            }) => {
                let root = root.clone().with_view(view);
                let mut keys = Vec::new();
                let mut values = Vec::new();
                self.collect_nested(
                    &root,
                    0,
                    placeholders,
                    *select,
                    &mut values,
                    &rule.key_template,
                    view,
                    &mut keys,
                );
                keys
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_nested(
        &self,
        node: &RegistryKey,
        level: usize,
        placeholders: &[String],
        select: SubkeySelect,
        values: &mut Vec<String>,
        template: &str,
        view: RegistryView,
        out: &mut Vec<RegistryKey>,
    ) {
        if level >= placeholders.len() {
            return;
        }
        for child in self.keys(node) {
            if level + 1 == placeholders.len() {
                if !select.matches(&child) {
                    continue;
                }
                values.push(child);
                let pairs: Vec<(String, String)> = placeholders
                    .iter()
                    .cloned()
                    .zip(values.iter().cloned())
                    .collect();
                if let Some(key) = render_key_template(template, &pairs) {
                    out.push(key.with_view(view));
                }
                values.pop();
            } else {
                values.push(child.clone());
                self.collect_nested(
                    &node.child(&child),
                    level + 1,
                    placeholders,
                    select,
                    values,
                    template,
                    view,
                    out,
                );
                values.pop();
            }
        }
    }

    fn scan_pack_rule(
        &self,
        ctx: &ScanContext,
        category: &RegistryRuleCategory,
        rule: &RegistryRule,
        key: &RegistryKey,
        out: &mut Vec<Finding>,
    ) {
        match &rule.value_name {
            None => {
                let target = key.name().to_string();
                let matched = match rule.value_filter {
                    ValueFilter::Empty => target.trim().is_empty(),
                    ValueFilter::MissingFile => self.missing_executable(ctx, &target),
                    ValueFilter::InvalidPath => self.invalid_target_path(ctx, &target),
                };
                if matched {
                    self.push_pack_finding(ctx, category, rule, key, None, target, out);
                }
            }
            Some(name) if name == "*" => {
                for value_name in self.values(key) {
                    self.check_pack_value(ctx, category, rule, key, &value_name, out);
                }
            }
            Some(name) => {
                self.check_pack_value(ctx, category, rule, key, name, out);
            }
        }
    }

    fn check_pack_value(
        &self,
        ctx: &ScanContext,
        category: &RegistryRuleCategory,
        rule: &RegistryRule,
        key: &RegistryKey,
        value_name: &str,
        out: &mut Vec<Finding>,
    ) {
        let value = self.read(key, value_name);
        let missing_value = value.is_none();
        let raw = value.as_ref().and_then(RegistryValue::as_string);

        let source: Option<String> = match rule.path_source {
            PathSource::Value
            | PathSource::ValueFirstToken
            | PathSource::IconPath
            | PathSource::CommandFirstToken => raw.map(str::to_string),
            PathSource::ValueName => Some(value_name.to_string()),
            PathSource::ValueNameStripSuffix => {
                let Some(suffix) = rule.value_name_suffix.as_deref() else {
                    return;
                };
                if suffix.is_empty() || !ends_with_ignore_case(value_name, suffix) {
                    return;
                }
                Some(value_name[..value_name.len() - suffix.len()].to_string())
            }
            PathSource::KeyName => Some(key.name().to_string()),
        };

        if rule.value_filter == ValueFilter::Empty {
            let empty = missing_value
                || source
                    .as_deref()
                    .map(|value| value.trim().is_empty())
                    .unwrap_or(true);
            if empty {
                self.push_pack_finding(
                    ctx,
                    category,
                    rule,
                    key,
                    Some(value_name.to_string()),
                    source.unwrap_or_default(),
                    out,
                );
            }
            return;
        }

        let Some(source) = source else {
            return;
        };
        let extracted = match rule.path_source {
            PathSource::Value => source.clone(),
            PathSource::ValueFirstToken => first_path_token(&source),
            PathSource::IconPath => icon_path(&source),
            PathSource::CommandFirstToken => split_command(&source)
                .map(|command| command.executable)
                .unwrap_or_default(),
            PathSource::ValueName | PathSource::ValueNameStripSuffix | PathSource::KeyName => {
                source.clone()
            }
        };
        if extracted.trim().is_empty() {
            return;
        }
        let matched = match rule.value_filter {
            ValueFilter::MissingFile => {
                if rule.path_source == PathSource::KeyName {
                    self.missing_executable(ctx, &extracted)
                } else {
                    self.target_missing(ctx, &extracted)
                }
            }
            ValueFilter::InvalidPath => self.invalid_target_path(ctx, &extracted),
            ValueFilter::Empty => false,
        };
        if matched {
            self.push_pack_finding(
                ctx,
                category,
                rule,
                key,
                Some(value_name.to_string()),
                extracted,
                out,
            );
        }
    }

    /// A key name that is a bare executable is resolved through `PATH` and the
    /// usual system directories. This is used by the Applications-key rule,
    /// where the key name itself is the target.
    fn missing_executable(&self, ctx: &ScanContext, target: &str) -> bool {
        let trimmed = target.trim().trim_matches('"');
        if trimmed.is_empty() {
            return false;
        }
        let expanded = self.expand(ctx, trimmed);
        if expanded.is_empty() {
            return false;
        }
        let path = Path::new(&expanded);
        if path.is_absolute()
            || expanded.contains('/')
            || expanded.contains('\\')
            || expanded.as_bytes().get(1) == Some(&b':')
        {
            return !path.exists();
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for directory in std::env::split_paths(&paths) {
                if directory.join(&expanded).is_file() {
                    return false;
                }
            }
        }
        for directory in [
            ctx.paths.windows_dir.join("System32"),
            ctx.paths.windows_dir.clone(),
            ctx.paths.program_files.clone(),
            ctx.paths.program_files_x86.clone(),
        ] {
            if directory.join(&expanded).is_file() {
                return false;
            }
        }
        true
    }

    fn invalid_target_path(&self, ctx: &ScanContext, target: &str) -> bool {
        let mut trimmed = target.trim().trim_matches('"');
        trimmed = trimmed.trim_end_matches([',', ';', ' ']);
        if trimmed.len() > 3 {
            trimmed = trimmed.trim_end_matches(['\\', '/']);
        }
        if trimmed.is_empty() || trimmed.contains('\0') {
            return true;
        }
        let expanded = self.expand(ctx, trimmed);
        if expanded.is_empty() {
            return true;
        }
        if expanded.contains('%') {
            // Unresolved environment variable: not a syntax error we can
            // prove, so leave it to a later scan with a complete environment.
            return false;
        }
        let drive = expanded.len() >= 2
            && expanded.as_bytes()[0].is_ascii_alphabetic()
            && expanded.as_bytes()[1] == b':';
        let path = Path::new(&expanded);
        if !path.is_absolute() && !drive {
            return true;
        }
        if !looks_like_path(&expanded) {
            return true;
        }
        if drive && !cfg!(windows) {
            // The host cannot stat a Windows drive path; do not invent a
            // finding just because the simulation root differs.
            return false;
        }
        match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => !parent.exists(),
            _ => false,
        }
    }

    fn push_pack_finding(
        &self,
        ctx: &ScanContext,
        category: &RegistryRuleCategory,
        rule: &RegistryRule,
        key: &RegistryKey,
        value: Option<String>,
        target: String,
        out: &mut Vec<Finding>,
    ) {
        let description = rule
            .description
            .clone()
            .or_else(|| category.description.clone())
            .unwrap_or_else(|| category.category.label().to_string());
        let action = self.pack_action(ctx, rule);
        let subject = match &value {
            Some(name) if !name.is_empty() => name.clone(),
            _ => key.name().to_string(),
        };
        let finding = Finding::new(
            category.category,
            key.clone(),
            value,
            target.clone(),
            format!("{description} ({target})"),
            action,
        )
        .subject(subject)
        .risk(rule.risk.or(category.risk))
        .rule(rule.id.clone())
        .requires(
            rule.requires
                .iter()
                .map(|requirement| requirement.as_str().to_string())
                .collect(),
        );
        out.push(finding);
    }

    fn pack_action(&self, ctx: &ScanContext, rule: &RegistryRule) -> FixAction {
        match rule.fix_action {
            RegistryFixKind::DeleteKey => FixAction::DeleteRegistryKey,
            RegistryFixKind::DeleteValue => FixAction::DeleteRegistryValue,
            RegistryFixKind::SetValue => {
                let value = rule
                    .fix_value
                    .as_deref()
                    .map(|value| self.expand(ctx, value))
                    .unwrap_or_default();
                #[cfg(windows)]
                let value = value.replace('/', "\\");
                FixAction::SetRegistryValue {
                    name: rule.value_name.clone().unwrap_or_default(),
                    value,
                }
            }
            RegistryFixKind::DisableStartup => FixAction::DisableStartupItem,
        }
    }
}

fn render_key_template(template: &str, values: &[(String, String)]) -> Option<RegistryKey> {
    let mut rendered = template.to_string();
    for (placeholder, value) in values {
        let token = if placeholder.starts_with('{') {
            placeholder.clone()
        } else {
            format!("{{{placeholder}}}")
        };
        if !rendered.contains(&token) {
            return None;
        }
        rendered = rendered.replace(&token, value);
    }
    RegistryKey::parse(&rendered).ok()
}

fn ends_with_ignore_case(value: &str, suffix: &str) -> bool {
    value.len() >= suffix.len() && value[value.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

fn icon_path(value: &str) -> String {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    // An unquoted DisplayIcon may contain spaces, so only a trailing
    // comma-plus-index is removed, never the first whitespace token.
    if let Some((prefix, suffix)) = value.rsplit_once(',') {
        let index = suffix.trim().trim_start_matches('-');
        if !index.is_empty() && index.chars().all(|c| c.is_ascii_digit()) {
            return prefix.trim().to_string();
        }
    }
    value.to_string()
}

fn first_path_token(value: &str) -> String {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    let before_comma = value.split(',').next().unwrap_or(value).trim();
    before_comma
        .split_whitespace()
        .next()
        .unwrap_or(before_comma)
        .trim_matches('"')
        .to_string()
}

impl ScanModule for RegistryScanner {
    fn id(&self) -> ModuleId {
        ModuleId::RegistryFix
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        let mut result = ScanResult::empty(self.id());
        result.deep = ctx.deep;
        if !ctx.wants(self.id()) {
            return Ok(result.finish(started.elapsed()));
        }

        let mut findings = Vec::new();
        let pack = self.rules.as_deref().filter(|rules| !rules.is_builtin());
        let total = self.categories.len() as u64;
        for (index, category) in self.categories.iter().enumerate() {
            ctx.report(self.id(), index as u64, total, category.label());
            if let Some(pack) = pack {
                self.scan_pack_category(ctx, *category, pack, &mut findings);
                continue;
            }
            match category {
                RegistryCategory::FileAssociation => {
                    self.scan_file_associations(ctx, &mut findings)
                }
                RegistryCategory::SharedDll => self.scan_shared_dlls(ctx, &mut findings),
                RegistryCategory::StartupEntry => self.scan_startup(ctx, &mut findings),
                RegistryCategory::UninstallEntry => self.scan_uninstall(ctx, &mut findings),
                RegistryCategory::AppPath => self.scan_app_paths(ctx, &mut findings),
                RegistryCategory::ComComponent => self.scan_com(ctx, &mut findings),
                RegistryCategory::InstallerFolder => {
                    self.scan_installer_folders(ctx, &mut findings)
                }
                RegistryCategory::MuiCache => self.scan_mui_cache(ctx, &mut findings),
                RegistryCategory::HelpFile => self.scan_help_files(ctx, &mut findings),
                RegistryCategory::ObsoleteSoftware => {
                    self.scan_obsolete_software(ctx, &mut findings)
                }
            }
        }
        ctx.report(self.id(), total, total, "Registry scan complete");

        let mut seen = HashSet::new();
        for finding in findings {
            let mut item = finding.into_item();
            item.ensure_id();
            if !seen.insert(finding_identity(&item)) {
                continue;
            }
            if ctx.config.is_ignored(&item.id) {
                continue;
            }
            result.push(item);
        }
        Ok(result.finish(started.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let started = Instant::now();
        let mut result = FixResult::new(self.id());
        if ctx.dry_run {
            result.duration_ms = started.elapsed().as_millis() as u64;
            return Ok(result);
        }
        let selected: Vec<&ProblemItem> = items
            .iter()
            .filter(|item| item.module == self.id() && ctx.is_selected(item))
            .collect();
        if selected.is_empty() {
            result.duration_ms = started.elapsed().as_millis() as u64;
            return Ok(result);
        }

        if ctx.backup {
            let keys = crate::backup::keys_for_items(
                &selected
                    .iter()
                    .map(|item| (*item).clone())
                    .collect::<Vec<_>>(),
            )?;
            let keys: Vec<RegistryKey> = keys.into_iter().filter(|key| self.exists(key)).collect();
            if !keys.is_empty() {
                let backup = crate::backup::RegistryBackup::new(self.backend.clone());
                let file = backup
                    .export_keys(&keys, &ctx.backup_dir, "RegistryFix")
                    .map_err(|err| {
                        AscError::Fix(format!("registry backup failed, fix aborted: {err}"))
                    })?;
                result.backup_id = Some(file.id);
            }
        }

        let mut ordered = selected;
        ordered.sort_by_key(|item| action_rank(&item.action));
        for item in ordered {
            match apply_action(self.backend.as_ref(), item) {
                Ok(()) => {
                    result.fixed += 1;
                    result.fixed_items.push(item.id.clone());
                }
                Err(err) => {
                    result.failed += 1;
                    result.errors.push(format!("{}: {err}", item.title));
                }
            }
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }
}

fn action_rank(action: &FixAction) -> u8 {
    match action {
        FixAction::DeleteRegistryValue => 0,
        FixAction::SetRegistryValue { .. } => 1,
        FixAction::DeleteRegistryKey => 2,
        _ => 3,
    }
}

fn apply_action(backend: &dyn RegistryBackend, item: &ProblemItem) -> Result<()> {
    match &item.action {
        // The file-backed simulation has no StartupApproved namespace, so a
        // disable is represented by removing the Run value exactly like the
        // built-in scanner does. Windows can grow a richer implementation
        // without changing the pack format.
        FixAction::DeleteRegistryValue | FixAction::DisableStartupItem => {
            let key = item_key(item)?;
            let name = item
                .metadata
                .get("registry_value")
                .cloned()
                .ok_or_else(|| AscError::Fix("missing registry_value metadata".into()))?;
            match backend.read_value(&key, &name) {
                Ok(Some(_)) => backend.delete_value(&key, &name),
                Ok(None) => Ok(()),
                Err(err) => Err(err),
            }
        }
        FixAction::SetRegistryValue { name, value } => {
            let key = item_key(item)?;
            backend.write_value(&key, name, &RegistryValue::String(value.clone()))
        }
        FixAction::DeleteRegistryKey => {
            let key = item_key(item)?;
            match backend.key_exists(&key) {
                Ok(true) => backend.delete_key(&key, true),
                Ok(false) => Ok(()),
                Err(err) => Err(err),
            }
        }
        FixAction::Noop => Ok(()),
        other => Err(AscError::Unsupported(format!(
            "registry fix does not support {other:?}"
        ))),
    }
}

fn item_key(item: &ProblemItem) -> Result<RegistryKey> {
    let raw = item
        .metadata
        .get("registry_key")
        .cloned()
        .or_else(|| {
            item.path
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned())
        })
        .ok_or_else(|| AscError::InvalidData("problem item has no registry key".into()))?;
    let mut key = RegistryKey::parse(&raw)?;
    if let Some(view) = item
        .metadata
        .get("view")
        .or_else(|| item.metadata.get("registry_view"))
    {
        if let Some(view) = RegistryView::parse(view) {
            key = key.with_view(view);
        }
    }
    Ok(key)
}

fn finding_identity(item: &ProblemItem) -> String {
    format!(
        "{}|{}|{}|{:?}",
        item.metadata
            .get("registry_key")
            .map(|key| key.to_ascii_lowercase())
            .unwrap_or_default(),
        item.metadata
            .get("registry_value")
            .map(|value| value.to_ascii_lowercase())
            .unwrap_or_default(),
        item.metadata.get("view").cloned().unwrap_or_default(),
        item.action
    )
}

struct Finding {
    category: RegistryCategory,
    key: RegistryKey,
    value: Option<String>,
    target: String,
    description: String,
    action: FixAction,
    subject: String,
    title_override: Option<&'static str>,
    risk: Option<Risk>,
    rule_id: Option<String>,
    requires: Vec<String>,
}

impl Finding {
    fn new(
        category: RegistryCategory,
        key: RegistryKey,
        value: Option<String>,
        target: impl Into<String>,
        description: impl Into<String>,
        action: FixAction,
    ) -> Self {
        let subject = key.name().to_string();
        Self {
            category,
            key,
            value,
            target: target.into(),
            description: description.into(),
            action,
            subject,
            title_override: None,
            risk: None,
            rule_id: None,
            requires: Vec::new(),
        }
    }

    fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    fn risk(mut self, risk: Option<Risk>) -> Self {
        self.risk = risk;
        self
    }

    fn rule(mut self, rule: impl Into<String>) -> Self {
        self.rule_id = Some(rule.into());
        self
    }

    fn requires(mut self, requires: Vec<String>) -> Self {
        self.requires = requires;
        self
    }

    fn title_override(mut self, title: &'static str) -> Self {
        self.title_override = Some(title);
        self
    }

    fn title(&self) -> String {
        if let Some(title) = self.title_override {
            return format!("{title}: {}", self.subject);
        }
        match self.category {
            RegistryCategory::FileAssociation => {
                format!("Invalid file association: {}", self.subject)
            }
            RegistryCategory::SharedDll => {
                format!("Missing shared DLL: {}", self.subject)
            }
            RegistryCategory::StartupEntry => {
                format!("Invalid startup entry: {}", self.subject)
            }
            RegistryCategory::UninstallEntry => {
                format!("Invalid uninstall entry: {}", self.subject)
            }
            RegistryCategory::AppPath => format!("Invalid App Path: {}", self.subject),
            RegistryCategory::ComComponent => {
                format!("Orphaned COM component: {}", self.subject)
            }
            RegistryCategory::InstallerFolder => {
                format!("Invalid installer folder: {}", self.subject)
            }
            RegistryCategory::MuiCache => {
                format!("Stale MUI cache entry: {}", self.subject)
            }
            RegistryCategory::HelpFile => format!("Missing help file: {}", self.subject),
            RegistryCategory::ObsoleteSoftware => {
                format!("Obsolete software key: {}", self.subject)
            }
        }
    }

    fn into_item(self) -> ProblemItem {
        let title = self.title();
        let full_path = self.key.full_path();
        let rule_id = self.rule_id;
        let mut item = ProblemItem::new(ModuleId::RegistryFix, title)
            .with_description(self.description)
            .with_path(PathBuf::from(&full_path))
            .with_risk(self.risk.unwrap_or_else(|| self.category.risk()))
            .with_action(self.action.clone())
            .with_meta("category", self.category.key())
            .with_meta("registry_key", full_path)
            .with_meta("registry_value", self.value.unwrap_or_default())
            .with_meta("view", self.key.view.key())
            .with_meta("hive", self.key.hive.key())
            .with_meta("target", self.target);
        if let Some(rule_id) = rule_id {
            item.metadata.insert("rule".to_string(), rule_id);
        }
        if !self.requires.is_empty() {
            item.metadata
                .insert("requires".to_string(), self.requires.join(","));
        }
        item.fixable = true;
        item
    }
}

fn file_label(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| path.to_string())
}

fn software_label(path: &str) -> String {
    let parts: Vec<&str> = path.split('\\').filter(|part| !part.is_empty()).collect();
    match parts.len() {
        0 => path.to_string(),
        1 => parts[0].to_string(),
        _ => format!("{}\\{}", parts[parts.len() - 2], parts[parts.len() - 1]),
    }
}

fn is_system_vendor(vendor: &str) -> bool {
    matches!(
        vendor.to_ascii_lowercase().as_str(),
        "microsoft"
            | "classes"
            | "clients"
            | "policies"
            | "registeredapplications"
            | "windows"
            | "windows nt"
            | "intel"
            | "installshield"
            | "common files"
            | "wow6432node"
    )
}

fn is_software_container(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "components"
            | "setup"
            | "installer"
            | "updates"
            | "update"
            | "uninstall"
            | "packages"
            | "features"
            | "install"
    )
}

fn mui_executable(name: &str) -> Option<&str> {
    let lower = name.to_ascii_lowercase();
    for extension in [".exe", ".dll", ".msc", ".cpl", ".scr", ".com"] {
        if let Some(index) = lower.find(extension) {
            let end = index + extension.len();
            let remainder = &name[end..];
            if remainder.is_empty() || remainder.starts_with('.') {
                return Some(&name[..end]);
            }
        }
    }
    None
}

/// Expand the environment variables commonly found in registry paths.
pub fn expand_registry_path(paths: &AppPaths, input: &str) -> String {
    let local_app_data = paths
        .local_low_dir
        .ancestors()
        .nth(3)
        .map(|appdata| appdata.join("Local"))
        .unwrap_or_else(|| paths.user_profile.join("AppData").join("Local"));
    let roaming = paths
        .data_dir
        .parent()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|| {
            paths
                .user_profile
                .join("AppData")
                .join("Roaming")
                .to_string_lossy()
                .into_owned()
        });
    let mut replacements: Vec<(&str, String)> = vec![
        (
            "%ProgramFiles(x86)%",
            paths.program_files_x86.to_string_lossy().into_owned(),
        ),
        (
            "%ProgramFiles%",
            paths.program_files.to_string_lossy().into_owned(),
        ),
        (
            "%ProgramW6432%",
            paths.program_files.to_string_lossy().into_owned(),
        ),
        (
            "%SystemRoot%",
            paths.windows_dir.to_string_lossy().into_owned(),
        ),
        ("%WINDIR%", paths.windows_dir.to_string_lossy().into_owned()),
        (
            "%ALLUSERSPROFILE%",
            paths.common_app_data.to_string_lossy().into_owned(),
        ),
        (
            "%ProgramData%",
            paths.common_app_data.to_string_lossy().into_owned(),
        ),
        (
            "%USERPROFILE%",
            paths.user_profile.to_string_lossy().into_owned(),
        ),
        ("%APPDATA%", roaming),
        (
            "%LOCALAPPDATA%",
            local_app_data.to_string_lossy().into_owned(),
        ),
        ("%TEMP%", paths.temp_dir.to_string_lossy().into_owned()),
        ("%TMP%", paths.temp_dir.to_string_lossy().into_owned()),
        ("%DATAPATH%", paths.data_dir.to_string_lossy().into_owned()),
    ];
    replacements.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    let mut output = input.to_string();
    for (needle, value) in replacements {
        output = replace_ascii_case_insensitive(&output, needle, &value);
    }
    paths.expand(&output).to_string_lossy().into_owned()
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, value: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let mut output = haystack.to_string();
    let mut search_from = 0usize;
    loop {
        let Some(relative) = find_ascii_case_insensitive(&output[search_from..], needle) else {
            break;
        };
        let start = search_from + relative;
        let end = start + needle.len();
        output.replace_range(start..end, value);
        search_from = start + value.len();
        if search_from >= output.len() {
            break;
        }
    }
    output
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_common_registry_variables() {
        let paths = AppPaths::discover();
        let expanded = expand_registry_path(&paths, r"%ProgramFiles%\App\app.exe");
        assert!(expanded.ends_with(r"App\app.exe"));
        assert!(!expanded.contains('%'));
    }

    #[test]
    fn display_icon_paths_keep_spaces_and_drop_the_index() {
        assert_eq!(
            icon_path(r"C:\Program Files\VideoLAN\VLC\vlc.exe"),
            r"C:\Program Files\VideoLAN\VLC\vlc.exe"
        );
        assert_eq!(
            icon_path(r"C:\Program Files\App\app.exe,0"),
            r"C:\Program Files\App\app.exe"
        );
        assert_eq!(
            icon_path(r#""C:\Program Files\App\app.exe",0"#),
            r"C:\Program Files\App\app.exe"
        );
        assert_eq!(
            icon_path(r"C:\Windows\System32\shell32.dll,-1"),
            r"C:\Windows\System32\shell32.dll"
        );
    }

    #[test]
    fn mui_names_are_trimmed_to_the_executable() {
        assert_eq!(
            mui_executable(r"C:\Tools\app.exe.FriendlyAppName"),
            Some(r"C:\Tools\app.exe")
        );
        assert_eq!(
            mui_executable(r"C:\Tools\app.dll.ApplicationCompany"),
            Some(r"C:\Tools\app.dll")
        );
        assert_eq!(mui_executable("plain text"), None);
    }
}
