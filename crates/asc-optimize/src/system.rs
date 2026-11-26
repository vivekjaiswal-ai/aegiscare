//! System Optimization module (`wmSystemOptimization`).
//!
//! Inspects the safe, reversible system tweaks that the original surfaces:
//!
//! * active power plan (High performance);
//! * visual effects (best performance);
//! * Explorer startup delay;
//! * Prefetcher / Superfetch;
//! * page-file configuration (advisory: never modified automatically).
//!
//! Registry changes are written through [`SettingsStore`] with a `.reg` backup
//! of every old value. The power plan is applied with `powercfg.exe` only when
//! system commands are explicitly allowed; on non-Windows builds the change is
//! simulated in an in-memory store.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use asc_core::model::{FixAction, ScanModule};
use asc_core::{
    FixContext, FixResult, ModuleId, ProblemItem, Result, Risk, ScanContext, ScanResult,
};

use crate::action_log::{ActionLog, ActionRecord};
use crate::command::{run_with_timeout, CommandSpec};
use crate::settings::{
    backup_path as make_backup_path, platform_store, write_reg_backup, BackupEntry, InMemoryStore,
    RegistryHive, SettingKey, SettingValue, SettingsStore,
};
use crate::OptimizeOptions;

pub const HIGH_PERFORMANCE_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
pub const BALANCED_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
pub const POWER_SAVER_GUID: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";

const POWER_SCHEMES: &str = r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes";
const VISUAL_EFFECTS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects";
const EXPLORER_SERIALIZE: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize";
const MEMORY_MANAGEMENT: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
const PREFETCH_PARAMETERS: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TweakRule {
    IfOneOf(&'static [&'static str]),
    Above(u32),
    IfEmpty,
}

/// How a tweak is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TweakFixKind {
    /// Write the value through the settings store.
    Registry,
    /// Activate a power scheme with `powercfg.exe`.
    PowerPlan,
    /// Report only; never changed automatically.
    Advisory,
}

/// One inspected system setting.
#[derive(Debug, Clone)]
pub struct SystemTweakSpec {
    pub name: &'static str,
    pub key: SettingKey,
    pub recommended: SettingValue,
    pub description: &'static str,
    pub safe_to_fix: bool,
    pub risk: Risk,
    pub fix_kind: TweakFixKind,
    rule: TweakRule,
}

impl SystemTweakSpec {
    pub fn recommendation(&self, current: Option<&SettingValue>) -> Option<SettingValue> {
        let needed = match self.rule {
            TweakRule::IfOneOf(values) => current
                .map(|value| {
                    let normalized = value.normalized();
                    values.iter().any(|candidate| normalized == *candidate)
                })
                .unwrap_or(false),
            TweakRule::Above(limit) => current
                .and_then(SettingValue::as_u32)
                .map(|value| value > limit)
                .unwrap_or(false),
            TweakRule::IfEmpty => current
                .map(|value| value.as_str().trim_matches('\0').trim().is_empty())
                .unwrap_or(true),
        };
        needed.then(|| self.recommended.clone())
    }
}

fn hklm(path: &str, name: &str) -> SettingKey {
    SettingKey::new(RegistryHive::Hklm, path, name)
}

fn hkcu(path: &str, name: &str) -> SettingKey {
    SettingKey::new(RegistryHive::Hkcu, path, name)
}

/// The complete list of tweaks inspected by the module.
pub fn system_tweaks() -> Vec<SystemTweakSpec> {
    vec![
        SystemTweakSpec {
            name: "PowerPlan",
            key: hklm(POWER_SCHEMES, "ActivePowerScheme"),
            recommended: SettingValue::string(HIGH_PERFORMANCE_GUID),
            description: "Use the High performance power plan to avoid CPU frequency scaling \
                          during foreground work.",
            safe_to_fix: true,
            risk: Risk::Low,
            fix_kind: TweakFixKind::PowerPlan,
            rule: TweakRule::IfOneOf(&[BALANCED_GUID, POWER_SAVER_GUID]),
        },
        SystemTweakSpec {
            name: "VisualFXSetting",
            key: hkcu(VISUAL_EFFECTS, "VisualFXSetting"),
            recommended: SettingValue::dword(2),
            description: "Adjust visual effects for best performance (2 = best performance).",
            safe_to_fix: true,
            risk: Risk::Low,
            fix_kind: TweakFixKind::Registry,
            rule: TweakRule::IfOneOf(&["0", "1", "3"]),
        },
        SystemTweakSpec {
            name: "StartupDelayInMSec",
            key: hkcu(EXPLORER_SERIALIZE, "StartupDelayInMSec"),
            recommended: SettingValue::dword(0),
            description: "Remove the artificial Explorer startup delay so the desktop appears \
                          sooner after sign-in.",
            safe_to_fix: true,
            risk: Risk::Low,
            fix_kind: TweakFixKind::Registry,
            rule: TweakRule::Above(0),
        },
        SystemTweakSpec {
            name: "EnablePrefetcher",
            key: hklm(PREFETCH_PARAMETERS, "EnablePrefetcher"),
            recommended: SettingValue::dword(3),
            description: "Re-enable application launch and boot prefetching (Windows default 3).",
            safe_to_fix: true,
            risk: Risk::Low,
            fix_kind: TweakFixKind::Registry,
            rule: TweakRule::IfOneOf(&["0"]),
        },
        SystemTweakSpec {
            name: "EnableSuperfetch",
            key: hklm(PREFETCH_PARAMETERS, "EnableSuperfetch"),
            recommended: SettingValue::dword(3),
            description: "Re-enable Superfetch/SysMain caching (Windows default 3).",
            safe_to_fix: true,
            risk: Risk::Low,
            fix_kind: TweakFixKind::Registry,
            rule: TweakRule::IfOneOf(&["0"]),
        },
        SystemTweakSpec {
            name: "PagingFiles",
            key: hklm(MEMORY_MANAGEMENT, "PagingFiles"),
            recommended: SettingValue::multi_string(["?:\\pagefile.sys"]),
            description: "No page file is configured. Windows may be unable to create crash \
                          dumps or handle memory pressure. This is advisory and is never changed \
                          automatically because it requires a reboot and can affect stability.",
            safe_to_fix: false,
            risk: Risk::Medium,
            fix_kind: TweakFixKind::Advisory,
            rule: TweakRule::IfEmpty,
        },
    ]
}

/// A system tweak that differs from its recommendation.
#[derive(Debug, Clone)]
pub struct SystemFinding {
    pub spec: SystemTweakSpec,
    pub current: Option<SettingValue>,
    pub recommended: SettingValue,
}

impl SystemFinding {
    pub fn current_display(&self) -> String {
        self.current
            .as_ref()
            .map(SettingValue::display)
            .unwrap_or_else(|| "(not set)".into())
    }

    pub fn to_problem(&self) -> ProblemItem {
        let mut item = ProblemItem::new(
            ModuleId::SystemOptimization,
            format!("System setting {} is not optimized", self.spec.name),
        )
        .with_risk(self.spec.risk)
        .with_description(format!(
            "{} Current: {}; recommended: {}.",
            self.spec.description,
            self.current_display(),
            self.recommended.display()
        ))
        .with_action(if self.spec.safe_to_fix {
            FixAction::SetRegistryValue {
                name: self.spec.key.name.clone(),
                value: self.recommended.data.clone(),
            }
        } else {
            FixAction::Noop
        })
        .with_meta("tweak", self.spec.name)
        .with_meta("hive", self.spec.key.hive.short())
        .with_meta("registry_path", self.spec.key.path.clone())
        .with_meta("value_name", self.spec.key.name.clone())
        .with_meta(
            "current",
            self.current
                .as_ref()
                .map(SettingValue::normalized)
                .unwrap_or_default(),
        )
        .with_meta("recommended", self.recommended.normalized())
        .with_meta("safe", self.spec.safe_to_fix.to_string())
        .with_meta(
            "fix_kind",
            match self.spec.fix_kind {
                TweakFixKind::Registry => "registry",
                TweakFixKind::PowerPlan => "power_plan",
                TweakFixKind::Advisory => "advisory",
            },
        );
        if !self.spec.safe_to_fix {
            item.fixable = false;
        }
        item
    }
}

/// Read every system tweak and return the ones that need attention.
pub fn recommendations(store: &dyn SettingsStore) -> Result<Vec<SystemFinding>> {
    let mut findings = Vec::new();
    for spec in system_tweaks() {
        let current = store.read(&spec.key)?;
        if let Some(recommended) = spec.recommendation(current.as_ref()) {
            findings.push(SystemFinding {
                spec,
                current,
                recommended,
            });
        }
    }
    Ok(findings)
}

/// Apply-pass options, independent of `FixContext` for tests.
#[derive(Debug, Clone, Copy)]
pub struct SystemApplySettings<'a> {
    pub dry_run: bool,
    pub backup: bool,
    pub backup_dir: Option<&'a Path>,
    pub allow_system_commands: bool,
    pub timeout: Duration,
    pub simulate: bool,
}

impl<'a> SystemApplySettings<'a> {
    pub fn from_fix_context(ctx: &'a FixContext, options: &OptimizeOptions) -> Self {
        Self {
            dry_run: ctx.dry_run,
            backup: ctx.backup,
            backup_dir: Some(ctx.backup_dir.as_path()),
            allow_system_commands: options.allow_system_commands,
            timeout: options.command_timeout,
            simulate: options.is_simulated(&ctx.paths),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SystemApplyReport {
    pub result: FixResult,
    pub log: ActionLog,
    pub backup_path: Option<PathBuf>,
}

/// Apply findings after re-reading the store and recomputing each target.
pub fn apply_system_findings(
    store: &dyn SettingsStore,
    findings: &[SystemFinding],
    settings: SystemApplySettings<'_>,
) -> Result<SystemApplyReport> {
    let started = Instant::now();
    let mut result = FixResult::new(ModuleId::SystemOptimization);
    let mut log = ActionLog::new();

    let mut changes: Vec<(SystemFinding, SettingValue, Option<SettingValue>)> = Vec::new();
    for finding in findings {
        if !finding.spec.safe_to_fix || finding.spec.fix_kind == TweakFixKind::Advisory {
            continue;
        }
        let current = store.read(&finding.spec.key)?;
        let Some(recommended) = finding.spec.recommendation(current.as_ref()) else {
            continue;
        };
        changes.push((
            SystemFinding {
                spec: finding.spec.clone(),
                current: current.clone(),
                recommended: recommended.clone(),
            },
            recommended,
            current,
        ));
    }

    if settings.dry_run {
        for (finding, recommended, current) in &changes {
            log.record(
                ActionRecord::new(
                    ModuleId::SystemOptimization,
                    if finding.spec.fix_kind == TweakFixKind::PowerPlan {
                        "power.set"
                    } else {
                        "registry.set"
                    },
                    finding.spec.name,
                    false,
                    true,
                )
                .with_values(
                    current.as_ref().map(SettingValue::normalized),
                    Some(recommended.normalized()),
                ),
            );
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        return Ok(SystemApplyReport {
            result,
            log,
            backup_path: None,
        });
    }

    let mut backup_path = None;
    if settings.backup && !changes.is_empty() {
        let dir = settings.backup_dir.ok_or_else(|| {
            asc_core::AscError::Config("backup requested but no backup directory is set".into())
        })?;
        let path = make_backup_path(dir, "system-optimization", "reg");
        let entries: Vec<BackupEntry> = changes
            .iter()
            .map(|(finding, _, current)| {
                BackupEntry::new(finding.spec.key.clone(), current.clone())
            })
            .collect();
        write_reg_backup(&path, &entries)?;
        backup_path = Some(path);
    }

    for (finding, recommended, current) in changes {
        let action = match finding.spec.fix_kind {
            TweakFixKind::PowerPlan => "power.set",
            _ => "registry.set",
        };

        if finding.spec.fix_kind == TweakFixKind::PowerPlan {
            let guid = recommended.normalized();
            let command = power_plan_command(&guid);
            match &command {
                None => {
                    result.failed += 1;
                    result
                        .errors
                        .push(format!("invalid power plan GUID: {guid}"));
                    log.record(
                        ActionRecord::new(
                            ModuleId::SystemOptimization,
                            action,
                            finding.spec.name,
                            false,
                            false,
                        )
                        .with_error("invalid power plan GUID"),
                    );
                }
                Some(_) if !settings.allow_system_commands || settings.simulate => {
                    // Safe registry fallback: powercfg is only an activator for
                    // the same ActivePowerScheme value. The registry write is
                    // backed up and reversible; the change takes effect when
                    // the power service reloads the scheme (or after reboot).
                    match store.write(&finding.spec.key, &recommended) {
                        Ok(actual_old) => {
                            result.fixed += 1;
                            result.fixed_items.push(finding.spec.key.id());
                            let old = actual_old.or(current);
                            log.record(
                                ActionRecord::new(
                                    ModuleId::SystemOptimization,
                                    action,
                                    finding.spec.name,
                                    true,
                                    false,
                                )
                                .with_values(
                                    old.as_ref().map(SettingValue::normalized),
                                    Some(recommended.normalized()),
                                )
                                .with_simulated(settings.simulate),
                            );
                        }
                        Err(error) => {
                            result.failed += 1;
                            result
                                .errors
                                .push(format!("{}: {error}", finding.spec.key.display()));
                            log.record(
                                ActionRecord::new(
                                    ModuleId::SystemOptimization,
                                    action,
                                    finding.spec.name,
                                    false,
                                    false,
                                )
                                .with_error(error.to_string()),
                            );
                        }
                    }
                }
                Some(command) => match run_with_timeout(command, settings.timeout) {
                    Ok(outcome) if outcome.success => {
                        result.fixed += 1;
                        result.fixed_items.push(finding.spec.key.id());
                        log.record(
                            ActionRecord::new(
                                ModuleId::SystemOptimization,
                                action,
                                finding.spec.name,
                                true,
                                false,
                            )
                            .with_values(
                                current.as_ref().map(SettingValue::normalized),
                                Some(recommended.normalized()),
                            ),
                        );
                    }
                    Ok(outcome) => {
                        result.failed += 1;
                        result.errors.push(format!(
                            "{} exited with {:?}: {}",
                            command.display(),
                            outcome.code,
                            outcome.stderr.trim()
                        ));
                        log.record(
                            ActionRecord::new(
                                ModuleId::SystemOptimization,
                                action,
                                finding.spec.name,
                                false,
                                false,
                            )
                            .with_error("powercfg failed"),
                        );
                    }
                    Err(error) => {
                        result.failed += 1;
                        result.errors.push(error.to_string());
                        log.record(
                            ActionRecord::new(
                                ModuleId::SystemOptimization,
                                action,
                                finding.spec.name,
                                false,
                                false,
                            )
                            .with_error(error.to_string()),
                        );
                    }
                },
            }
            continue;
        }

        match store.write(&finding.spec.key, &recommended) {
            Ok(actual_old) => {
                result.fixed += 1;
                result.fixed_items.push(finding.spec.key.id());
                let old = actual_old.or(current);
                log.record(
                    ActionRecord::new(
                        ModuleId::SystemOptimization,
                        action,
                        finding.spec.name,
                        true,
                        false,
                    )
                    .with_values(
                        old.as_ref().map(SettingValue::normalized),
                        Some(recommended.normalized()),
                    )
                    .with_simulated(settings.simulate),
                );
            }
            Err(error) => {
                result.failed += 1;
                result
                    .errors
                    .push(format!("{}: {error}", finding.spec.key.display()));
                log.record(
                    ActionRecord::new(
                        ModuleId::SystemOptimization,
                        action,
                        finding.spec.name,
                        false,
                        false,
                    )
                    .with_error(error.to_string()),
                );
            }
        }
    }

    if let (Some(path), Some(dir)) = (backup_path.as_ref(), settings.backup_dir) {
        if settings.backup {
            result.backup_id = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            let _ = log.save(dir, "system-optimization");
        }
    }

    result.duration_ms = started.elapsed().as_millis() as u64;
    Ok(SystemApplyReport {
        result,
        log,
        backup_path,
    })
}

/// Build `powercfg.exe /setactive <guid>` when the GUID is well-formed.
pub fn power_plan_command(guid: &str) -> Option<CommandSpec> {
    if !is_guid(guid) {
        return None;
    }
    Some(CommandSpec::new("powercfg.exe").arg("/setactive").arg(guid))
}

fn is_guid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Simulation seed matching a typical Windows install that would benefit from
/// optimization. Only used on non-Windows builds.
pub fn simulation_seed() -> Vec<(SettingKey, SettingValue)> {
    vec![
        (
            hklm(POWER_SCHEMES, "ActivePowerScheme"),
            SettingValue::string(BALANCED_GUID),
        ),
        (
            hkcu(VISUAL_EFFECTS, "VisualFXSetting"),
            SettingValue::dword(3),
        ),
        (
            hkcu(EXPLORER_SERIALIZE, "StartupDelayInMSec"),
            SettingValue::dword(400),
        ),
        (
            hklm(PREFETCH_PARAMETERS, "EnablePrefetcher"),
            SettingValue::dword(0),
        ),
        (
            hklm(PREFETCH_PARAMETERS, "EnableSuperfetch"),
            SettingValue::dword(0),
        ),
    ]
}

#[cfg(not(windows))]
struct UnsupportedPlatformStore {
    inner: Arc<dyn SettingsStore>,
}

#[cfg(not(windows))]
impl SettingsStore for UnsupportedPlatformStore {
    fn read(&self, key: &SettingKey) -> Result<Option<SettingValue>> {
        self.inner.read(key)
    }

    fn write(&self, _key: &SettingKey, _value: &SettingValue) -> Result<Option<SettingValue>> {
        Err(asc_core::AscError::Unsupported(format!(
            "Windows registry system optimization is unsupported on {}",
            std::env::consts::OS
        )))
    }

    fn delete(&self, _key: &SettingKey) -> Result<Option<SettingValue>> {
        Err(asc_core::AscError::Unsupported(format!(
            "Windows registry system optimization is unsupported on {}",
            std::env::consts::OS
        )))
    }
}

/// Scanner/fixer for `ModuleId::SystemOptimization`.
#[derive(Clone)]
pub struct SystemOptimizer {
    store: Arc<dyn SettingsStore>,
    options: OptimizeOptions,
    /// True when the store came from `platform_store`; caller-provided stores
    /// are always used verbatim.
    native_store: bool,
}

impl std::fmt::Debug for SystemOptimizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemOptimizer")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl Default for SystemOptimizer {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemOptimizer {
    pub fn new() -> Self {
        Self {
            store: platform_store(&simulation_seed()),
            options: OptimizeOptions::default(),
            native_store: true,
        }
    }

    pub fn with_store(store: Arc<dyn SettingsStore>) -> Self {
        Self {
            store,
            options: OptimizeOptions::default(),
            native_store: false,
        }
    }

    pub fn with_options(mut self, options: OptimizeOptions) -> Self {
        self.options = options;
        self
    }

    pub fn store(&self) -> &Arc<dyn SettingsStore> {
        &self.store
    }

    pub fn recommendations(&self) -> Result<Vec<SystemFinding>> {
        recommendations(self.store.as_ref())
    }

    fn store_for_apply(
        &self,
        findings: &[SystemFinding],
        simulate: bool,
    ) -> Arc<dyn SettingsStore> {
        #[cfg(not(windows))]
        {
            let _ = findings;
            if self.native_store && !simulate {
                return Arc::new(UnsupportedPlatformStore {
                    inner: self.store.clone(),
                });
            }
        }
        #[cfg(windows)]
        {
            if self.native_store && simulate {
                let entries = findings.iter().filter_map(|finding| {
                    finding
                        .current
                        .clone()
                        .map(|value| (finding.spec.key.clone(), value))
                });
                return Arc::new(InMemoryStore::from_entries(entries));
            }
        }
        self.store.clone()
    }

    pub fn apply(&self, findings: &[SystemFinding], ctx: &FixContext) -> Result<SystemApplyReport> {
        let settings = SystemApplySettings::from_fix_context(ctx, &self.options);
        let store = self.store_for_apply(findings, settings.simulate);
        apply_system_findings(store.as_ref(), findings, settings)
    }
}

impl ScanModule for SystemOptimizer {
    fn id(&self) -> ModuleId {
        ModuleId::SystemOptimization
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        ctx.report(
            ModuleId::SystemOptimization,
            0,
            1,
            "Reading system optimization settings",
        );
        let mut result = ScanResult::empty(ModuleId::SystemOptimization);
        result.deep = ctx.deep;
        for finding in self.recommendations()? {
            result.push(finding.to_problem());
        }
        result = result.finish(started.elapsed());
        ctx.report(
            ModuleId::SystemOptimization,
            1,
            1,
            "System Optimization scan finished",
        );
        Ok(result)
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        let selected: std::collections::BTreeSet<String> = items
            .iter()
            .filter(|item| ctx.is_selected(item))
            .filter(|item| item.module == ModuleId::SystemOptimization)
            .filter_map(|item| item.metadata.get("tweak").cloned())
            .collect();
        if selected.is_empty() {
            return Ok(FixResult::new(ModuleId::SystemOptimization));
        }
        let findings: Vec<SystemFinding> = self
            .recommendations()?
            .into_iter()
            .filter(|finding| selected.contains(finding.spec.name))
            .collect();
        Ok(self.apply(&findings, ctx)?.result)
    }
}

/// A simulation store seeded with Windows-like values, for tests.
pub fn simulated_store() -> Arc<InMemoryStore> {
    Arc::new(InMemoryStore::from_entries(simulation_seed()))
}

/// Write a JSON record of the active power scheme for callers that do not use
/// the `.reg` backup (for example a simulated CLI run).
pub fn power_plan_snapshot(store: &dyn SettingsStore) -> Result<Option<String>> {
    let spec = system_tweaks()
        .into_iter()
        .find(|spec| spec.fix_kind == TweakFixKind::PowerPlan)
        .expect("power plan spec");
    Ok(store.read(&spec.key)?.map(|value| value.normalized()))
}

/// Serializable report used by the GUI history panel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemOptimizationSummary {
    pub fixed: u64,
    pub failed: u64,
    pub backup_id: Option<String>,
}

impl From<&FixResult> for SystemOptimizationSummary {
    fn from(result: &FixResult) -> Self {
        Self {
            fixed: result.fixed,
            failed: result.failed,
            backup_id: result.backup_id.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Cross-platform Linux kernel/power optimization, macOS pmset & TurboProfile
// ---------------------------------------------------------------------------

/// Reversible Turbo Mode preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurboProfile {
    DesktopGaming,
    LowLatency,
    EnterpriseServer,
}

impl TurboProfile {
    pub fn key(self) -> &'static str {
        match self {
            Self::DesktopGaming => "desktop_gaming",
            Self::LowLatency => "low_latency",
            Self::EnterpriseServer => "enterprise_server",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DesktopGaming => "Desktop Gaming",
            Self::LowLatency => "Low Latency",
            Self::EnterpriseServer => "Enterprise Server",
        }
    }
}

/// One Linux kernel or power parameter managed by [`linux_kernel_profile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxKernelSetting {
    pub name: String,
    pub sysctl_key: String,
    /// Absolute path below `/` (e.g. `/proc/sys/vm/swappiness`).
    pub fs_path: String,
    pub recommended: String,
    pub advisory_only: bool,
    pub description: String,
}

/// Curated Linux kernel/power optimization settings for a [`TurboProfile`].
pub fn linux_kernel_profile(profile: TurboProfile) -> Vec<LinuxKernelSetting> {
    let (swappiness, vfs_pressure, watches, governor) = match profile {
        TurboProfile::DesktopGaming => ("10", "50", "524288", "performance"),
        TurboProfile::LowLatency => ("1", "50", "524288", "performance"),
        TurboProfile::EnterpriseServer => ("1", "50", "1048576", "schedutil"),
    };
    vec![
        LinuxKernelSetting {
            name: "vm_swappiness".into(),
            sysctl_key: "vm.swappiness".into(),
            fs_path: "/proc/sys/vm/swappiness".into(),
            recommended: swappiness.into(),
            advisory_only: false,
            description: "Reduce aggressive swapping to keep active memory resident.".into(),
        },
        LinuxKernelSetting {
            name: "vfs_cache_pressure".into(),
            sysctl_key: "vm.vfs_cache_pressure".into(),
            fs_path: "/proc/sys/vm/vfs_cache_pressure".into(),
            recommended: vfs_pressure.into(),
            advisory_only: false,
            description:
                "Prefer retaining directory/inode caches for faster file metadata lookups.".into(),
        },
        LinuxKernelSetting {
            name: "inotify_max_user_watches".into(),
            sysctl_key: "fs.inotify.max_user_watches".into(),
            fs_path: "/proc/sys/fs/inotify/max_user_watches".into(),
            recommended: watches.into(),
            advisory_only: false,
            description: "Increase inotify watch capacity for IDEs, build tools and file monitors."
                .into(),
        },
        LinuxKernelSetting {
            name: "cpu_scaling_governor".into(),
            sysctl_key: "cpufreq.scaling_governor".into(),
            fs_path: "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor".into(),
            recommended: governor.into(),
            advisory_only: false,
            description: "Set CPU frequency scaling governor for the active workload profile."
                .into(),
        },
        LinuxKernelSetting {
            name: "nvme_io_scheduler".into(),
            sysctl_key: "block.nvme.scheduler".into(),
            fs_path: "/sys/block/nvme0n1/queue/scheduler".into(),
            recommended: "none".into(),
            advisory_only: true,
            description:
                "NVMe devices perform best with the `none` (noop) multiqueue scheduler (advisory)."
                    .into(),
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxKernelBackupEntry {
    pub name: String,
    pub fs_path: String,
    pub old_value: String,
    pub new_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxKernelBackupManifest {
    pub version: u32,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub profile: String,
    pub entries: Vec<LinuxKernelBackupEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxProfileApplyReport {
    pub profile: TurboProfile,
    pub dry_run: bool,
    pub applied: u64,
    pub failed: u64,
    pub backup_path: Option<PathBuf>,
    pub errors: Vec<String>,
}

fn resolve_kernel_path(fs_path: &str, root_prefix: Option<&Path>) -> PathBuf {
    match root_prefix {
        Some(prefix) => prefix.join(fs_path.trim_start_matches('/')),
        None => PathBuf::from(fs_path),
    }
}

/// Apply Linux kernel/power settings for `profile` with atomic JSON backup.
/// `root_prefix` redirects `/proc` and `/sys` into a tempdir for hermetic tests.
pub fn apply_linux_kernel_profile(
    profile: TurboProfile,
    backup_dir: &Path,
    root_prefix: Option<&Path>,
    dry_run: bool,
) -> Result<LinuxProfileApplyReport> {
    let settings = linux_kernel_profile(profile);
    let mut candidates = Vec::new();
    for setting in settings {
        if setting.advisory_only {
            continue;
        }
        let target = resolve_kernel_path(&setting.fs_path, root_prefix);
        let Ok(current) = std::fs::read_to_string(&target) else {
            continue;
        };
        let current = current.trim().to_string();
        if current != setting.recommended {
            candidates.push((setting, target, current));
        }
    }

    if dry_run || candidates.is_empty() {
        return Ok(LinuxProfileApplyReport {
            profile,
            dry_run,
            applied: 0,
            failed: 0,
            backup_path: None,
            errors: Vec::new(),
        });
    }

    std::fs::create_dir_all(backup_dir).map_err(|e| asc_core::AscError::io(backup_dir, e))?;
    let backup_path = make_backup_path(backup_dir, "linux-kernel", "json");
    let manifest = LinuxKernelBackupManifest {
        version: 1,
        created_at: chrono::Utc::now(),
        profile: profile.key().to_string(),
        entries: candidates
            .iter()
            .map(|(setting, _, old)| LinuxKernelBackupEntry {
                name: setting.name.clone(),
                fs_path: setting.fs_path.clone(),
                old_value: old.clone(),
                new_value: setting.recommended.clone(),
            })
            .collect(),
    };
    let tmp = backup_path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| asc_core::AscError::InvalidData(format!("kernel backup serialize: {e}")))?;
    std::fs::write(&tmp, json).map_err(|e| asc_core::AscError::io(&tmp, e))?;
    std::fs::rename(&tmp, &backup_path).map_err(|e| asc_core::AscError::io(&backup_path, e))?;

    let mut applied = 0u64;
    let mut failed = 0u64;
    let mut errors = Vec::new();
    for (setting, target, _old) in candidates {
        match std::fs::write(&target, format!("{}\n", setting.recommended)) {
            Ok(()) => applied += 1,
            Err(error) => {
                failed += 1;
                errors.push(format!("{}: {error}", target.display()));
            }
        }
    }
    Ok(LinuxProfileApplyReport {
        profile,
        dry_run: false,
        applied,
        failed,
        backup_path: Some(backup_path),
        errors,
    })
}

/// Restore Linux kernel/power values recorded in a [`LinuxKernelBackupManifest`].
pub fn rollback_linux_kernel_backup(
    manifest_path: &Path,
    root_prefix: Option<&Path>,
    dry_run: bool,
) -> Result<u64> {
    let raw = std::fs::read_to_string(manifest_path)
        .map_err(|e| asc_core::AscError::io(manifest_path, e))?;
    let manifest: LinuxKernelBackupManifest = serde_json::from_str(&raw)
        .map_err(|e| asc_core::AscError::InvalidData(format!("kernel backup json: {e}")))?;
    let mut restored = 0u64;
    for entry in &manifest.entries {
        if dry_run {
            restored += 1;
            continue;
        }
        let target = resolve_kernel_path(&entry.fs_path, root_prefix);
        std::fs::write(&target, format!("{}\n", entry.old_value))
            .map_err(|e| asc_core::AscError::io(&target, e))?;
        restored += 1;
    }
    Ok(restored)
}

/// Parse `pmset -g custom` / `pmset -g` key-value lines on macOS (read-only).
pub fn parse_pmset_output(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.ends_with(':') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(key), Some(val)) = (parts.next(), parts.next()) else {
            continue;
        };
        out.push((key.to_string(), val.to_string()));
    }
    out
}

/// Build read-only macOS `pmset` advisory recommendations.
pub fn macos_pmset_advisories(pmset_output: &str) -> Vec<String> {
    let settings = parse_pmset_output(pmset_output);
    let mut notes = Vec::new();
    for (key, value) in &settings {
        if key == "lowpowermode" && value == "1" {
            notes.push(
                "Low Power Mode is enabled (`pmset -g`); disable it on AC power for full performance."
                    .to_string(),
            );
        }
        if key == "powernap" && value == "1" {
            notes.push(
                "Power Nap is active; disabling it (`sudo pmset -a powernap 0`) reduces background wakeups."
                    .to_string(),
            );
        }
    }
    if notes.is_empty() {
        notes.push("Inspect macOS power settings with `pmset -g custom`.".to_string());
    }
    notes
}

/// One reversible step in a [`TurboPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurboActionStep {
    pub category: String,
    pub title: String,
    pub target: String,
    pub desired_value: String,
    pub reversible: bool,
    pub advisory_only: bool,
}

/// Complete reversible Turbo Mode action plan across power, RAM, network and
/// background processes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboPlan {
    pub profile: TurboProfile,
    pub server_safe: bool,
    pub sysctl_profile: crate::internet::SysctlProfile,
    pub steps: Vec<TurboActionStep>,
    pub pause_process_recommendations: Vec<String>,
    pub protected_processes: Vec<String>,
}

/// Build a concrete, reversible [`TurboPlan`] for the requested profile.
pub fn build_turbo_plan(profile: TurboProfile) -> TurboPlan {
    let server_safe = matches!(profile, TurboProfile::EnterpriseServer);
    let sysctl_profile = if server_safe {
        crate::internet::SysctlProfile::EnterpriseServer
    } else {
        crate::internet::SysctlProfile::Desktop
    };

    let mut steps = Vec::new();
    steps.push(TurboActionStep {
        category: "power".into(),
        title: match profile {
            TurboProfile::DesktopGaming => "Activate High Performance power profile".into(),
            TurboProfile::LowLatency => "Activate Low-Latency / Performance CPU governor".into(),
            TurboProfile::EnterpriseServer => "Select balanced-throughput server governor".into(),
        },
        target: if cfg!(windows) {
            "ActivePowerScheme".into()
        } else {
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor".into()
        },
        desired_value: if cfg!(windows) {
            HIGH_PERFORMANCE_GUID.into()
        } else if server_safe {
            "schedutil".into()
        } else {
            "performance".into()
        },
        reversible: true,
        advisory_only: cfg!(target_os = "macos"),
    });

    steps.push(TurboActionStep {
        category: "ram".into(),
        title: if server_safe {
            "Trim only non-server idle working sets (server_safe=true)".into()
        } else {
            "Trim eligible idle desktop application working sets".into()
        },
        target: "wmRamClean".into(),
        desired_value: if server_safe {
            "server_safe".into()
        } else {
            "desktop".into()
        },
        reversible: true,
        advisory_only: cfg!(not(windows)),
    });

    for spec in crate::internet::linux_tcp_profile_settings(sysctl_profile) {
        steps.push(TurboActionStep {
            category: "network".into(),
            title: format!("Tune TCP {}", spec.name),
            target: crate::internet::sysctl_path(spec.name)
                .unwrap_or(spec.name)
                .to_string(),
            desired_value: spec.recommended.data,
            reversible: true,
            advisory_only: cfg!(not(target_os = "linux")),
        });
    }

    for kernel in linux_kernel_profile(profile) {
        steps.push(TurboActionStep {
            category: "kernel".into(),
            title: format!("Set {}", kernel.sysctl_key),
            target: kernel.fs_path,
            desired_value: kernel.recommended,
            reversible: true,
            advisory_only: kernel.advisory_only || cfg!(not(target_os = "linux")),
        });
    }

    let pause_process_recommendations = match profile {
        TurboProfile::DesktopGaming => vec![
            "OneDrive".into(),
            "Dropbox".into(),
            "GoogleUpdate".into(),
            "AdobeUpdateService".into(),
            "SearchIndexer".into(),
        ],
        TurboProfile::LowLatency => vec![
            "OneDrive".into(),
            "Dropbox".into(),
            "SearchIndexer".into(),
            "tracker-miner-fs".into(),
        ],
        TurboProfile::EnterpriseServer => Vec::new(),
    };

    let protected_processes = if server_safe {
        crate::ram::SERVER_PROTECTED_PROCESSES
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        vec![
            "systemd".into(),
            "sshd".into(),
            "lsass.exe".into(),
            "launchd".into(),
        ]
    };

    TurboPlan {
        profile,
        server_safe,
        sysctl_profile,
        steps,
        pause_process_recommendations,
        protected_processes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_settings(dir: &Path, dry_run: bool, backup: bool) -> SystemApplySettings<'_> {
        SystemApplySettings {
            dry_run,
            backup,
            backup_dir: Some(dir),
            allow_system_commands: false,
            timeout: Duration::from_secs(1),
            simulate: true,
        }
    }

    #[test]
    fn finds_power_visual_startup_prefetch_and_pagefile() {
        let store = InMemoryStore::from_entries(simulation_seed());
        let findings = recommendations(&store).unwrap();
        let names: Vec<&str> = findings.iter().map(|f| f.spec.name).collect();
        assert!(names.contains(&"PowerPlan"));
        assert!(names.contains(&"VisualFXSetting"));
        assert!(names.contains(&"StartupDelayInMSec"));
        assert!(names.contains(&"EnablePrefetcher"));
        assert!(names.contains(&"EnableSuperfetch"));
        assert!(names.contains(&"PagingFiles"));
        let pagefile = findings
            .iter()
            .find(|f| f.spec.name == "PagingFiles")
            .unwrap();
        assert!(!pagefile.spec.safe_to_fix);
        assert!(!pagefile.to_problem().fixable);
    }

    #[test]
    fn applies_registry_tweaks_with_backup_and_old_new_log() {
        let store = InMemoryStore::from_entries([
            (
                hkcu(VISUAL_EFFECTS, "VisualFXSetting"),
                SettingValue::dword(3),
            ),
            (
                hkcu(EXPLORER_SERIALIZE, "StartupDelayInMSec"),
                SettingValue::dword(400),
            ),
            (
                hklm(MEMORY_MANAGEMENT, "PagingFiles"),
                SettingValue::multi_string([r"C:\pagefile.sys"]),
            ),
        ]);
        let findings = recommendations(&store).unwrap();
        assert_eq!(findings.len(), 2);
        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_system_findings(&store, &findings, apply_settings(dir.path(), false, true))
                .unwrap();
        assert_eq!(report.result.fixed, 2);
        assert_eq!(report.result.failed, 0);
        assert_eq!(
            store
                .get(&hkcu(VISUAL_EFFECTS, "VisualFXSetting"))
                .map(|v| v.as_u32()),
            Some(Some(2))
        );
        assert_eq!(
            store
                .get(&hkcu(EXPLORER_SERIALIZE, "StartupDelayInMSec"))
                .map(|v| v.as_u32()),
            Some(Some(0))
        );
        assert_eq!(report.log.entries().len(), 2);
        assert!(report
            .log
            .entries()
            .iter()
            .any(|entry| entry.old_value.as_deref() == Some("3")
                && entry.new_value.as_deref() == Some("2")));
        let backup = report.backup_path.expect("backup path");
        let text = std::fs::read_to_string(backup).unwrap();
        assert!(text.contains(r#""VisualFXSetting"=dword:00000003"#));
        assert!(text.contains(r#""StartupDelayInMSec"=dword:00000190"#));
    }

    #[test]
    fn dry_run_never_writes_or_backs_up() {
        let store = InMemoryStore::from_entries(simulation_seed());
        let before = store.snapshot();
        let findings = recommendations(&store).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_system_findings(&store, &findings, apply_settings(dir.path(), true, true))
                .unwrap();
        assert_eq!(report.result.fixed, 0);
        assert_eq!(report.result.failed, 0);
        assert_eq!(store.snapshot(), before);
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
        assert!(report.log.entries().iter().all(|entry| !entry.applied));
        assert!(report.log.entries().iter().all(|entry| entry.dry_run));
    }

    #[test]
    fn pagefile_is_never_changed_by_apply() {
        let store = InMemoryStore::from_entries(simulation_seed());
        let findings = recommendations(&store).unwrap();
        let pagefile = findings
            .iter()
            .find(|f| f.spec.name == "PagingFiles")
            .cloned()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let report = apply_system_findings(
            &store,
            &[pagefile],
            apply_settings(dir.path(), false, false),
        )
        .unwrap();
        assert_eq!(report.result.fixed, 0);
        assert!(store.get(&hklm(MEMORY_MANAGEMENT, "PagingFiles")).is_none());
    }

    #[test]
    fn power_plan_command_is_built_only_for_valid_guid() {
        let command = power_plan_command(HIGH_PERFORMANCE_GUID).unwrap();
        assert_eq!(command.program, "powercfg.exe");
        assert_eq!(
            command.args,
            vec!["/setactive".to_string(), HIGH_PERFORMANCE_GUID.to_string()]
        );
        assert!(power_plan_command("high performance").is_none());
        assert!(power_plan_command("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635z").is_none());
        assert!(power_plan_command("8c5e7fda-e8bf-4a96-9a85").is_none());
    }

    #[test]
    fn power_plan_uses_registry_fallback_when_commands_are_disabled() {
        let store = InMemoryStore::from_entries([
            (
                hklm(POWER_SCHEMES, "ActivePowerScheme"),
                SettingValue::string(BALANCED_GUID),
            ),
            (
                hklm(MEMORY_MANAGEMENT, "PagingFiles"),
                SettingValue::multi_string([r"C:\pagefile.sys"]),
            ),
        ]);
        let findings = recommendations(&store).unwrap();
        assert_eq!(findings.len(), 1);
        let dir = tempfile::tempdir().unwrap();
        let settings = SystemApplySettings {
            dry_run: false,
            backup: false,
            backup_dir: Some(dir.path()),
            allow_system_commands: false,
            timeout: Duration::from_secs(1),
            simulate: false,
        };
        let report = apply_system_findings(&store, &findings, settings).unwrap();
        assert_eq!(report.result.fixed, 1);
        assert_eq!(report.result.failed, 0);
        assert!(report.result.errors.is_empty());
        assert_eq!(
            store
                .get(&hklm(POWER_SCHEMES, "ActivePowerScheme"))
                .map(|v| v.normalized()),
            Some(HIGH_PERFORMANCE_GUID.to_string())
        );
        assert!(!report.log.entries()[0].simulated);
    }

    #[test]
    fn simulated_power_plan_apply_switches_scheme() {
        let store = InMemoryStore::from_entries([
            (
                hklm(POWER_SCHEMES, "ActivePowerScheme"),
                SettingValue::string(BALANCED_GUID),
            ),
            (
                hklm(MEMORY_MANAGEMENT, "PagingFiles"),
                SettingValue::multi_string([r"C:\pagefile.sys"]),
            ),
        ]);
        let findings = recommendations(&store).unwrap();
        assert_eq!(findings.len(), 1);
        let dir = tempfile::tempdir().unwrap();
        let report =
            apply_system_findings(&store, &findings, apply_settings(dir.path(), false, false))
                .unwrap();
        assert_eq!(report.result.fixed, 1);
        assert_eq!(
            store
                .get(&hklm(POWER_SCHEMES, "ActivePowerScheme"))
                .map(|v| v.normalized()),
            Some(HIGH_PERFORMANCE_GUID.to_ascii_lowercase())
        );
        assert!(report.log.entries()[0].simulated);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_native_paths_stay_simulated_while_native_fails_closed() {
        let optimizer = SystemOptimizer::new();
        let findings = optimizer.recommendations().unwrap();
        assert!(!findings.is_empty());

        // Hermetic non-native paths (`AppPaths::discover`) stay simulated.
        let dir = tempfile::tempdir().unwrap();
        let mut sim_ctx = FixContext::new(
            asc_core::AppPaths::discover(),
            asc_core::AppConfig::default(),
            asc_core::Edition::Free,
        );
        sim_ctx.dry_run = false;
        sim_ctx.backup = false;
        sim_ctx.backup_dir = dir.path().to_path_buf();
        let sim_settings = SystemApplySettings::from_fix_context(&sim_ctx, &optimizer.options);
        assert!(sim_settings.simulate);

        // Native store with simulate=false fails closed instead of faking success.
        let unsupported = UnsupportedPlatformStore {
            inner: optimizer.store().clone(),
        };
        let native_settings = SystemApplySettings {
            dry_run: false,
            backup: false,
            backup_dir: Some(dir.path()),
            allow_system_commands: false,
            timeout: Duration::from_secs(1),
            simulate: false,
        };
        let report = apply_system_findings(&unsupported, &findings, native_settings).unwrap();
        assert_eq!(report.result.fixed, 0);
        assert!(report.result.failed > 0);
        assert!(report
            .result
            .errors
            .iter()
            .all(|err| err.contains("unsupported")));
    }

    #[test]
    fn linux_kernel_profile_applies_and_rolls_back_hermetically() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("sysroot");
        let backup_dir = dir.path().join("backups");
        let swappiness = root.join("proc/sys/vm/swappiness");
        let vfs = root.join("proc/sys/vm/vfs_cache_pressure");
        let watches = root.join("proc/sys/fs/inotify/max_user_watches");
        for (path, initial) in [
            (&swappiness, "60\n"),
            (&vfs, "100\n"),
            (&watches, "65536\n"),
        ] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, initial).unwrap();
        }

        let dry = apply_linux_kernel_profile(
            TurboProfile::EnterpriseServer,
            &backup_dir,
            Some(&root),
            true,
        )
        .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.applied, 0);
        assert_eq!(std::fs::read_to_string(&swappiness).unwrap(), "60\n");

        let report = apply_linux_kernel_profile(
            TurboProfile::EnterpriseServer,
            &backup_dir,
            Some(&root),
            false,
        )
        .unwrap();
        assert_eq!(report.applied, 3);
        assert_eq!(report.failed, 0);
        assert_eq!(std::fs::read_to_string(&swappiness).unwrap(), "1\n");
        assert_eq!(std::fs::read_to_string(&vfs).unwrap(), "50\n");
        assert_eq!(std::fs::read_to_string(&watches).unwrap(), "1048576\n");

        let manifest = report.backup_path.expect("kernel backup manifest");
        let restored = rollback_linux_kernel_backup(&manifest, Some(&root), false).unwrap();
        assert_eq!(restored, 3);
        assert_eq!(std::fs::read_to_string(&swappiness).unwrap(), "60\n");
        assert_eq!(std::fs::read_to_string(&vfs).unwrap(), "100\n");
        assert_eq!(std::fs::read_to_string(&watches).unwrap(), "65536\n");
    }

    #[test]
    fn turbo_profiles_and_pmset_advisories_are_reversible() {
        let gaming = build_turbo_plan(TurboProfile::DesktopGaming);
        assert!(!gaming.server_safe);
        assert_eq!(
            gaming.sysctl_profile,
            crate::internet::SysctlProfile::Desktop
        );
        assert!(!gaming.pause_process_recommendations.is_empty());
        assert!(gaming.steps.iter().all(|s| s.reversible));

        let server = build_turbo_plan(TurboProfile::EnterpriseServer);
        assert!(server.server_safe);
        assert_eq!(
            server.sysctl_profile,
            crate::internet::SysctlProfile::EnterpriseServer
        );
        assert!(server.pause_process_recommendations.is_empty());
        assert!(server.protected_processes.iter().any(|p| p == "postgres"));
        assert!(server.protected_processes.iter().any(|p| p == "sshd"));

        let pmset = "Battery Power:\n lowpowermode 1\n powernap 1\n";
        let notes = macos_pmset_advisories(pmset);
        assert_eq!(notes.len(), 2);
        assert!(notes[0].contains("Low Power Mode"));
    }
}
