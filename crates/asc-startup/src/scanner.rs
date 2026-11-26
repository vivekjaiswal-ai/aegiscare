//! Startup enumeration and the `ScanModule` implementation.

use std::path::{Path, PathBuf};
use std::time::Instant;

use asc_core::model::{FixContext, FixResult, ModuleId, ScanContext, ScanModule, ScanResult};
use asc_core::{AppPaths, AscError, Result};
use serde::Deserialize;

use crate::item::{args_from_text, StartupImpact, StartupItem, StartupLocation, StartupSource};
use crate::recommend::{StartupAssessment, StartupDatabase};
use crate::util::{simulation_path, split_command_line};

#[cfg(not(windows))]
type NativeEntry = crate::native::NativeSource;
#[cfg(windows)]
type NativeEntry = ();

/// Startup Optimize scanner.
///
/// On Windows the scanner reads the registry, startup folders, scheduled
/// tasks, Winlogon values and auto-start services. Everywhere else (and in
/// tests) it reads the JSON simulation file at `$ASC_ROOT/startup.json`.
#[derive(Debug, Clone, Default)]
pub struct StartupScanner {
    simulation: Option<PathBuf>,
}

impl StartupScanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Force the JSON simulation even on Windows. Used by tests and by the
    /// `ASC_ROOT`-based portable build.
    pub fn with_simulation(path: impl Into<PathBuf>) -> Self {
        Self {
            simulation: Some(path.into()),
        }
    }

    pub fn set_simulation_path(&mut self, path: impl Into<PathBuf>) {
        self.simulation = Some(path.into());
    }

    /// The file used when no explicit simulation path was supplied.
    pub fn default_simulation_path(paths: &AppPaths) -> PathBuf {
        simulation_path(paths)
    }

    /// Enumerate and deduplicate the startup inventory.
    pub fn enumerate(&self, ctx: &ScanContext) -> Result<Vec<StartupItem>> {
        Ok(self
            .enumerate_entries(ctx)?
            .into_iter()
            .map(|(item, _)| item)
            .collect())
    }

    /// Enumerate native entries together with their backing files.
    #[cfg(not(windows))]
    fn enumerate_entries(
        &self,
        ctx: &ScanContext,
    ) -> Result<Vec<(StartupItem, Option<NativeEntry>)>> {
        let entries = if let Some(path) = &self.simulation {
            load_simulation(path, &ctx.paths)?
                .into_iter()
                .map(|item| (item, None))
                .collect()
        } else if ctx.paths.is_native() {
            crate::native::enumerate_with_sources(&ctx.paths)?
        } else {
            load_simulation(&simulation_path(&ctx.paths), &ctx.paths)?
                .into_iter()
                .map(|item| (item, None))
                .collect()
        };
        Ok(crate::native::dedup_with_sources(entries))
    }

    #[cfg(windows)]
    fn enumerate_entries(
        &self,
        ctx: &ScanContext,
    ) -> Result<Vec<(StartupItem, Option<NativeEntry>)>> {
        let items = if let Some(path) = &self.simulation {
            load_simulation(path, &ctx.paths)?
        } else {
            crate::winops::enumerate(&ctx.paths)?
        };
        Ok(crate::item::dedup_items(items)
            .into_iter()
            .map(|item| (item, None))
            .collect())
    }

    fn manager(&self) -> crate::StartupManager {
        match &self.simulation {
            Some(path) => crate::StartupManager::with_simulation(path.clone()),
            None => crate::StartupManager::new(),
        }
    }
}

impl ScanModule for StartupScanner {
    fn id(&self) -> ModuleId {
        ModuleId::StartupOptimize
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        let mut result = ScanResult::empty(self.id());
        result.deep = ctx.deep;
        if !ctx.wants(self.id()) {
            return Ok(result.finish(started.elapsed()));
        }

        let database = StartupDatabase::open(&ctx.paths);
        let entries = self.enumerate_entries(ctx)?;
        let total = entries.len() as u64;
        for (index, (item, native)) in entries.iter().enumerate() {
            let assessment = database.assess(item);
            #[cfg_attr(windows, allow(unused_mut))]
            let mut problem = item.to_problem(assessment.recommendation, &assessment.reason);
            #[cfg(not(windows))]
            if let Some(source) = native {
                problem.metadata.insert(
                    crate::META_NATIVE_PATH.into(),
                    source.path.to_string_lossy().into_owned(),
                );
                problem
                    .metadata
                    .insert(crate::META_NATIVE_KIND.into(), source.kind.key().into());
                if source.kind.read_only() {
                    // systemd units and system services are inventory-only.
                    problem.fixable = false;
                    problem.action = asc_core::model::FixAction::Noop;
                }
            }
            #[cfg(windows)]
            let _ = native;
            if !ctx.config.is_ignored(&problem.id) {
                result.push(problem);
            }
            ctx.report(self.id(), index as u64 + 1, total, &item.name);
        }
        Ok(result.finish(started.elapsed()))
    }

    fn fix(&self, items: &[asc_core::model::ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        use asc_core::model::FixAction;

        let started = Instant::now();
        let manager = self.manager();
        let mut result = FixResult::new(self.id());
        for problem in items {
            if !ctx.is_selected(problem) || !problem.fixable || ctx.config.is_ignored(&problem.id) {
                continue;
            }
            let action = match &problem.action {
                FixAction::DisableStartupItem => true,
                FixAction::EnableStartupItem => false,
                FixAction::Noop => continue,
                other => {
                    result.failed += 1;
                    result.errors.push(format!(
                        "{}: unsupported startup action {other:?}",
                        problem.title
                    ));
                    continue;
                }
            };
            #[cfg(not(windows))]
            if ctx.paths.is_native() && crate::native::is_native_problem(problem) {
                match crate::native::set_enabled(problem, !action, ctx) {
                    Ok(change) => {
                        if change.changed {
                            result.fixed += 1;
                            result.fixed_items.push(problem.id.clone());
                        }
                        if result.backup_id.is_none() {
                            result.backup_id = change.backup_id;
                        }
                    }
                    Err(error) => {
                        result.failed += 1;
                        result.errors.push(format!("{}: {error}", problem.title));
                    }
                }
                continue;
            }

            let Some(item) = StartupItem::from_problem(problem) else {
                result.failed += 1;
                result
                    .errors
                    .push(format!("{}: missing startup metadata", problem.title));
                continue;
            };
            let outcome = if action {
                manager.disable(&item, ctx)
            } else {
                manager.enable(&item, ctx)
            };
            match outcome {
                Ok(change) => {
                    if change.changed {
                        result.fixed += 1;
                        result.fixed_items.push(problem.id.clone());
                    }
                    if result.backup_id.is_none() {
                        result.backup_id = change.backup_id;
                    }
                }
                Err(error) => {
                    result.failed += 1;
                    result.errors.push(format!("{}: {error}", problem.title));
                }
            }
        }
        result.duration_ms = started.elapsed().as_millis() as u64;
        Ok(result)
    }
}

// ---------------------------------------------------------------------------
// JSON simulation
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SimulationFile {
    List(Vec<SimulationEntry>),
    Object {
        #[serde(alias = "StartupItems", alias = "startup")]
        items: Vec<SimulationEntry>,
    },
}

#[derive(Debug, Deserialize)]
struct SimulationEntry {
    #[serde(default)]
    id: String,
    name: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    args: Option<ArgumentList>,
    location: StartupLocation,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    file_exists: Option<bool>,
    #[serde(default)]
    signed: Option<bool>,
    #[serde(default)]
    impact: Option<StartupImpact>,
    #[serde(default)]
    source: Option<StartupSource>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ArgumentList {
    List(Vec<String>),
    Text(String),
}

impl SimulationEntry {
    fn into_item(self, paths: &AppPaths) -> StartupItem {
        let SimulationEntry {
            id,
            name,
            command,
            args,
            location,
            enabled,
            publisher,
            file_exists,
            signed,
            impact,
            source,
        } = self;

        let (command, args) = match args {
            Some(ArgumentList::List(values)) => (strip_quotes(&command), values),
            Some(ArgumentList::Text(text)) => {
                let command = if command.trim().is_empty() {
                    String::new()
                } else {
                    strip_quotes(&command)
                };
                if command.is_empty() {
                    split_command_line(&text)
                } else {
                    (command, args_from_text(&text))
                }
            }
            None => split_command_line(&command),
        };

        let mut item = StartupItem {
            id,
            name,
            command,
            args,
            location,
            enabled: enabled.unwrap_or(true),
            publisher: publisher.clone().unwrap_or_else(|| "Unknown".into()),
            file_exists: false,
            signed: signed.unwrap_or(false),
            impact: impact.unwrap_or_else(|| StartupItem::estimate_impact(location, "")),
            source: source.unwrap_or(StartupSource::Unknown),
            native_path: None,
            native_kind: None,
        };
        item.resolve(paths);
        if let Some(publisher) = publisher {
            item.signed = !publisher.is_empty() && publisher != "Unknown";
            item.publisher = publisher;
        }
        if let Some(file_exists) = file_exists {
            item.file_exists = file_exists;
        }
        if let Some(signed) = signed {
            item.signed = signed;
        }
        if let Some(impact) = impact {
            item.impact = impact;
        }
        if let Some(source) = source {
            item.source = source;
        }
        item
    }
}

fn strip_quotes(value: &str) -> String {
    value.trim().trim_matches('"').to_string()
}

fn load_simulation(path: &Path, paths: &AppPaths) -> Result<Vec<StartupItem>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = crate::util::read_text_file(path).map_err(|error| AscError::io(path, error))?;
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let file: SimulationFile = serde_json::from_str(&text)
        .map_err(|error| AscError::InvalidData(format!("{}: {error}", path.display())))?;
    let entries = match file {
        SimulationFile::List(entries) => entries,
        SimulationFile::Object { items } => items,
    };
    Ok(entries
        .into_iter()
        .map(|entry| entry.into_item(paths))
        .collect())
}

/// Run a scan with a preloaded rule set. Exposed for tests and for the CLI's
/// offline report command.
pub fn scan_with_database(
    scanner: &StartupScanner,
    ctx: &ScanContext,
    database: &StartupDatabase,
) -> Result<Vec<(StartupItem, StartupAssessment)>> {
    Ok(scanner
        .enumerate(ctx)?
        .into_iter()
        .map(|item| {
            let assessment = database.assess(&item);
            (item, assessment)
        })
        .collect())
}
