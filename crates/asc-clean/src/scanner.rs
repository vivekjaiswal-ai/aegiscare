//! Junk-file scanner for `ModuleId::JunkFilesClean`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, ScanContext, ScanModule, ScanResult,
};
use asc_core::{AppConfig, AppPaths, Result};
use serde::{Deserialize, Serialize};

use crate::category::JunkCategory;
use crate::recycle;
use crate::rules::{self, JunkRule, JunkRuleKind, JunkRules};

/// Tunable limits for a junk scan. Defaults are deliberately conservative so
/// a scan can never walk an unbounded cache tree.
#[derive(Debug, Clone)]
pub struct JunkScanOptions {
    /// Global cap on directory levels below each rule root.
    pub max_depth: usize,
    /// Global cap on filesystem entries inspected.
    pub max_files: usize,
    /// Only report files older than this. `None` reports every match.
    pub min_age: Option<Duration>,
    /// Ignore files smaller than this many bytes.
    pub min_size: u64,
    /// Restrict the scan to these categories; empty means all categories.
    pub categories: Vec<JunkCategory>,
    /// Include the recycle bin aggregate items.
    pub include_recycle_bin: bool,
    /// Include opt-in rules (such as `installers.downloads` in `~/Downloads`).
    pub include_opt_in: bool,
}

impl Default for JunkScanOptions {
    fn default() -> Self {
        Self {
            max_depth: 8,
            max_files: 25_000,
            min_age: None,
            min_size: 0,
            categories: Vec::new(),
            include_recycle_bin: true,
            include_opt_in: false,
        }
    }
}

impl JunkScanOptions {
    pub fn with_max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }

    pub fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files.max(1);
        self
    }

    pub fn with_min_age(mut self, age: Duration) -> Self {
        self.min_age = Some(age);
        self
    }

    pub fn with_min_size(mut self, size: u64) -> Self {
        self.min_size = size;
        self
    }

    pub fn with_categories(mut self, categories: impl IntoIterator<Item = JunkCategory>) -> Self {
        self.categories = categories.into_iter().collect();
        self
    }

    pub fn without_recycle_bin(mut self) -> Self {
        self.include_recycle_bin = false;
        self
    }

    pub fn with_opt_in(mut self, include_opt_in: bool) -> Self {
        self.include_opt_in = include_opt_in;
        self
    }
}

/// Scanner for temporary files, caches and other junk categories.
///
/// `ScanContext::paths` and `ScanContext::config` are used during `scan`;
/// the values passed to [`JunkScanner::new`] drive [`JunkScanner::rules`] and
/// act as a fallback ignore list.
pub struct JunkScanner {
    paths: AppPaths,
    config: AppConfig,
    options: JunkScanOptions,
    rules: Option<JunkRules>,
}

impl JunkScanner {
    pub fn new(paths: AppPaths, cfg: AppConfig) -> Self {
        Self {
            paths,
            config: cfg,
            options: JunkScanOptions::default(),
            rules: None,
        }
    }

    pub fn with_options(mut self, options: JunkScanOptions) -> Self {
        self.options = options;
        self
    }

    /// Use an explicit rule pack. Without an override the scanner resolves
    /// `ASC_RULES_DIR` / `resources/rules/junk.json` and falls back to the
    /// built-in table.
    pub fn with_rules(mut self, rules: JunkRules) -> Self {
        self.rules = Some(rules);
        self
    }

    pub fn set_rules(&mut self, rules: JunkRules) {
        self.rules = Some(rules);
    }

    /// The rule pack in effect, if one was explicitly installed.
    pub fn rule_pack(&self) -> Option<&JunkRules> {
        self.rules.as_ref()
    }

    fn active_rules(&self) -> Vec<JunkRule> {
        match &self.rules {
            Some(rules) => rules.rules(&self.paths),
            None => rules::resolved_junk_rules(&self.paths),
        }
    }

    pub fn options(&self) -> &JunkScanOptions {
        &self.options
    }

    pub fn set_options(&mut self, options: JunkScanOptions) {
        self.options = options;
    }

    /// Resolved rules for the layout this scanner was constructed with.
    pub fn rules(&self) -> Vec<JunkRule> {
        self.active_rules()
    }

    /// Aggregate item counts / estimated bytes by category. Useful for the
    /// dashboard's junk breakdown.
    pub fn summarize(items: &[ProblemItem]) -> Vec<CategorySummary> {
        category_summaries(items)
    }

    fn scan_rule(
        &self,
        rule: &JunkRule,
        ctx: &ScanContext,
        protected: &ProtectedPaths,
        state: &mut WalkState,
        items: &mut Vec<ProblemItem>,
        ignored: &dyn Fn(&str) -> bool,
    ) {
        let root = &rule.root;
        let Ok(meta) = fs::symlink_metadata(root) else {
            return;
        };
        if is_reparse_or_symlink(&meta) {
            return;
        }
        match rule.kind {
            JunkRuleKind::Files => {
                if meta.is_dir() {
                    self.walk_files(rule, root, 0, protected, state, items, ignored, ctx);
                } else if meta.is_file() {
                    // A pack template may address a single file without
                    // spelling it as a literal include pattern.
                    state.files_seen = state.files_seen.saturating_add(1);
                    self.consider_file(
                        rule,
                        root,
                        meta.len(),
                        modified_age(&meta, state.now),
                        protected,
                        items,
                        ignored,
                    );
                }
            }
            JunkRuleKind::SingleFile => {
                if meta.is_file() {
                    state.files_seen = state.files_seen.saturating_add(1);
                    let size = meta.len();
                    self.consider_file(
                        rule,
                        root,
                        size,
                        modified_age(&meta, state.now),
                        protected,
                        items,
                        ignored,
                    );
                }
            }
            JunkRuleKind::Directories => {
                if meta.is_dir() {
                    self.walk_directories(rule, root, 0, protected, state, items, ignored, ctx);
                }
            }
            JunkRuleKind::WholeRoot => {
                if !meta.is_dir() || protected.is_protected(root) {
                    return;
                }
                // A whole-directory removal is only safe for a genuine
                // `Windows.old` tree that contains no path the pack excludes
                // (for example user documents).
                if rule.category == JunkCategory::OldWindows
                    && !root
                        .file_name()
                        .map(|name| name.eq_ignore_ascii_case("Windows.old"))
                        .unwrap_or(false)
                {
                    return;
                }
                if !rule.exclude.is_empty() && contains_excluded_entry(rule, root, 20_000) {
                    return;
                }
                self.consider_directory(rule, root, protected, items, ignored);
            }
            JunkRuleKind::RecycleBin => {
                let size = recycle::query_root_for(&ctx.paths, root);
                if size == 0 {
                    return;
                }
                let title = format!("{} ({})", rule.category.title(), root.display());
                let mut item = ProblemItem::new(ModuleId::JunkFilesClean, title)
                    .with_path(root.clone())
                    .with_size(size)
                    .with_risk(rule.effective_risk())
                    .with_action(FixAction::EmptyRecycleBin)
                    .with_description(rule.effective_description())
                    .with_meta("category", rule.category.key())
                    .with_meta("category_label", rule.category.title())
                    .with_meta("kind", "recycle_bin")
                    .with_meta("rule", rule.id.clone())
                    .with_meta("size_bytes", size.to_string());
                item.ensure_id();
                if !ignored(&item.id) {
                    items.push(item);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_files(
        &self,
        rule: &JunkRule,
        dir: &Path,
        depth: usize,
        protected: &ProtectedPaths,
        state: &mut WalkState,
        items: &mut Vec<ProblemItem>,
        ignored: &dyn Fn(&str) -> bool,
        ctx: &ScanContext,
    ) {
        if state.files_seen >= self.options.max_files {
            state.truncated = true;
            return;
        }
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<fs::DirEntry> = read_dir.flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());

        let max_depth = rule.max_depth.min(self.options.max_depth);
        for entry in entries {
            if state.files_seen >= self.options.max_files {
                state.truncated = true;
                return;
            }
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                // Never follow an entry we cannot stat; skip it.
                continue;
            };
            if is_reparse_or_symlink(&meta) {
                continue;
            }
            if file_type.is_dir() {
                if depth < max_depth && !protected.is_protected(&path) && !rule.is_excluded(&path) {
                    self.walk_files(
                        rule,
                        &path,
                        depth + 1,
                        protected,
                        state,
                        items,
                        ignored,
                        ctx,
                    );
                }
            } else if file_type.is_file() {
                // Pattern rules (installers, prefetch, thumbnails) do not
                // consume the global budget for files they would ignore.
                if !rule.matches_file(&path) {
                    continue;
                }
                state.files_seen = state.files_seen.saturating_add(1);
                let age = modified_age(&meta, state.now);
                self.consider_file(rule, &path, meta.len(), age, protected, items, ignored);
            }
        }
        let _ = ctx;
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_directories(
        &self,
        rule: &JunkRule,
        dir: &Path,
        depth: usize,
        protected: &ProtectedPaths,
        state: &mut WalkState,
        items: &mut Vec<ProblemItem>,
        ignored: &dyn Fn(&str) -> bool,
        ctx: &ScanContext,
    ) {
        if state.files_seen >= self.options.max_files {
            state.truncated = true;
            return;
        }
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<fs::DirEntry> = read_dir.flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());
        let max_depth = rule.max_depth.min(self.options.max_depth);

        for entry in entries {
            if state.files_seen >= self.options.max_files {
                state.truncated = true;
                return;
            }
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink()
                || !file_type.is_dir()
                || protected.is_protected(&path)
                || rule.is_excluded(&path)
            {
                continue;
            }
            let child_depth = depth + 1;
            let matches = rule.matches_directory(&path);
            if matches && child_depth <= max_depth {
                state.files_seen = state.files_seen.saturating_add(1);
                self.consider_directory(rule, &path, protected, items, ignored);
            } else if child_depth < max_depth {
                self.walk_directories(
                    rule,
                    &path,
                    child_depth,
                    protected,
                    state,
                    items,
                    ignored,
                    ctx,
                );
            }
        }
        let _ = ctx;
    }

    #[allow(clippy::too_many_arguments)]
    fn consider_file(
        &self,
        rule: &JunkRule,
        path: &Path,
        size: u64,
        age: Option<Duration>,
        protected: &ProtectedPaths,
        items: &mut Vec<ProblemItem>,
        ignored: &dyn Fn(&str) -> bool,
    ) {
        if size < self.options.min_size || protected.is_protected(path) {
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        if !rule.matches_file(path) {
            return;
        }
        let required_age = rule.required_age(self.options.min_age);
        if !old_enough(age, required_age) {
            return;
        }
        let title = format!("{}: {}", rule.category.title(), name);
        let mut item = ProblemItem::new(ModuleId::JunkFilesClean, title)
            .with_path(path.to_path_buf())
            .with_size(size)
            .with_risk(rule.effective_risk())
            .with_action(FixAction::DeleteFile)
            .with_description(format!(
                "{}: {}",
                rule.effective_description(),
                path.display()
            ))
            .with_meta("category", rule.category.key())
            .with_meta("category_label", rule.category.title())
            .with_meta("kind", "file")
            .with_meta("rule", rule.id.clone())
            .with_meta("size_bytes", size.to_string());
        if let Some(age) = age {
            item.metadata
                .insert("age_secs".to_string(), age.as_secs().to_string());
        }
        item.ensure_id();
        if !ignored(&item.id) {
            items.push(item);
        }
    }

    fn consider_directory(
        &self,
        rule: &JunkRule,
        path: &Path,
        protected: &ProtectedPaths,
        items: &mut Vec<ProblemItem>,
        ignored: &dyn Fn(&str) -> bool,
    ) {
        if protected.is_protected(path) || rule.is_excluded(path) {
            return;
        }
        if let Some(required) = rule.required_age(self.options.min_age) {
            let age = std::fs::symlink_metadata(path)
                .ok()
                .and_then(|meta| modified_age(&meta, SystemTime::now()));
            if !old_enough(age, Some(required)) {
                return;
            }
        }
        let size = dir_size(path, 200_000);
        if size < self.options.min_size {
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let title = format!("{}: {}", rule.category.title(), name);
        let mut item = ProblemItem::new(ModuleId::JunkFilesClean, title)
            .with_path(path.to_path_buf())
            .with_size(size)
            .with_risk(rule.effective_risk())
            .with_action(FixAction::DeleteDirectory)
            .with_description(format!(
                "{}: {}",
                rule.effective_description(),
                path.display()
            ))
            .with_meta("category", rule.category.key())
            .with_meta("category_label", rule.category.title())
            .with_meta("kind", "dir")
            .with_meta("rule", rule.id.clone())
            .with_meta("size_bytes", size.to_string());
        item.ensure_id();
        if !ignored(&item.id) {
            items.push(item);
        }
    }
}

impl ScanModule for JunkScanner {
    fn id(&self) -> ModuleId {
        ModuleId::JunkFilesClean
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanResult> {
        let started = Instant::now();
        let mut result = ScanResult::empty(self.id());
        result.deep = ctx.deep;

        let paths = &ctx.paths;
        let protected = ProtectedPaths::scan(paths, None);
        let mut state = WalkState {
            files_seen: 0,
            truncated: false,
            now: SystemTime::now(),
        };
        let mut items = Vec::new();
        // Re-read Ignore.ini so a scanner constructed from a stale config still
        // honours the user's most recent ignore list.
        let ignore_config = AppConfig::load(paths);
        let ignored = |id: &str| {
            ctx.config.is_ignored(id) || self.config.is_ignored(id) || ignore_config.is_ignored(id)
        };

        let rules = self.active_rules();
        let total = rules.len().max(1) as u64;
        ctx.report(self.id(), 0, total, "scanning junk locations");

        for (index, rule) in rules.iter().enumerate() {
            if state.files_seen >= self.options.max_files {
                state.truncated = true;
                break;
            }
            if !self.options.categories.is_empty()
                && !self.options.categories.contains(&rule.category)
            {
                continue;
            }
            if !self.options.include_recycle_bin && rule.kind == JunkRuleKind::RecycleBin {
                continue;
            }
            if rule.opt_in && !self.options.include_opt_in {
                continue;
            }
            // An Ignore.ini entry for the whole category skips every rule.
            if ignored(&rule.category.ignore_id()) {
                continue;
            }
            if protected.is_protected(&rule.root) {
                continue;
            }
            self.scan_rule(rule, ctx, &protected, &mut state, &mut items, &ignored);
            ctx.report(self.id(), (index + 1) as u64, total, rule.category.title());
        }

        // De-duplicate in rule order so a specific rule (old installers)
        // wins over the broad temp rule, then sort for deterministic output.
        let mut seen = HashSet::new();
        for item in items {
            let kind = item
                .metadata
                .get("kind")
                .cloned()
                .unwrap_or_else(|| "file".to_string());
            let key = format!(
                "{}|{}",
                item.path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_lowercase())
                    .unwrap_or_default(),
                kind
            );
            if seen.insert(key) {
                result.items.push(item);
            }
        }
        result.items.sort_by(|a, b| {
            let cat_a = a
                .metadata
                .get("category")
                .and_then(|k| JunkCategory::from_key(k))
                .unwrap_or(JunkCategory::Temp);
            let cat_b = b
                .metadata
                .get("category")
                .and_then(|k| JunkCategory::from_key(k))
                .unwrap_or(JunkCategory::Temp);
            cat_a.cmp(&cat_b).then_with(|| a.path.cmp(&b.path))
        });

        if state.truncated {
            // Not a fatal error: the result is complete for the entries that
            // were inspected, and the caller can surface the limit in the UI.
            ctx.report(
                self.id(),
                state.files_seen as u64,
                self.options.max_files as u64,
                "scan limit reached",
            );
        }
        Ok(result.finish(started.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult> {
        crate::cleaner::Cleaner::clean(items, ctx)
    }
}

impl JunkScanner {
    /// Scan using this scanner's stored paths/config instead of a context.
    /// Convenience for tests and the CLI one-shot path.
    pub fn scan_paths(&self, deep: bool) -> Result<ScanResult> {
        let mut ctx = ScanContext::new(
            self.paths.clone(),
            self.config.clone(),
            self.config.edition.clone(),
        );
        ctx.deep = deep;
        self.scan(&ctx)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategorySummary {
    pub category: JunkCategory,
    pub items: u64,
    pub bytes: u64,
}

pub fn category_summaries(items: &[ProblemItem]) -> Vec<CategorySummary> {
    let mut totals: BTreeMap<JunkCategory, (u64, u64)> = BTreeMap::new();
    for item in items {
        let category = item
            .metadata
            .get("category")
            .and_then(|key| JunkCategory::from_key(key))
            .unwrap_or(JunkCategory::Temp);
        let entry = totals.entry(category).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(item.size);
    }
    totals
        .into_iter()
        .map(|(category, (items, bytes))| CategorySummary {
            category,
            items,
            bytes,
        })
        .collect()
}

#[derive(Debug, Clone)]
struct WalkState {
    files_seen: usize,
    truncated: bool,
    now: SystemTime,
}

/// Paths the scanner must never enter and the cleaner must never delete.
#[derive(Debug, Clone)]
pub(crate) struct ProtectedPaths {
    roots: Vec<PathBuf>,
}

impl ProtectedPaths {
    pub(crate) fn scan(paths: &AppPaths, backup_dir: Option<&Path>) -> Self {
        let mut roots = vec![
            paths.install_dir.clone(),
            paths.data_dir.clone(),
            paths.local_low_dir.clone(),
            paths.backup_dir(),
        ];
        if let Some(backup_dir) = backup_dir {
            roots.push(backup_dir.to_path_buf());
        }
        roots.extend(reference_roots());
        Self::from_roots(roots)
    }

    pub(crate) fn fix(paths: &AppPaths, backup_dir: &Path) -> Self {
        let mut roots = vec![
            paths.install_dir.clone(),
            paths.data_dir.clone(),
            paths.local_low_dir.clone(),
            backup_dir.to_path_buf(),
        ];
        roots.extend(reference_roots());
        Self::from_roots(roots)
    }

    /// Roots that must not be written while restoring a backup.
    pub(crate) fn restore(backup_dir: &Path) -> Self {
        let mut roots = reference_roots();
        roots.push(backup_dir.to_path_buf());
        Self::from_roots(roots)
    }

    fn from_roots(roots: Vec<PathBuf>) -> Self {
        // Keep both the lexical and the resolved form so the scanner can use
        // the cheap check per directory and the cleaner can catch a path that
        // reaches a protected root through a symlinked parent.
        let mut stored: Vec<PathBuf> = Vec::new();
        for root in roots {
            let lexical = normalize(&root);
            let resolved = canonical_or_normalized(&root);
            if !stored.contains(&lexical) {
                stored.push(lexical);
            }
            if !stored.contains(&resolved) {
                stored.push(resolved);
            }
        }
        Self { roots: stored }
    }

    /// True when `path` is inside one of the protected roots (lexical check;
    /// used on every directory during traversal).
    pub(crate) fn is_protected(&self, path: &Path) -> bool {
        let path = normalize(path);
        self.roots
            .iter()
            .any(|root| path == *root || path.starts_with(root))
    }

    /// Like [`Self::is_protected`] but also resolves symlinks. Used by the
    /// cleaner before a destructive operation.
    pub(crate) fn is_protected_resolved(&self, path: &Path) -> bool {
        self.is_protected(path) || self.is_protected(&canonical_or_normalized(path))
    }

    /// True when deleting `path` would remove a protected root (for example a
    /// parent of the installation directory or a filesystem root).
    pub(crate) fn is_critical(&self, path: &Path) -> bool {
        let path = normalize(path);
        self.roots
            .iter()
            .any(|root| root == &path || root.starts_with(&path))
    }
}

pub(crate) fn reference_roots() -> Vec<PathBuf> {
    let mut roots = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("reference")];
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join("reference"));
    }
    roots
}

/// Lexically normalize a path without touching the filesystem. `..` segments
/// are resolved against their parent, which prevents traversal out of a root.
pub(crate) fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

pub(crate) fn canonical_or_normalized(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .map(|p| normalize(&p))
        .unwrap_or_else(|_| normalize(path))
}

pub(crate) fn modified_age(meta: &fs::Metadata, now: SystemTime) -> Option<Duration> {
    meta.modified()
        .ok()
        .or_else(|| meta.created().ok())
        .and_then(|modified| now.duration_since(modified).ok())
}

pub(crate) fn old_enough(age: Option<Duration>, min_age: Option<Duration>) -> bool {
    match min_age {
        None => true,
        Some(min) => age.map(|age| age >= min).unwrap_or(false),
    }
}

#[cfg(windows)]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Recursively sum regular files below a directory. Symlinks are skipped and
/// the walk is bounded to keep a hostile cache tree from stalling a scan.
pub(crate) fn dir_size(root: &Path, max_entries: usize) -> u64 {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited >= max_entries {
                return total;
            }
            visited += 1;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// True when a tree contains a path matched by one of the rule excludes. Used
/// to refuse a whole-directory removal that would take excluded user data with
/// it. The walk is bounded and never follows symlinks.
pub(crate) fn contains_excluded_entry(rule: &JunkRule, root: &Path, max_entries: usize) -> bool {
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited >= max_entries {
                return true;
            }
            visited += 1;
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if rule.is_excluded(&path) {
                return true;
            }
            if file_type.is_dir() {
                stack.push(path);
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_removes_parent_segments() {
        assert_eq!(normalize(Path::new("/tmp/a/../b")), PathBuf::from("/tmp/b"));
        assert_eq!(normalize(Path::new("/tmp/./a")), PathBuf::from("/tmp/a"));
    }

    #[test]
    fn age_filter_requires_old_files() {
        assert!(old_enough(Some(Duration::from_secs(7200)), None));
        assert!(!old_enough(
            Some(Duration::from_secs(60)),
            Some(Duration::from_secs(3600))
        ));
        assert!(!old_enough(None, Some(Duration::from_secs(1))));
    }

    #[test]
    fn summaries_group_by_category() {
        let mut a = ProblemItem::new(ModuleId::JunkFilesClean, "a")
            .with_size(10)
            .with_meta("category", "temp");
        a.ensure_id();
        let mut b = ProblemItem::new(ModuleId::JunkFilesClean, "b")
            .with_size(20)
            .with_meta("category", "browser_cache");
        b.ensure_id();
        let summaries = category_summaries(&[a, b]);
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].category, JunkCategory::Temp);
        assert_eq!(summaries[0].bytes, 10);
    }

    #[test]
    fn junk_scanner_fixes_items_through_scan_module_trait() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let paths = AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata"),
            local_low_dir: root.join("locallow"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("profile"),
        };
        for directory in [
            &paths.install_dir,
            &paths.data_dir,
            &paths.local_low_dir,
            &paths.common_app_data,
            &paths.program_files,
            &paths.program_files_x86,
            &paths.windows_dir,
            &paths.temp_dir,
            &paths.user_profile,
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        let junk_file = paths.temp_dir.join("stale.tmp");
        std::fs::write(&junk_file, b"junk payload").unwrap();

        let config = AppConfig::default();
        let scanner = JunkScanner::new(paths.clone(), config.clone());
        let module: &dyn ScanModule = &scanner;

        let scan_ctx = ScanContext::new(paths.clone(), config.clone(), asc_core::Edition::Free);
        let scan = module.scan(&scan_ctx).unwrap();
        assert!(scan
            .items
            .iter()
            .any(|item| item.path.as_deref() == Some(junk_file.as_path())));

        let mut fix_ctx = FixContext::new(paths.clone(), config, asc_core::Edition::Free);
        fix_ctx.dry_run = false;
        fix_ctx.backup = true;
        fix_ctx.backup_dir = paths.install_dir.join("Backup");

        let fix = module.fix(&scan.items, &fix_ctx).unwrap();
        assert_eq!(fix.module, ModuleId::JunkFilesClean);
        assert!(fix.fixed >= 1);
        assert_eq!(fix.failed, 0, "{:?}", fix.errors);
        assert!(fix.bytes_freed >= 12);
        assert!(fix.backup_id.is_some());
        assert!(!junk_file.exists());
    }
}
