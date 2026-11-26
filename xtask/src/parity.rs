//! Parity report: compares the observed module map from `docs/ANALYSIS.md`
//! with what the Rust crates actually implement, and emits JSON + Markdown.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};

use asc_core::ModuleId;

use crate::util::path_to_slash;

pub const REPORT_SCHEMA: u32 = 1;

#[derive(Debug, Clone)]
pub struct ParityOptions {
    pub analysis: PathBuf,
    pub parity_doc: PathBuf,
    pub crates: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParityReport {
    pub schema: u32,
    pub generated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    pub analysis: String,
    pub crates_dir: String,
    pub modules: Vec<ModuleReport>,
    pub crates: Vec<CrateReport>,
    pub summary: ParitySummary,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleReport {
    /// Original `wm...` identifier from the shipped product.
    pub id: String,
    /// Rust `ModuleId` variant name, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// True when the identifier is listed in `docs/ANALYSIS.md`.
    pub observed_in_analysis: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implementation: Option<ImplementationReport>,
    pub tests: Vec<String>,
    /// Status derived from source references and tests.
    pub status: String,
    /// Status claimed by docs/PARITY.md, when a matching row exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documented_status: Option<String>,
    pub source_hits: usize,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImplementationReport {
    pub crate_name: String,
    pub path: String,
    pub files: Vec<String>,
    pub lines: usize,
    pub stub: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateReport {
    pub name: String,
    pub path: String,
    pub source_files: usize,
    pub lines: usize,
    pub test_count: usize,
    pub modules: Vec<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParitySummary {
    pub modules: usize,
    pub observed_in_analysis: usize,
    pub implemented: usize,
    pub partial: usize,
    pub stub: usize,
    pub missing: usize,
    pub crates: usize,
    pub tests: usize,
}

struct FileScan {
    relative_path: String,
    hits: BTreeMap<String, usize>,
    tests: Vec<TestHit>,
    line_count: usize,
    stub_marker: bool,
    provides_scan_module: bool,
    has_scan_fn: bool,
}

struct TestHit {
    name: String,
    files_modules: BTreeSet<String>,
}

struct CrateScan {
    name: String,
    relative_path: String,
    files: Vec<FileScan>,
    source_files: usize,
    lines: usize,
    test_count: usize,
    stub: bool,
}

pub fn build_report(root: &Path, options: &ParityOptions) -> Result<ParityReport> {
    let analysis_text = read_optional(&options.analysis)?;
    let observed = parse_observed_modules(&analysis_text);
    let manual = if options.parity_doc.is_file() {
        parse_manual_statuses(&read_optional(&options.parity_doc)?)
    } else {
        BTreeMap::new()
    };

    let (model_variants, model_keys) = parse_model_modules(root)?;
    let module_keys = union_modules(&observed, &model_keys);
    let key_to_variant: BTreeMap<String, String> = model_variants;

    let crate_scans = scan_crates(root, &options.crates, &module_keys)?;
    let mut crates: Vec<CrateReport> = Vec::new();
    for scan in &crate_scans {
        let mut modules = BTreeSet::new();
        for file in &scan.files {
            for (module, count) in &file.hits {
                if *count > 0 {
                    modules.insert(module.clone());
                }
            }
        }
        crates.push(CrateReport {
            name: scan.name.clone(),
            path: scan.relative_path.clone(),
            source_files: scan.source_files,
            lines: scan.lines,
            test_count: scan.test_count,
            modules: modules.into_iter().collect(),
            status: if scan.name == "asc-core" {
                "core".to_string()
            } else if scan.stub {
                "stub".to_string()
            } else {
                "implementing".to_string()
            },
        });
    }
    crates.sort_by(|a, b| a.name.cmp(&b.name));

    let mut modules = Vec::new();
    for key in &module_keys {
        let observed_flag = observed.contains(key);
        let variant = key_to_variant
            .get(key)
            .cloned()
            .or_else(|| key.strip_prefix("wm").map(str::to_string));
        let known = ModuleId::from_key(key);
        let category = known.map(|id| id.category().key().to_string());

        let mut best: Option<(usize, usize, &CrateScan, &FileScan)> = None;
        let mut all_files: Vec<(usize, String)> = Vec::new();
        let mut tests = BTreeSet::new();
        for scan in &crate_scans {
            for file in &scan.files {
                let hits = file.hits.get(key).copied().unwrap_or(0);
                if hits > 0 {
                    all_files.push((hits, file.relative_path.clone()));
                    // Prefer the module implementation over UI wiring that
                    // merely references the identifier.
                    let score = hits * 10
                        + if file.provides_scan_module { 1000 } else { 0 }
                        + if file.has_scan_fn { 200 } else { 0 }
                        + if scan.name == "asc-gui" { 0 } else { 50 };
                    if best
                        .as_ref()
                        .map(|(best_score, _, _, _)| score > *best_score)
                        .unwrap_or(true)
                    {
                        best = Some((score, hits, scan, file));
                    }
                }
                for test in &file.tests {
                    if test.files_modules.contains(key) {
                        tests.insert(format!("{}::{}", file.relative_path, test.name));
                    }
                }
            }
        }
        all_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let implementation = best.map(|(_score, _hits, scan, file)| ImplementationReport {
            crate_name: scan.name.clone(),
            path: file.relative_path.clone(),
            files: all_files.iter().map(|(_, path)| path.clone()).collect(),
            lines: file.line_count,
            stub: file.stub_marker,
        });
        let source_hits: usize = all_files.iter().map(|(hits, _)| *hits).sum();

        let mut module_notes = Vec::new();
        if observed_flag {
            module_notes.push("listed in docs/ANALYSIS.md module map".to_string());
        }
        if !observed_flag {
            module_notes.push("model-only module (not in the observed module map)".to_string());
        }
        if source_hits == 0 {
            module_notes.push("no crate references this identifier".to_string());
        } else if tests.is_empty() {
            module_notes.push("implementation has no test referencing this module".to_string());
        }

        let mut status = if source_hits == 0 {
            "missing".to_string()
        } else if implementation
            .as_ref()
            .map(|impl_| impl_.stub)
            .unwrap_or(false)
        {
            "stub".to_string()
        } else if tests.is_empty() {
            "partial".to_string()
        } else {
            "implemented".to_string()
        };
        let documented_status = manual.get(key).cloned();
        let mut status_from_docs = false;
        if status == "missing" {
            if let Some(documented) = &documented_status {
                if documented == "stub" || documented == "partial" {
                    // The document can identify a scaffold even when the
                    // crate does not yet reference the module identifier, but
                    // it never downgrades code that has real references/tests.
                    status = documented.clone();
                    status_from_docs = true;
                }
            }
        }
        if let Some(documented) = &documented_status {
            if status_from_docs {
                module_notes.push(format!(
                    "no source references; docs/PARITY.md marks this {documented}"
                ));
            } else if *documented == status {
                module_notes.push(format!("docs/PARITY.md agrees ({documented})"));
            } else {
                module_notes.push(format!(
                    "docs/PARITY.md says {documented}; source scan says {status}"
                ));
            }
        }

        modules.push(ModuleReport {
            id: key.clone(),
            variant,
            category,
            observed_in_analysis: observed_flag,
            implementation,
            tests: tests.into_iter().collect(),
            status,
            documented_status,
            source_hits,
            notes: module_notes,
        });
    }

    let summary = ParitySummary {
        modules: modules.len(),
        observed_in_analysis: modules.iter().filter(|m| m.observed_in_analysis).count(),
        implemented: modules.iter().filter(|m| m.status == "implemented").count(),
        partial: modules.iter().filter(|m| m.status == "partial").count(),
        stub: modules.iter().filter(|m| m.status == "stub").count(),
        missing: modules.iter().filter(|m| m.status == "missing").count(),
        crates: crates.len(),
        tests: crate_scans.iter().map(|scan| scan.test_count).sum(),
    };

    let mut notes = vec![
        "Status is derived heuristically from source references and test names; docs/PARITY.md table rows override it."
            .to_string(),
        "No proprietary source, symbols or assets are read; scanning is limited to this repository."
            .to_string(),
    ];
    if analysis_text.is_empty() {
        notes.push(format!(
            "docs/ANALYSIS.md was not found at {}; only model and source data were used.",
            options.analysis.display()
        ));
    }
    if model_keys.is_empty() {
        notes.push(
            "Could not derive module keys from asc-core/src/model.rs; observed identifiers only."
                .to_string(),
        );
    }

    Ok(ParityReport {
        schema: REPORT_SCHEMA,
        generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        product_version: crate::version::reference_version(&root.join("reference").join("asc"))
            .map(|version| version.to_string()),
        analysis: options.analysis.display().to_string(),
        crates_dir: options.crates.display().to_string(),
        modules,
        crates,
        summary,
        notes,
    })
}

pub fn write_report(report: &ParityReport, json_path: &Path, markdown_path: &Path) -> Result<()> {
    if let Some(parent) = json_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    if let Some(parent) = markdown_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut json = serde_json::to_string_pretty(report).context("serialising parity report")?;
    json.push('\n');
    fs::write(json_path, json).with_context(|| format!("writing {}", json_path.display()))?;
    fs::write(markdown_path, report.to_markdown())
        .with_context(|| format!("writing {}", markdown_path.display()))?;
    Ok(())
}

impl ParityReport {
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# AegisCare parity report\n\n");
        out.push_str(&format!("Generated: `{}`\n\n", self.generated_at));
        if let Some(version) = &self.product_version {
            out.push_str(&format!("Observed product version: `{version}`\n\n"));
        }
        out.push_str(&format!("Analysis: `{}`\n\n", self.analysis));
        out.push_str("## Summary\n\n");
        out.push_str("| Metric | Count |\n|---|---:|\n");
        out.push_str(&format!("| Modules | {} |\n", self.summary.modules));
        out.push_str(&format!(
            "| Observed in ANALYSIS.md | {} |\n",
            self.summary.observed_in_analysis
        ));
        out.push_str(&format!("| Implemented | {} |\n", self.summary.implemented));
        out.push_str(&format!("| Partial | {} |\n", self.summary.partial));
        out.push_str(&format!("| Stub | {} |\n", self.summary.stub));
        out.push_str(&format!("| Missing | {} |\n", self.summary.missing));
        out.push_str(&format!("| Crates scanned | {} |\n", self.summary.crates));
        out.push_str(&format!("| Test functions | {} |\n\n", self.summary.tests));

        out.push_str("## Modules\n\n");
        out.push_str("| Module | Observed | Category | Implementation | Tests | Status | Docs |\n");
        out.push_str("|---|---|---|---|---|---|---|\n");
        for module in &self.modules {
            let implementation = module
                .implementation
                .as_ref()
                .map(|impl_| format!("`{}`", escape_code(&impl_.path)))
                .unwrap_or_else(|| "—".to_string());
            let tests = if module.tests.is_empty() {
                "—".to_string()
            } else if module.tests.len() <= 2 {
                module
                    .tests
                    .iter()
                    .map(|test| format!("`{}`", escape_code(short_test(test))))
                    .collect::<Vec<_>>()
                    .join("<br>")
            } else {
                format!("{} (+{})", module.tests.len(), module.tests.len() - 1)
            };
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | **{}** | {} |\n",
                module.id,
                if module.observed_in_analysis {
                    "yes"
                } else {
                    "no"
                },
                module.category.as_deref().unwrap_or("—"),
                implementation,
                tests,
                module.status,
                module.documented_status.as_deref().unwrap_or("—")
            ));
        }
        out.push_str("\n## Crates\n\n");
        out.push_str("| Crate | Path | Files | Lines | Tests | Modules | Status |\n");
        out.push_str("|---|---|---:|---:|---:|---:|---|\n");
        for krate in &self.crates {
            out.push_str(&format!(
                "| `{}` | `{}` | {} | {} | {} | {} | {} |\n",
                krate.name,
                escape_code(&krate.path),
                krate.source_files,
                krate.lines,
                krate.test_count,
                krate.modules.len(),
                krate.status
            ));
        }
        out.push_str("\n## Notes\n\n");
        for note in &self.notes {
            out.push_str(&format!("- {note}\n"));
        }
        out
    }
}

fn short_test(test: &str) -> &str {
    test.rsplit("::").next().unwrap_or(test)
}

fn escape_code(value: &str) -> String {
    value.replace('`', "\\`").replace('\n', " ")
}

fn read_optional(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(err).with_context(|| format!("reading {}", path.display())),
    }
}

fn union_modules(observed: &[String], model: &BTreeSet<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for key in observed.iter().chain(model.iter()) {
        if seen.insert(key.clone()) {
            out.push(key.clone());
        }
    }
    out
}

pub fn parse_observed_modules(text: &str) -> Vec<String> {
    let regex = Regex::new(r"\bwm[A-Za-z][A-Za-z0-9]*\b").expect("module regex");
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for found in regex.find_iter(text) {
        let key = found.as_str().to_string();
        if seen.insert(key.clone()) {
            out.push(key);
        }
    }
    out
}

fn parse_model_modules(root: &Path) -> Result<(BTreeMap<String, String>, BTreeSet<String>)> {
    let model = root
        .join("crates")
        .join("asc-core")
        .join("src")
        .join("model.rs");
    let text = read_optional(&model)?;
    let regex =
        Regex::new(r#"Self::([A-Z][A-Za-z0-9]+)\s*=>\s*"(wm[A-Za-z0-9]+)""#).expect("model regex");
    let mut variants = BTreeMap::new();
    let mut keys = BTreeSet::new();
    for captures in regex.captures_iter(&text) {
        let variant = captures[1].to_string();
        let key = captures[2].to_string();
        variants.insert(key.clone(), variant);
        keys.insert(key);
    }
    Ok((variants, keys))
}

pub fn parse_manual_statuses(text: &str) -> BTreeMap<String, String> {
    let key_regex = Regex::new(r"\bwm[A-Za-z][A-Za-z0-9]*\b").expect("module regex");
    let mut statuses = BTreeMap::new();
    for line in text.lines() {
        if !line.contains('|') {
            continue;
        }
        let Some(found) = key_regex.find(line) else {
            continue;
        };
        let cells: Vec<&str> = line
            .split('|')
            .map(str::trim)
            .filter(|cell| !cell.is_empty())
            .collect();
        let status = cells.iter().rev().find_map(|cell| normalize_status(cell));
        if let Some(status) = status {
            statuses.insert(found.as_str().to_string(), status);
        }
    }
    statuses
}

fn normalize_status(cell: &str) -> Option<String> {
    let value = cell
        .trim_matches(|c: char| c.is_whitespace() || c == '`' || c == '*' || c == '_')
        .to_ascii_lowercase();
    if value.contains("not implemented") || value.contains("missing") || value == "planned" {
        Some("missing".to_string())
    } else if value.contains("stub") || value.contains("pending") || value.contains("not started") {
        Some("stub".to_string())
    } else if value.contains("partial") || value.contains("wip") || value.contains("in progress") {
        Some("partial".to_string())
    } else if value.contains("implemented")
        || value.contains("complete")
        || value.contains("verified")
    {
        Some("implemented".to_string())
    } else {
        None
    }
}

fn scan_crates(root: &Path, crates_dir: &Path, module_keys: &[String]) -> Result<Vec<CrateScan>> {
    if !crates_dir.is_dir() {
        bail!("crate directory not found: {}", crates_dir.display());
    }
    let mut dirs: Vec<_> = fs::read_dir(crates_dir)
        .with_context(|| format!("reading {}", crates_dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("reading {}", crates_dir.display()))?;
    dirs.sort_by_key(|entry| entry.file_name());

    let matchers = build_matchers(module_keys);
    let test_attr = Regex::new(r"#\[test\]").expect("test regex");
    let mut scans = Vec::new();
    for entry in dirs {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "xtask" {
            continue;
        }
        let src = path.join("src");
        if !src.is_dir() {
            continue;
        }
        let mut source_files = Vec::new();
        collect_rs_files(&src, &mut source_files)?;
        source_files.sort();
        let is_core = name == "asc-core";
        let mut files = Vec::new();
        let mut lines = 0usize;
        let mut test_count = 0usize;
        for file in &source_files {
            let text = match fs::read_to_string(file) {
                Ok(text) => text,
                Err(_) => continue,
            };
            let file_lines = text.lines().count();
            lines += file_lines;
            test_count += test_attr.find_iter(&text).count();
            if is_core {
                continue;
            }
            let split = text.find("#[cfg(test)]").unwrap_or(text.len());
            let (implementation, test_part) = text.split_at(split);
            let provides_scan_module = implementation.contains("impl ScanModule");
            let has_scan_fn =
                implementation.contains("fn scan(") || implementation.contains("fn fix(");
            let mut hits = BTreeMap::new();
            if !is_comment_heavy_stub(implementation) {
                for (key, matcher) in &matchers {
                    let count = implementation
                        .lines()
                        .filter(|line| {
                            let trimmed = line.trim_start();
                            !(trimmed.starts_with("//")
                                || trimmed.starts_with("/*")
                                || trimmed.starts_with('*'))
                                && matcher.is_match(line)
                        })
                        .count();
                    if count > 0 {
                        hits.insert(key.clone(), count);
                    }
                }
            }
            let tests = parse_test_hits(test_part, &matchers);
            files.push(FileScan {
                relative_path: path_to_slash(file.strip_prefix(root).unwrap_or(file)),
                hits,
                tests,
                line_count: file_lines,
                stub_marker: is_stub_text(&text),
                provides_scan_module,
                has_scan_fn,
            });
        }
        let stub = files.is_empty()
            || (files.iter().all(|file| file.stub_marker) && lines < 30)
            || (lines < 5 && files.iter().all(|file| file.hits.is_empty()));
        scans.push(CrateScan {
            name: name.clone(),
            relative_path: path_to_slash(path.strip_prefix(root).unwrap_or(&path)),
            files,
            source_files: source_files.len(),
            lines,
            test_count,
            stub,
        });
    }
    Ok(scans)
}

fn build_matchers(module_keys: &[String]) -> Vec<(String, Regex)> {
    module_keys
        .iter()
        .map(|key| {
            let variant = key.strip_prefix("wm").unwrap_or(key);
            let pattern = format!(r"\b(?:{}|{})\b", regex::escape(variant), regex::escape(key));
            (key.clone(), Regex::new(&pattern).expect("module matcher"))
        })
        .collect()
}

fn parse_test_hits(test_part: &str, matchers: &[(String, Regex)]) -> Vec<TestHit> {
    if test_part.is_empty() {
        return Vec::new();
    }
    let fn_regex = Regex::new(r"fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").expect("fn regex");
    let chunks: Vec<&str> = test_part.split("#[test]").skip(1).collect();
    let mut out = Vec::new();
    for chunk in chunks {
        // Stop at the next attribute that starts a new item would be nicer,
        // but chunks already end at the next #[test]; helper functions included
        // in the chunk are harmless for identification.
        let Some(captures) = fn_regex.captures(chunk) else {
            continue;
        };
        let name = captures[1].to_string();
        let mut files_modules = BTreeSet::new();
        for (key, matcher) in matchers {
            if matcher.is_match(chunk) {
                files_modules.insert(key.clone());
            }
        }
        out.push(TestHit {
            name,
            files_modules,
        });
    }
    out
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("reading {}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_rs_files(&path, out)?;
        } else if file_type.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("rs")
        {
            out.push(path);
        }
    }
    Ok(())
}

fn is_comment_heavy_stub(text: &str) -> bool {
    let meaningful = text
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with("//")
                && !line.starts_with("/*")
                && !line.starts_with('*')
        })
        .count();
    meaningful <= 1
}

fn is_stub_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("implementation pending")
        || lower.contains("todo!()")
        || lower.contains("unimplemented!()")
        || is_comment_heavy_stub(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, text).expect("write");
    }

    #[test]
    fn parses_observed_modules_in_order() {
        let text = "1. `wmMalwareRemoval`\n2. `wmJunkFilesClean`\nExtended: `wmReinforce` `wmMalwareRemoval`";
        assert_eq!(
            parse_observed_modules(text),
            vec!["wmMalwareRemoval", "wmJunkFilesClean", "wmReinforce"]
        );
    }

    #[test]
    fn parses_manual_status_table() {
        let text = "| Module | Impl | Tests | Status |\n|---|---|---|---|\n\
                    | `wmJunkFilesClean` | asc-clean | 3 | implemented |\n\
                    | `wmRegistryFix` | — | 0 | not implemented |\n\
                    | `wmPrivacySweep` | asc-privacy | 1 | WIP |\n";
        let statuses = parse_manual_statuses(text);
        assert_eq!(
            statuses.get("wmJunkFilesClean").map(String::as_str),
            Some("implemented")
        );
        assert_eq!(
            statuses.get("wmRegistryFix").map(String::as_str),
            Some("missing")
        );
        assert_eq!(
            statuses.get("wmPrivacySweep").map(String::as_str),
            Some("partial")
        );
    }

    #[test]
    fn builds_report_from_sources_and_manual_overrides() {
        let dir = tempfile::tempdir().expect("temp");
        let root = dir.path();
        write(
            &root.join("docs/ANALYSIS.md"),
            "# Module map\n1. `wmJunkFilesClean`\n2. `wmRegistryFix`\n",
        );
        write(
            &root.join("docs/PARITY.md"),
            "| Module | Status |\n|---|---|\n| `wmRegistryFix` | stub |\n",
        );
        write(
            &root.join("crates/asc-clean/src/lib.rs"),
            "use asc_core::ModuleId;\n\
             pub struct Junk;\n\
             impl Junk { pub fn id(&self) -> ModuleId { ModuleId::JunkFilesClean } }\n\
             #[cfg(test)]\nmod tests {\n  use super::*;\n  #[test]\n  fn junk_runs() { let _ = asc_core::ModuleId::JunkFilesClean; }\n}\n",
        );
        write(
            &root.join("crates/asc-clean/Cargo.toml"),
            "[package]\nname = \"asc-clean\"\n",
        );
        write(
            &root.join("crates/asc-registry/src/lib.rs"),
            "//! asc-registry (implementation pending)\n",
        );
        write(
            &root.join("crates/asc-core/src/model.rs"),
            "impl ModuleId {\n  pub fn key(self) -> &'static str {\n    match self {\n      Self::JunkFilesClean => \"wmJunkFilesClean\",\n      Self::RegistryFix => \"wmRegistryFix\",\n      _ => \"\",\n    }\n  }\n}\n",
        );
        let report = build_report(
            root,
            &ParityOptions {
                analysis: root.join("docs/ANALYSIS.md"),
                parity_doc: root.join("docs/PARITY.md"),
                crates: root.join("crates"),
            },
        )
        .expect("report");
        assert_eq!(report.summary.observed_in_analysis, 2);
        let junk = report
            .modules
            .iter()
            .find(|m| m.id == "wmJunkFilesClean")
            .expect("junk");
        assert!(junk.observed_in_analysis);
        assert_eq!(junk.status, "implemented");
        assert!(junk
            .implementation
            .as_ref()
            .expect("impl")
            .path
            .contains("asc-clean"));
        assert_eq!(junk.tests.len(), 1);

        let registry = report
            .modules
            .iter()
            .find(|m| m.id == "wmRegistryFix")
            .expect("registry");
        assert_eq!(registry.status, "stub");
        assert!(registry
            .notes
            .iter()
            .any(|note| note.contains("docs/PARITY.md")));

        let markdown = report.to_markdown();
        assert!(markdown.contains("wmJunkFilesClean"));
        assert!(markdown.contains("## Modules"));
        assert!(markdown.contains("## Crates"));
    }

    #[test]
    fn missing_crate_directory_is_actionable() {
        let dir = tempfile::tempdir().expect("temp");
        let error = build_report(
            dir.path(),
            &ParityOptions {
                analysis: dir.path().join("docs/ANALYSIS.md"),
                parity_doc: dir.path().join("docs/PARITY.md"),
                crates: dir.path().join("missing-crates"),
            },
        )
        .expect_err("must fail");
        assert!(error.to_string().contains("crate directory"));
    }
}
