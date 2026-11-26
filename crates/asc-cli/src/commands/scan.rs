//! `aegis scan`: run the module pipeline and render a stable report.
//!
//! The same scanner/report pipeline is reused by `clean`, `privacy scan` and
//! registry so module selection and the JSON shape stay consistent. Every
//! module is available to every user; there are no edition gates.

use asc_core::model::{FixAction, ModuleId, ProblemItem, ScanSummary};

use crate::cli::ScanArgs;
use crate::commands::{AppContext, CommandResult};
use crate::facade::{parse_module_selection, DEFAULT_SCAN_MODULES};
use crate::output::{
    module_report, render_scan, ItemView, ModuleReport, ScanPayload, SummaryReport,
};

pub(crate) struct ScanOutcome {
    pub summary: ScanSummary,
    pub payload: ScanPayload,
}

pub(crate) struct FixOutcome {
    pub payload: ScanPayload,
}

pub fn run(app: &AppContext, args: &ScanArgs) -> anyhow::Result<CommandResult> {
    let modules = parse_module_selection(&args.modules, DEFAULT_SCAN_MODULES)?;
    let outcome = scan_modules(app, "scan", args.deep, args.dry_run, modules, true);
    let human = render_scan(&outcome.payload, app.edition.badge(), &app.config.language);
    let json = serde_json::to_value(&outcome.payload)?;
    Ok(CommandResult::ok(human, json))
}

/// Run the engine and build the JSON/human payload.
pub(crate) fn scan_modules(
    app: &AppContext,
    command: &str,
    deep: bool,
    dry_run: bool,
    modules: Vec<ModuleId>,
    record: bool,
) -> ScanOutcome {
    let ctx = app.scan_context(deep, dry_run, modules);
    let mut engine = app.build_engine(ctx);
    let summary = engine.scan_all();
    if record && !dry_run {
        let _ = app.record_scan(&summary);
    }
    let payload = payload_from_summary(app, command, &summary);
    ScanOutcome { summary, payload }
}

/// Scan, then apply the module fixers through the same engine.
///
/// This path is used by `registry fix`, `registry defrag` and `optimize`.
/// The scan is always executed read-only; only the `fix` call receives the
/// dry-run/backup policy. A dry-run reports how many fixable items each module
/// would handle even though the module fixer itself performs no work.
pub(crate) fn scan_and_fix_modules(
    app: &AppContext,
    command: &str,
    deep: bool,
    dry_run: bool,
    modules: Vec<ModuleId>,
    backup: bool,
    record: bool,
) -> anyhow::Result<FixOutcome> {
    let ctx = app.scan_context(deep, true, modules);
    let mut engine = app.build_engine(ctx);
    let summary = engine.scan_all();
    if record && !dry_run {
        let _ = app.record_scan(&summary);
    }

    let all_items: Vec<ProblemItem> = summary
        .results
        .iter()
        .flat_map(|result| result.items.iter().cloned())
        .filter(|item| item.fixable && !matches!(&item.action, FixAction::Noop))
        .collect();
    let allowed_items: Vec<ProblemItem> = all_items.clone();

    let fix_ctx = app.fix_context(dry_run, backup);
    if !dry_run && !allowed_items.is_empty() {
        app.prepare_mutation()?;
    }
    let fixes = if allowed_items.is_empty() {
        Vec::new()
    } else {
        engine.fix(&allowed_items, &fix_ctx)
    };

    let mut payload = payload_from_summary(app, command, &summary);
    payload.summary.dry_run = dry_run;

    let mut fixed = 0u64;
    let mut failed = 0u64;
    let mut bytes_freed = 0u64;
    let mut backup_ids: Vec<String> = Vec::new();
    for result in &fixes {
        let planned: Vec<&ProblemItem> = allowed_items
            .iter()
            .filter(|item| item.module == result.module)
            .collect();
        let planned_bytes: u64 = planned.iter().map(|item| item.size).sum();
        let (module_fixed, module_failed, module_bytes) = if dry_run {
            (planned.len() as u64, 0, planned_bytes)
        } else {
            (result.fixed, result.failed, result.bytes_freed)
        };
        fixed += module_fixed;
        failed += module_failed;
        bytes_freed = bytes_freed.saturating_add(module_bytes);
        apply_module_fix(
            &mut payload.modules,
            result.module,
            module_fixed,
            module_failed,
            module_bytes,
        );
        if let Some(id) = &result.backup_id {
            if !backup_ids.contains(id) {
                backup_ids.push(id.clone());
            }
        }
        for error in result.errors.iter().take(5) {
            payload
                .summary
                .warnings
                .push(format!("{}: {error}", result.module.key()));
        }
        if !dry_run {
            app.record_fix(result);
        }
    }

    finish_fix_report(
        &mut payload,
        dry_run,
        fixed,
        failed,
        bytes_freed,
        backup_ids,
    );
    Ok(FixOutcome { payload })
}

/// Turn a `ScanSummary` into the flattened JSON shape.
pub(crate) fn payload_from_summary(
    app: &AppContext,
    command: &str,
    summary: &ScanSummary,
) -> ScanPayload {
    let mut report = SummaryReport::new(command);
    report.deep = summary.deep;
    report.module_count = summary.results.len();
    report.problems = summary.total_problems;
    report.bytes = summary.total_bytes;
    report.duration_ms = summary
        .results
        .iter()
        .map(|result| result.duration_ms)
        .sum();
    report.started_at = Some(summary.started_at.to_rfc3339());
    report.finished_at = Some(summary.finished_at.to_rfc3339());

    let mut modules = Vec::with_capacity(summary.results.len());
    let mut items = Vec::new();
    let mut errors = 0usize;
    for result in &summary.results {
        let info = app.module_info(result.module);
        let module = module_report(result, info.available, &info.provider);
        if module.status == "unavailable" {
            report
                .unavailable
                .push(format!("{} ({})", module.id, module.provider));
        } else if module.status == "error" {
            errors += 1;
            report.warnings.push(format!(
                "{} failed: {}",
                module.id,
                module.error.as_deref().unwrap_or("unknown error")
            ));
        }
        if info.available && module.status != "unavailable" {
            report.available_count += 1;
        }
        items.extend(result.items.iter().map(ItemView::from_problem));
        modules.push(module);
    }
    report.unavailable_count = report.unavailable.len();
    if let Some(note) = app.reference_note() {
        report.warnings.push(note);
    }
    report.status = if report.unavailable_count > 0 || errors > 0 {
        "partial".into()
    } else {
        "ok".into()
    };

    ScanPayload::new(report, modules, items)
}

/// Mark a scan payload as a dry run/apply and add fix totals.
pub(crate) fn finish_fix_report(
    payload: &mut ScanPayload,
    dry_run: bool,
    fixed: u64,
    failed: u64,
    bytes_freed: u64,
    backup_ids: Vec<String>,
) {
    payload.summary.dry_run = dry_run;
    payload.summary.fixed = fixed;
    payload.summary.failed = failed;
    payload.summary.bytes_freed = bytes_freed;
    payload.summary.backup_ids = backup_ids;
    payload.summary.status = if dry_run {
        "dry_run".into()
    } else if failed > 0 {
        "partial".into()
    } else {
        "applied".into()
    };
}

/// Apply per-module fix counters to the module table.
pub(crate) fn apply_module_fix(
    modules: &mut [ModuleReport],
    module: ModuleId,
    fixed: u64,
    failed: u64,
    bytes_freed: u64,
) {
    if let Some(row) = modules.iter_mut().find(|row| row.id == module.key()) {
        row.fixed += fixed;
        row.failed += failed;
        row.bytes_freed = row.bytes_freed.saturating_add(bytes_freed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facade::provider;
    use asc_core::model::ScanResult;

    #[test]
    fn module_report_marks_the_provider_gate() {
        let result = ScanResult {
            module: ModuleId::RegistryFix,
            items: Vec::new(),
            problems: 0,
            bytes: 0,
            duration_ms: 0,
            deep: false,
            error: Some(
                "wmRegistryFix is not available in this build (asc-registry API pending)".into(),
            ),
        };
        let report = module_report(&result, false, provider(ModuleId::RegistryFix));
        assert_eq!(report.status, "unavailable");
        assert_eq!(report.provider, "asc-registry");
        assert!(!report.available);
    }
}
