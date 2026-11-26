//! `aegis clean`: scan the cleanable modules and apply their fixers.
//!
//! The command is dry-run by default. `--yes` is the only way to delete
//! anything; `--dry-run` always wins over `--yes`.

use asc_clean::{plan, Cleaner, CustomCleanOptions, DuplicatePolicy};
use asc_core::model::{FixAction, ModuleId, ProblemItem};
use asc_privacy::PrivacyCleaner;

use crate::cli::{CleanArgs, KeepPolicyArg};
use crate::commands::scan::{self, apply_module_fix, finish_fix_report};
use crate::commands::{err_unavailable, AppContext, CommandResult};
use crate::facade::{parse_module_selection, provider, DEFAULT_CLEAN_MODULES};
use crate::output::render_scan;

pub fn run(app: &AppContext, args: &CleanArgs) -> anyhow::Result<CommandResult> {
    if args.custom || args.large || args.duplicates {
        return run_custom(app, args);
    }
    run_named(app, "clean", args, DEFAULT_CLEAN_MODULES)
}

/// Parse `100MB`, `1.5 GB`, `524288000` into bytes.
pub(crate) fn parse_size(input: &str) -> anyhow::Result<u64> {
    let text = input.trim().replace(' ', "");
    let (number, multiplier) =
        if let Some(v) = text.strip_suffix("TB").or_else(|| text.strip_suffix("tb")) {
            (v, 1024u64.pow(4))
        } else if let Some(v) = text.strip_suffix("GB").or_else(|| text.strip_suffix("gb")) {
            (v, 1024u64.pow(3))
        } else if let Some(v) = text.strip_suffix("MB").or_else(|| text.strip_suffix("mb")) {
            (v, 1024u64.pow(2))
        } else if let Some(v) = text.strip_suffix("KB").or_else(|| text.strip_suffix("kb")) {
            (v, 1024u64)
        } else if let Some(v) = text.strip_suffix('B').or_else(|| text.strip_suffix('b')) {
            (v, 1)
        } else {
            (text.as_str(), 1)
        };
    let value: f64 = number
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid size {input:?}; use 100MB, 1.5GB or bytes"))?;
    if !value.is_finite() || value < 0.0 {
        anyhow::bail!("invalid size {input:?}");
    }
    Ok((value * multiplier as f64) as u64)
}

fn run_custom(app: &AppContext, args: &CleanArgs) -> anyhow::Result<CommandResult> {
    let dry_run = args.dry_run || !app.yes;
    let mut roots: Vec<std::path::PathBuf> = args
        .root
        .iter()
        .map(|p| app.paths.expand(&p.to_string_lossy()))
        .collect();
    if roots.is_empty() {
        roots.push(app.paths.user_profile.clone());
        roots.push(app.paths.data_dir.join("Desktop"));
    }
    roots.retain(|p| p.exists());
    if roots.is_empty() {
        anyhow::bail!("no existing --root to scan");
    }
    let roots_for_json = roots.clone();
    let mut options = CustomCleanOptions {
        roots,
        ..Default::default()
    };
    if let Some(size) = &args.min_large {
        options.min_large_bytes = parse_size(size)?;
    }
    if let Some(size) = &args.min_duplicate {
        options.min_duplicate_bytes = parse_size(size)?;
    }
    let plan = plan(&options);
    let policy = if let Some(path) = &args.keep_path {
        DuplicatePolicy::KeepPath(path.clone())
    } else {
        match args.keep {
            KeepPolicyArg::First => DuplicatePolicy::KeepFirst,
            KeepPolicyArg::Oldest => DuplicatePolicy::KeepOldest,
            KeepPolicyArg::Newest => DuplicatePolicy::KeepNewest,
        }
    };

    let mut fixed = 0u64;
    let mut failed = 0u64;
    let mut freed = 0u64;
    let mut errors: Vec<String> = Vec::new();
    if !dry_run {
        app.prepare_mutation()?;
    }
    let fix_ctx = app.fix_context(dry_run, !args.no_backup && app.config.backup_before_fix);
    if !args.large {
        let result = asc_clean::apply_duplicate_plan(&plan, policy, &fix_ctx);
        fixed += result.fixed;
        failed += result.failed;
        freed = freed.saturating_add(result.bytes_freed);
        errors.extend(result.errors);
    }
    if !args.duplicates {
        let result = asc_clean::delete_large(&plan.large, &fix_ctx);
        fixed += result.fixed;
        failed += result.failed;
        freed = freed.saturating_add(result.bytes_freed);
        errors.extend(result.errors);
    }

    let mut human = String::new();
    human.push_str(&format!(
        "{} {} - custom clean\n{}\nMode: {}\n\n",
        asc_core::APP_NAME,
        asc_core::APP_VERSION,
        asc_core::APP_TAGLINE,
        if dry_run {
            "DRY RUN (no changes; pass --yes to apply)"
        } else {
            "APPLY"
        }
    ));
    human.push_str(&format!(
        "Large files: {} ({})\nDuplicate groups: {} ({} copies, {} reclaimable)\nTotal reclaimable: {}\n",
        plan.large.len(),
        asc_core::util::human_size(plan.large.iter().map(|f| f.size).sum()),
        plan.duplicates.len(),
        plan.duplicates.iter().map(|g| g.files.len()).sum::<usize>(),
        asc_core::util::human_size(plan.duplicates.iter().map(|g| g.wasted_bytes()).sum()),
        asc_core::util::human_size(plan.total_reclaimable)
    ));
    for file in plan.large.iter().take(20) {
        human.push_str(&format!(
            "  large  {}  {}\n",
            asc_core::util::human_size(file.size),
            file.path.display()
        ));
    }
    for group in plan.duplicates.iter().take(20) {
        human.push_str(&format!(
            "  dup    {} x {}  {}\n",
            group.files.len(),
            asc_core::util::human_size(group.size),
            group
                .files
                .iter()
                .map(|f| f.path.display().to_string())
                .collect::<Vec<_>>()
                .join(" | ")
        ));
    }
    human.push_str(&format!(
        "\n{}: {} fixed, {} failed, {} reclaimed.\n",
        if dry_run { "Would fix" } else { "Fixed" },
        if dry_run {
            plan.large.len()
                + plan
                    .duplicates
                    .iter()
                    .map(|g| g.files.len().saturating_sub(1))
                    .sum::<usize>()
        } else {
            fixed as usize
        },
        failed,
        asc_core::util::human_size(if dry_run {
            plan.total_reclaimable
        } else {
            freed
        })
    ));
    if !errors.is_empty() {
        human.push_str(&format!("Warnings: {}\n", errors.join("; ")));
    }

    let json = serde_json::json!({
        "command": "clean --custom",
        "dry_run": dry_run,
        "roots": roots_for_json.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "large": plan.large.iter().map(|f| serde_json::json!({
            "path": f.path.display().to_string(), "size": f.size,
            "modified": f.modified.map(|m| m.to_rfc3339()),
        })).collect::<Vec<_>>(),
        "duplicate_groups": plan.duplicates.iter().map(|g| serde_json::json!({
            "size": g.size, "hash": g.hash,
            "files": g.files.iter().map(|f| serde_json::json!({
                "path": f.path.display().to_string(),
                "modified": f.modified.map(|m| m.to_rfc3339()),
                "hardlink_id": f.hardlink_id,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "total_reclaimable": plan.total_reclaimable,
        "fixed": fixed, "failed": failed, "bytes_freed": freed, "errors": errors,
    });
    Ok(CommandResult::ok(human, json))
}

/// Shared implementation for `clean` and `privacy clean`.
pub(crate) fn run_named(
    app: &AppContext,
    command: &str,
    args: &CleanArgs,
    default_modules: &[ModuleId],
) -> anyhow::Result<CommandResult> {
    let modules = parse_module_selection(&args.modules, default_modules)?;

    // Only modules with a real cleaner may run. Refuse the whole command rather
    // than silently cleaning a subset the caller did not ask for.
    for module in &modules {
        if !matches!(module, ModuleId::JunkFilesClean | ModuleId::PrivacySweep) {
            return Ok(err_unavailable(
                command,
                format!(
                    "clean module {} is not available in this build ({} API pending)",
                    module.key(),
                    provider(*module)
                ),
                serde_json::json!({
                    "provider": provider(*module),
                    "module": module.key(),
                    "requested": modules.iter().map(|m| m.key()).collect::<Vec<_>>(),
                }),
            ));
        }
    }

    let dry_run = args.dry_run || !app.yes;
    let outcome = scan::scan_modules(app, command, false, dry_run, modules.clone(), true);
    let mut payload = outcome.payload;

    let mut junk_items = Vec::new();
    let mut privacy_items = Vec::new();
    for result in &outcome.summary.results {
        for item in &result.items {
            if !is_cleanable(item) {
                continue;
            }
            match item.module {
                ModuleId::JunkFilesClean => junk_items.push(item.clone()),
                ModuleId::PrivacySweep => privacy_items.push(item.clone()),
                _ => {}
            }
        }
    }

    let backup = !args.no_backup && app.config.backup_before_fix;
    if !dry_run && (!junk_items.is_empty() || !privacy_items.is_empty()) {
        app.prepare_mutation()?;
    }
    let fix_ctx = app.fix_context(dry_run, backup);

    let mut fixed = 0u64;
    let mut failed = 0u64;
    let mut bytes_freed = 0u64;
    let mut backup_ids: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if !junk_items.is_empty() || !privacy_items.is_empty() {
        if !junk_items.is_empty() {
            match Cleaner::clean(&junk_items, &fix_ctx) {
                Ok(result) => {
                    fixed += result.fixed;
                    failed += result.failed;
                    bytes_freed = bytes_freed.saturating_add(result.bytes_freed);
                    if let Some(id) = &result.backup_id {
                        push_unique(&mut backup_ids, id.clone());
                    }
                    warnings.extend(result.errors.iter().take(5).cloned());
                    apply_module_fix(
                        &mut payload.modules,
                        ModuleId::JunkFilesClean,
                        result.fixed,
                        result.failed,
                        result.bytes_freed,
                    );
                    if !dry_run {
                        app.record_fix(&result);
                    }
                }
                Err(error) => {
                    failed += junk_items.len() as u64;
                    warnings.push(format!("junk cleaner failed: {error}"));
                }
            }
        }
        if !privacy_items.is_empty() {
            match PrivacyCleaner::clean(&privacy_items, &fix_ctx) {
                Ok(result) => {
                    fixed += result.fixed;
                    failed += result.failed;
                    bytes_freed = bytes_freed.saturating_add(result.bytes_freed);
                    if let Some(id) = &result.backup_id {
                        push_unique(&mut backup_ids, id.clone());
                    }
                    warnings.extend(result.errors.iter().take(5).cloned());
                    apply_module_fix(
                        &mut payload.modules,
                        ModuleId::PrivacySweep,
                        result.fixed,
                        result.failed,
                        result.bytes_freed,
                    );
                    if !dry_run {
                        app.record_fix(&result);
                    }
                }
                Err(error) => {
                    failed += privacy_items.len() as u64;
                    warnings.push(format!("privacy cleaner failed: {error}"));
                }
            }
        }
    }

    for warning in warnings {
        if !payload.summary.warnings.contains(&warning) {
            payload.summary.warnings.push(warning);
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
    // Keep the scan status when a module could not run at all.
    if payload.summary.unavailable_count > 0 && !dry_run {
        payload.summary.status = "partial".into();
    }

    let human = render_scan(&payload, app.edition.badge(), &app.config.language);
    let json = serde_json::to_value(&payload)?;
    Ok(CommandResult::ok(human, json))
}

fn is_cleanable(item: &ProblemItem) -> bool {
    if !item.fixable || matches!(item.action, FixAction::Noop) {
        return false;
    }
    if item.metadata.get("report_only").map(String::as_str) == Some("1") {
        return false;
    }
    // The default PrivacyCleaner policy refuses passwords/bookmarks unless the
    // caller explicitly selects them. They are not part of this command.
    if item.metadata.contains_key("sensitive") {
        return false;
    }
    matches!(
        item.module,
        ModuleId::JunkFilesClean | ModuleId::PrivacySweep
    )
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !values.contains(&value) {
        values.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::model::{ProblemItem, Risk};

    #[test]
    fn sensitive_and_report_only_items_are_not_cleaned_by_default() {
        let mut password = ProblemItem::new(ModuleId::PrivacySweep, "passwords")
            .with_action(FixAction::DeleteFile)
            .with_risk(Risk::High);
        password.fixable = true;
        password
            .metadata
            .insert("sensitive".into(), "password".into());
        assert!(!is_cleanable(&password));

        let mut report =
            ProblemItem::new(ModuleId::PrivacySweep, "cache").with_action(FixAction::Noop);
        report.fixable = false;
        report.metadata.insert("report_only".into(), "1".into());
        assert!(!is_cleanable(&report));

        let junk =
            ProblemItem::new(ModuleId::JunkFilesClean, "temp").with_action(FixAction::DeleteFile);
        assert!(is_cleanable(&junk));
    }
}

#[cfg(test)]
mod custom_tests {
    use super::parse_size;

    #[test]
    fn parses_size_suffixes() {
        assert_eq!(parse_size("100MB").unwrap(), 100 * 1024 * 1024);
        assert_eq!(parse_size("1.5 GB").unwrap(), 1610612736);
        assert_eq!(parse_size("2kb").unwrap(), 2048);
        assert_eq!(parse_size("42").unwrap(), 42);
    }

    #[test]
    fn rejects_invalid_sizes() {
        assert!(parse_size("abc").is_err());
        assert!(parse_size("-1MB").is_err());
    }
}
