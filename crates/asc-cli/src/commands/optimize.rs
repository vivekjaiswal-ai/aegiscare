//! `aegis optimize --ram|--internet|--disk|--system`.
//!
//! All five optimizer modules are scan modules and only mutate through
//! `ScanModule::fix`, so the command reuses the scan/fix engine. `--disk`
//! targets disk optimization (`wmDiskDefrag`); the disk-health advisor
//! (`wmDiskCheck`) is part of `aegis scan` and its fixer requires explicit
//! consent.

use asc_core::model::ModuleId;

use crate::cli::OptimizeArgs;
use crate::commands::scan::scan_and_fix_modules;
use crate::commands::{AppContext, CommandResult};
use crate::output::render_scan;

pub fn run(app: &AppContext, args: &OptimizeArgs) -> anyhow::Result<CommandResult> {
    let dry_run = args.dry_run || !app.yes;
    let modules = requested_modules(args);
    let outcome = scan_and_fix_modules(
        app,
        "optimize",
        false,
        dry_run,
        modules,
        app.config.backup_before_fix,
        true,
    )?;
    let human = render_scan(&outcome.payload, app.edition.badge(), &app.config.language);
    let json = serde_json::to_value(&outcome.payload)?;
    Ok(CommandResult::ok(human, json))
}

fn requested_modules(args: &OptimizeArgs) -> Vec<ModuleId> {
    let mut out = Vec::new();
    if args.ram {
        out.push(ModuleId::RamClean);
    }
    if args.internet {
        out.push(ModuleId::InternetBoost);
    }
    if args.disk {
        out.push(ModuleId::DiskDefrag);
    }
    if args.system {
        out.push(ModuleId::SystemOptimization);
    }
    if out.is_empty() {
        out.extend([
            ModuleId::RamClean,
            ModuleId::InternetBoost,
            ModuleId::DiskDefrag,
            ModuleId::SystemOptimization,
        ]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_selection_is_all_optimizers() {
        let args = OptimizeArgs {
            ram: false,
            internet: false,
            disk: false,
            system: false,
            dry_run: true,
        };
        assert_eq!(requested_modules(&args).len(), 4);
        let ram = OptimizeArgs { ram: true, ..args };
        assert_eq!(requested_modules(&ram), vec![ModuleId::RamClean]);
        let disk = OptimizeArgs { disk: true, ..ram };
        assert_eq!(
            requested_modules(&disk),
            vec![ModuleId::RamClean, ModuleId::DiskDefrag]
        );
    }
}
