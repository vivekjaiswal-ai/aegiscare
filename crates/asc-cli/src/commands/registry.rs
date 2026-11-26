//! `aegis registry scan|fix|defrag`.
//!
//! The scanner and fixer live in `asc-registry`. Scans and fixes use the same
//! `ScanEngine` pipeline as a normal scan; the `.reg` backup is written by the
//! module when `FixContext::backup` is set.

use asc_core::model::ModuleId;

use crate::cli::RegistryCommand;
use crate::commands::scan::{self, scan_and_fix_modules};
use crate::commands::{AppContext, CommandResult};
use crate::output::render_scan;

pub fn run(app: &AppContext, command: &RegistryCommand) -> anyhow::Result<CommandResult> {
    match command {
        RegistryCommand::Scan(args) => {
            let outcome = scan::scan_modules(
                app,
                "registry scan",
                args.deep,
                args.dry_run,
                vec![ModuleId::RegistryFix],
                true,
            );
            let mut payload = outcome.payload;
            payload.summary.dry_run = args.dry_run;
            let human = render_scan(&payload, app.edition.badge(), &app.config.language);
            let json = serde_json::to_value(&payload)?;
            Ok(CommandResult::ok(human, json))
        }
        RegistryCommand::Fix(args) => {
            let dry_run = args.dry_run || !app.yes;
            let backup = !args.no_backup && app.config.backup_before_fix;
            let outcome = scan_and_fix_modules(
                app,
                "registry fix",
                false,
                dry_run,
                vec![ModuleId::RegistryFix],
                backup,
                true,
            )?;
            let human = render_scan(&outcome.payload, app.edition.badge(), &app.config.language);
            let json = serde_json::to_value(&outcome.payload)?;
            Ok(CommandResult::ok(human, json))
        }
        RegistryCommand::Defrag(args) => {
            let dry_run = args.dry_run || !app.yes;
            let outcome = scan_and_fix_modules(
                app,
                "registry defrag",
                true,
                dry_run,
                vec![ModuleId::RegistryDefrag],
                true,
                true,
            )?;
            let human = render_scan(&outcome.payload, app.edition.badge(), &app.config.language);
            let json = serde_json::to_value(&outcome.payload)?;
            Ok(CommandResult::ok(human, json))
        }
    }
}
