//! `aegis privacy scan|clean`: browser/shell trace sweep.

use asc_core::model::ModuleId;

use crate::cli::{CleanArgs, PrivacyCommand};
use crate::commands::scan;
use crate::commands::{AppContext, CommandResult};
use crate::output::render_scan;

pub fn run(app: &AppContext, command: &PrivacyCommand) -> anyhow::Result<CommandResult> {
    match command {
        PrivacyCommand::Scan(args) => {
            let outcome = scan::scan_modules(
                app,
                "privacy scan",
                false,
                args.dry_run,
                vec![ModuleId::PrivacySweep],
                true,
            );
            let mut payload = outcome.payload;
            payload.summary.dry_run = args.dry_run;
            let human = render_scan(&payload, app.edition.badge(), &app.config.language);
            let json = serde_json::to_value(&payload)?;
            Ok(CommandResult::ok(human, json))
        }
        PrivacyCommand::Clean(args) => {
            let clean_args = CleanArgs {
                dry_run: args.dry_run,
                no_backup: args.no_backup,
                modules: vec!["privacy".into()],
                custom: false,
                large: false,
                duplicates: false,
                min_large: None,
                min_duplicate: None,
                root: Vec::new(),
                keep: crate::cli::KeepPolicyArg::First,
                keep_path: None,
            };
            crate::commands::clean::run_named(
                app,
                "privacy clean",
                &clean_args,
                &[ModuleId::PrivacySweep],
            )
        }
    }
}
