//! `aegis service install|uninstall|run|console`.
//!
//! `AegisService` is still a work in progress. When it lands, `install` must be
//! dry-run by default, `console` should forward `--max-ticks`, and `run` should
//! call the platform service dispatcher (foreground scheduler on Linux).

use crate::cli::ServiceCommand;
use crate::commands::{err_unavailable, AppContext, CommandResult};

pub fn run(app: &AppContext, command: &ServiceCommand) -> anyhow::Result<CommandResult> {
    let name = format!("service {}", command.name());
    let (dry_run, max_ticks) = match command {
        ServiceCommand::Install(args) => (args.dry_run || !app.yes, None),
        ServiceCommand::Uninstall(args) => (args.dry_run || !app.yes, None),
        ServiceCommand::Run => (false, None),
        ServiceCommand::Console(args) => (false, args.max_ticks),
    };
    let message = format!(
        "{name} is not available in this build (AegisService API pending); \
         no service state was changed"
    );
    Ok(err_unavailable(
        &name,
        message,
        serde_json::json!({
            "provider": "AegisService",
            "dry_run": dry_run,
            "max_ticks": max_ticks,
        }),
    ))
}
