//! One module per command area.

pub mod clean;
pub mod doctor;
pub mod gui;
pub mod monitor;
pub mod optimize;
pub mod privacy;
pub mod registry;
pub mod report;
pub mod scan;
pub mod service;
pub mod startup;
pub mod surfing;
pub mod tray;
pub mod update;

pub(crate) use crate::facade::AppContext;
pub(crate) use crate::output::CommandResult;

use crate::cli::{Cli, Command};
use serde_json::Value;

pub fn dispatch(cli: &Cli, app: &AppContext) -> anyhow::Result<CommandResult> {
    match &cli.command {
        Command::Scan(args) => scan::run(app, args),
        Command::Clean(args) => clean::run(app, args),
        Command::Optimize(args) => optimize::run(app, args),
        Command::Registry { command } => registry::run(app, command),
        Command::Privacy { command } => privacy::run(app, command),
        Command::Startup { command } => startup::run(app, command),
        Command::Monitor(args) => monitor::run(app, args),
        Command::Service { command } => service::run(app, command),
        Command::Tray(args) => tray::run(app, args),
        Command::Update { command } => update::run(app, command),
        Command::Surfing { command } => surfing::run(app, command),
        Command::Gui(args) => gui::run(app, args),
        Command::Report(args) => report::run(app, args),
        Command::Doctor => doctor::run(app),
    }
}

pub(crate) fn err_unavailable(
    command: &str,
    message: impl Into<String>,
    extra: Value,
) -> CommandResult {
    CommandResult::unavailable(command, message, extra)
}
