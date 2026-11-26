//! `aegis` command-line surface for the AegisCare clean-room rebuild.
//!
//! The crate is split into a composition root ([`facade`]), command modules
//! ([`commands`]), clap definitions ([`cli`]) and stable rendering
//! ([`output`]). Tests exercise the same [`execute`] entry point as the
//! binary, so parsing, dry-run defaults and JSON shape are covered without
//! spawning processes.

pub mod cli;
pub mod commands;
pub mod facade;
pub mod output;

use std::ffi::OsString;

use clap::Parser;
use serde_json::{json, Value};

pub use cli::Cli;
pub use facade::AppContext;

/// Successful command.
pub const EXIT_OK: i32 = 0;
/// Runtime failure (missing file, I/O error, invalid manifest, ...).
pub const EXIT_ERROR: i32 = 1;
/// clap usage error (also returned by clap itself).
pub const EXIT_USAGE: i32 = 2;
/// The command or module is present in the contract but not in this build.
pub const EXIT_UNAVAILABLE: i32 = 3;

/// Captured result of one invocation. `json` is always populated for commands
/// (clap help/version uses `Value::Null`).
#[derive(Debug, Clone)]
pub struct ExecuteOutcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub json: Value,
}

/// Parse and execute arguments without writing to the process stdout/stderr.
/// This is the testable core behind [`run_with_args`].
pub fn execute<I, S>(args: I) -> ExecuteOutcome
where
    I: IntoIterator<Item = S>,
    S: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = error.exit_code();
            let text = error.render().to_string();
            let (stdout, stderr) = if error.use_stderr() {
                (String::new(), text)
            } else {
                (text, String::new())
            };
            return ExecuteOutcome {
                code,
                stdout,
                stderr,
                json: Value::Null,
            };
        }
    };

    let json_mode = cli.json;
    let command = cli.command.name().to_string();
    let app = match AppContext::from_cli(&cli) {
        Ok(app) => app,
        Err(error) => {
            return error_outcome(&command, format!("{error:#}"), json_mode);
        }
    };

    match commands::dispatch(&cli, &app) {
        Ok(result) => {
            let stdout = if json_mode {
                format!("{}\n", output::json_pretty(&result.json))
            } else if result.human.is_empty() {
                String::new()
            } else if result.human.ends_with('\n') {
                result.human
            } else {
                format!("{}\n", result.human)
            };
            ExecuteOutcome {
                code: result.code,
                stdout,
                stderr: String::new(),
                json: result.json,
            }
        }
        Err(error) => error_outcome(&command, format!("{error:#}"), json_mode),
    }
}

fn error_outcome(command: &str, message: String, json_mode: bool) -> ExecuteOutcome {
    let json = json!({
        "summary": {
            "command": command,
            "status": "error",
        },
        "modules": [],
        "items": [],
        "error": message,
    });
    if json_mode {
        ExecuteOutcome {
            code: EXIT_ERROR,
            stdout: format!("{}\n", output::json_pretty(&json)),
            stderr: String::new(),
            json,
        }
    } else {
        ExecuteOutcome {
            code: EXIT_ERROR,
            stdout: String::new(),
            stderr: format!("{} {command}: error: {message}\n", asc_core::APP_NAME),
            json,
        }
    }
}

/// Parse `args`, run the command and print its output. Returns the process
/// exit code; `main` forwards it to `std::process::exit`.
pub fn run_with_args<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<OsString> + Clone,
{
    let outcome = execute(args);
    print!("{}", outcome.stdout);
    if !outcome.stdout.is_empty() && !outcome.stdout.ends_with('\n') {
        println!();
    }
    eprint!("{}", outcome.stderr);
    if !outcome.stderr.is_empty() && !outcome.stderr.ends_with('\n') {
        eprintln!();
    }
    outcome.code
}

/// Short alias used by the binary.
pub fn main_entry() -> i32 {
    run_with_args(std::env::args_os())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> ExecuteOutcome {
        execute(args.iter().copied())
    }

    #[test]
    fn version_is_rendered_by_clap() {
        let outcome = run(&["aegis", "--version"]);
        assert_eq!(outcome.code, 0);
        assert_eq!(outcome.stdout.trim(), "aegis 1.0.0");
        assert!(outcome.stderr.is_empty());

        // The old binary name is a compatibility alias for the same command.
        let alias = run(&["asc", "--version"]);
        assert_eq!(alias.code, 0);
        assert_eq!(alias.stdout.trim(), "aegis 1.0.0");
    }

    #[test]
    fn usage_errors_exit_two() {
        let outcome = run(&["asc", "scan", "--modules"]);
        assert_eq!(outcome.code, EXIT_USAGE);
        assert!(!outcome.stderr.is_empty());
    }

    #[test]
    fn json_mode_emits_only_json() {
        let outcome = run(&["asc", "--json", "service", "install"]);
        assert_eq!(outcome.code, EXIT_UNAVAILABLE);
        assert!(outcome.stderr.is_empty());
        let value: Value = serde_json::from_str(&outcome.stdout).expect("valid JSON");
        assert_eq!(value["summary"]["status"], "unavailable");
        assert_eq!(outcome.json, value);
    }
}
