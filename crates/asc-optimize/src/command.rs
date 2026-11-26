//! Command specs and bounded execution helpers.
//!
//! The optimizer never builds a shell string. Windows tools receive an argv
//! array with a drive that passed [`sanitize_drive`], and every external
//! mutation is gated by `allow_system_commands`, dry-run and a timeout.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use asc_core::{AscError, Result};

/// A program plus argv, optionally with data for stdin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            stdin: None,
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn with_stdin(mut self, input: impl Into<String>) -> Self {
        self.stdin = Some(input.into());
        self
    }

    /// Human-readable representation used in logs and metadata.
    pub fn display(&self) -> String {
        let mut out = quote_if_needed(&self.program);
        for arg in &self.args {
            out.push(' ');
            out.push_str(&quote_if_needed(arg));
        }
        out
    }

    pub fn to_command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.args);
        command
    }
}

fn quote_if_needed(value: &str) -> String {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        format!("\"{value}\"")
    } else {
        value.to_string()
    }
}

/// Outcome of a bounded child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutcome {
    pub success: bool,
    pub code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Run a command with a hard timeout. Output is drained by reader threads so a
/// chatty child cannot fill the pipe and deadlock the wait loop.
pub fn run_with_timeout(spec: &CommandSpec, timeout: Duration) -> Result<CommandOutcome> {
    let mut command = spec.to_command();
    command
        .stdin(if spec.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|e| AscError::Other(format!("failed to start {}: {e}", spec.program)))?;

    if let Some(input) = &spec.stdin {
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(input.as_bytes());
        }
    }

    let stdout = child.stdout.take().map(|mut stream| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            buf
        })
    });
    let stderr = child.stderr.take().map(|mut stream| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            buf
        })
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AscError::Other(format!(
                    "waiting for {} failed: {e}",
                    spec.program
                )));
            }
        }
    };

    let stdout = stdout
        .and_then(|handle| handle.join().ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let stderr = stderr
        .and_then(|handle| handle.join().ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();

    Ok(CommandOutcome {
        success: status.map(|s| s.success()).unwrap_or(false),
        code: status.and_then(|s| s.code()),
        timed_out: status.is_none(),
        stdout,
        stderr,
    })
}

/// Accept `C:`, `c:\` or `C:\` and return the canonical `C:` form. Anything
/// else (extra characters, path separators after the drive) is rejected so a
/// forged scan item cannot inject command arguments.
pub fn sanitize_drive(input: &str) -> Option<String> {
    let trimmed = input.trim().trim_end_matches('\\');
    let mut chars = trimmed.chars();
    let letter = chars.next()?;
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    if chars.next() != Some(':') || chars.next().is_some() {
        return None;
    }
    Some(format!("{}:", letter.to_ascii_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_drive_letters() {
        assert_eq!(sanitize_drive("C:").as_deref(), Some("C:"));
        assert_eq!(sanitize_drive(r"c:\").as_deref(), Some("C:"));
        assert_eq!(sanitize_drive(" D: ").as_deref(), Some("D:"));
        assert_eq!(sanitize_drive(r"C:\Windows"), None);
        assert_eq!(sanitize_drive("C: & del *"), None);
        assert_eq!(sanitize_drive("CC:"), None);
        assert_eq!(sanitize_drive("1:"), None);
    }

    #[test]
    fn command_spec_keeps_argv_separate() {
        let spec = CommandSpec::new("defrag.exe")
            .arg("C:")
            .arg("/O")
            .with_stdin("Y\n");
        assert_eq!(spec.args, vec!["C:", "/O"]);
        assert_eq!(spec.display(), "defrag.exe C: /O");
        assert_eq!(spec.stdin.as_deref(), Some("Y\n"));
    }
}
