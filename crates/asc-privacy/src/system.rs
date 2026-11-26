//! System actions: DNS cache flush, clipboard clear and the small set of
//! registry MRU keys owned by the privacy sweep.
//!
//! DNS flushing is implemented on Windows, Linux and macOS. A report only
//! claims success when a flush command actually succeeded; unavailable tools
//! and non-zero exits are reported verbatim. The clipboard and registry
//! helpers remain Windows-only and report a simulation elsewhere.

use serde::{Deserialize, Serialize};

use asc_core::{AscError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemActionReport {
    pub action: String,
    pub performed: bool,
    pub simulated: bool,
    pub message: String,
}

impl SystemActionReport {
    fn new(action: &str, performed: bool, simulated: bool, message: impl Into<String>) -> Self {
        Self {
            action: action.to_string(),
            performed,
            simulated,
            message: message.into(),
        }
    }
}

/// One command in a DNS flush plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsFlushCommand {
    pub program: String,
    pub args: Vec<String>,
    /// Timeout hint for callers that wrap the command (seconds).
    pub timeout_secs: u64,
}

impl DnsFlushCommand {
    fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
            timeout_secs: 15,
        }
    }

    pub fn display(&self) -> String {
        if self.args.is_empty() {
            self.program.clone()
        } else {
            format!("{} {}", self.program, self.args.join(" "))
        }
    }
}

/// The DNS flush sequence for an OS name (`linux`, `macos`, `windows`).
pub fn dns_flush_plan(os: &str) -> Vec<DnsFlushCommand> {
    match os {
        "windows" => vec![DnsFlushCommand::new("ipconfig", &["/flushdns"])],
        "linux" => vec![
            DnsFlushCommand::new("resolvectl", &["flush-caches"]),
            DnsFlushCommand::new("systemd-resolve", &["--flush-caches"]),
            DnsFlushCommand::new("nscd", &["-i", "hosts"]),
        ],
        "macos" => vec![
            DnsFlushCommand::new("dscacheutil", &["-flushcache"]),
            DnsFlushCommand::new("killall", &["-HUP", "mDNSResponder"]),
        ],
        _ => Vec::new(),
    }
}

/// The DNS flush sequence for the running host.
pub fn dns_flush_commands() -> Vec<DnsFlushCommand> {
    dns_flush_plan(std::env::consts::OS)
}

#[derive(Debug, Clone)]
struct DnsCommandOutcome {
    success: bool,
    detail: String,
}

/// Execute a plan and return an honest report. All commands are attempted so
/// Linux can fall back from `resolvectl` to `nscd`, and macOS can flush both
/// the directory cache and the mDNS responder.
fn execute_dns_plan<F>(plan: &[DnsFlushCommand], mut runner: F) -> SystemActionReport
where
    F: FnMut(&DnsFlushCommand) -> std::io::Result<DnsCommandOutcome>,
{
    if plan.is_empty() {
        return SystemActionReport::new(
            "dns_flush",
            false,
            true,
            format!(
                "no DNS flush command is available on {}",
                std::env::consts::OS
            ),
        );
    }

    let mut succeeded = Vec::new();
    let mut failures = Vec::new();
    for command in plan {
        match runner(command) {
            Ok(outcome) if outcome.success => succeeded.push(command.display()),
            Ok(outcome) => {
                let detail = outcome.detail.trim();
                failures.push(if detail.is_empty() {
                    format!("{} failed", command.display())
                } else {
                    format!("{}: {detail}", command.display())
                });
            }
            Err(error) => failures.push(format!("{} unavailable: {error}", command.display())),
        }
    }

    if succeeded.is_empty() {
        SystemActionReport::new(
            "dns_flush",
            false,
            false,
            format!("DNS cache flush failed ({})", failures.join("; ")),
        )
    } else {
        let mut message = format!("DNS resolver cache flushed via {}", succeeded.join(", "));
        if !failures.is_empty() {
            message.push_str(&format!("; ignored: {}", failures.join("; ")));
        }
        SystemActionReport::new("dns_flush", true, false, message)
    }
}

/// Flush the host DNS resolver cache.
pub fn flush_dns_cache() -> Result<SystemActionReport> {
    let plan = dns_flush_commands();
    Ok(execute_dns_plan(&plan, |command| {
        let output = std::process::Command::new(&command.program)
            .args(&command.args)
            .output()
            .map_err(|error| {
                std::io::Error::new(error.kind(), format!("{}: {error}", command.program))
            })?;
        let detail = if output.status.success() {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if stderr.is_empty() {
                format!("exited with {:?}", output.status.code())
            } else {
                stderr
            }
        };
        Ok(DnsCommandOutcome {
            success: output.status.success(),
            detail,
        })
    }))
}

/// Clear the Windows clipboard. The scanner reports clipboard contents as
/// report-only; this helper is only invoked when a caller opts in.
pub fn clear_clipboard() -> Result<SystemActionReport> {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd")
            .args(["/C", "echo off | clip"])
            .output()
            .map_err(|e| AscError::Other(format!("clear clipboard: {e}")))?;
        let performed = output.status.success();
        let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Ok(SystemActionReport::new(
            "clipboard_clear",
            performed,
            false,
            if performed {
                "clipboard cleared".to_string()
            } else if message.is_empty() {
                "clipboard clear failed".to_string()
            } else {
                message
            },
        ));
    }
    #[cfg(not(windows))]
    {
        Ok(SystemActionReport::new(
            "clipboard_clear",
            false,
            true,
            format!(
                "simulated on {}: would clear the clipboard",
                std::env::consts::OS
            ),
        ))
    }
}

/// Whether a registry key is one of the privacy MRU roots this crate owns.
/// The cleaner re-checks this before spawning `reg delete`, so a modified
/// `ProblemItem` cannot delete arbitrary keys.
pub fn is_allowed_registry_key(key: &str) -> bool {
    let mut normalized = key.trim().trim_end_matches('\\').to_ascii_lowercase();
    normalized = normalized.replace("hkey_current_user", "hkcu");
    let typed_urls = r"hkcu\software\microsoft\internet explorer\typedurls";
    if normalized == typed_urls {
        return true;
    }
    let explorer = r"hkcu\software\microsoft\windows\currentversion\explorer";
    for allowed in ["runmru", "typedpaths", "recentdocs"] {
        let key = format!("{explorer}\\{allowed}");
        if normalized == key || normalized.starts_with(&format!("{key}\\")) {
            return true;
        }
    }
    false
}

/// Delete one of the allowed MRU keys (`reg delete <key> /f` on Windows).
pub fn delete_registry_key(key: &str) -> Result<SystemActionReport> {
    if !is_allowed_registry_key(key) {
        return Err(AscError::Permission(format!(
            "registry key is not a privacy MRU root: {key}"
        )));
    }
    #[cfg(windows)]
    {
        let output = std::process::Command::new("reg")
            .args(["delete", key, "/f"])
            .output()
            .map_err(|e| AscError::Other(format!("reg delete {key}: {e}")))?;
        let performed = output.status.success();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let message = if performed {
            format!("deleted {key}")
        } else if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("reg delete failed for {key}")
        };
        Ok(SystemActionReport::new(
            "registry_delete",
            performed,
            false,
            message,
        ))
    }
    #[cfg(not(windows))]
    {
        Ok(SystemActionReport::new(
            "registry_delete",
            false,
            true,
            format!(
                "simulated on {}: would delete registry key {key}",
                std::env::consts::OS
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_privacy_mru_roots_are_allowed() {
        assert!(is_allowed_registry_key(
            r"HKCU\Software\Microsoft\Internet Explorer\TypedURLs"
        ));
        assert!(is_allowed_registry_key(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
        ));
        assert!(is_allowed_registry_key(
            r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"
        ));
        assert!(!is_allowed_registry_key(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
        ));
        assert!(!is_allowed_registry_key(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
        ));
        assert!(!is_allowed_registry_key(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        ));
        assert!(!is_allowed_registry_key(r"HKLM\Software\Microsoft\Windows"));
    }

    #[test]
    fn disallowed_registry_delete_is_rejected_before_running() {
        let err =
            delete_registry_key(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run").unwrap_err();
        assert!(matches!(err, AscError::Permission(_)));
    }

    #[test]
    fn dns_plan_is_platform_specific() {
        let windows = dns_flush_plan("windows");
        assert_eq!(windows[0].program, "ipconfig");
        assert_eq!(windows[0].args, vec!["/flushdns"]);

        let linux = dns_flush_plan("linux");
        let programs: Vec<&str> = linux.iter().map(|c| c.program.as_str()).collect();
        assert_eq!(programs, vec!["resolvectl", "systemd-resolve", "nscd"]);
        assert_eq!(linux[0].args, vec!["flush-caches"]);
        assert_eq!(linux[1].args, vec!["--flush-caches"]);
        assert_eq!(linux[2].args, vec!["-i", "hosts"]);

        let macos = dns_flush_plan("macos");
        let programs: Vec<&str> = macos.iter().map(|c| c.program.as_str()).collect();
        assert_eq!(programs, vec!["dscacheutil", "killall"]);
        assert_eq!(macos[1].args, vec!["-HUP", "mDNSResponder"]);
        assert!(dns_flush_plan("plan9").is_empty());
    }

    #[test]
    fn dns_report_is_honest_when_every_command_fails() {
        let plan = dns_flush_plan("linux");
        let report = execute_dns_plan(&plan, |_command| {
            Ok(DnsCommandOutcome {
                success: false,
                detail: String::new(),
            })
        });
        assert!(!report.performed);
        assert!(!report.simulated);
        assert!(report.message.contains("failed"));
        assert!(report.message.contains("resolvectl"));
        assert!(report.message.contains("nscd"));
    }

    #[test]
    fn dns_report_uses_the_first_working_fallback() {
        let plan = dns_flush_plan("linux");
        let report = execute_dns_plan(&plan, |command| {
            if command.program == "systemd-resolve" {
                Ok(DnsCommandOutcome {
                    success: true,
                    detail: String::new(),
                })
            } else {
                Ok(DnsCommandOutcome {
                    success: false,
                    detail: "not available".into(),
                })
            }
        });
        assert!(report.performed);
        assert!(!report.simulated);
        assert!(report.message.contains("systemd-resolve"));
        assert!(report.message.contains("ignored"));
    }

    #[cfg(not(windows))]
    #[test]
    fn system_actions_report_the_real_dns_state_outside_windows() {
        let dns = flush_dns_cache().unwrap();
        assert!(!dns.simulated);
        assert!(!dns.message.is_empty());

        let clipboard = clear_clipboard().unwrap();
        assert!(clipboard.simulated);
        assert!(!clipboard.performed);
    }
}
