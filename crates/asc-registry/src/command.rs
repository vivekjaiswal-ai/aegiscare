//! Command-line parsing shared by the registry checks.
//!
//! Registry `Run`, `UninstallString` and COM `LocalServer32` values hold
//! command lines rather than plain paths. The splitter follows the usual
//! CreateProcess rules closely enough to identify the executable without ever
//! executing anything.

/// A command line split into executable and arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandLine {
    /// Executable as written, without surrounding quotes.
    pub executable: String,
    /// Everything after the executable (may be empty).
    pub arguments: String,
    /// True when the executable was quoted.
    pub quoted: bool,
}

impl CommandLine {
    /// The executable with surrounding whitespace removed.
    pub fn executable(&self) -> &str {
        self.executable.trim()
    }
}

/// Split a registry command line.
///
/// * Quoted executables are taken verbatim between the first pair of quotes.
/// * For unquoted path-like commands the longest prefix ending in a known
///   executable extension is used, which keeps paths with spaces (for example
///   `C:\Program Files\App\app.exe /background`) intact.
/// * Bare system commands (`rundll32.exe`, `cmd.exe`, `msiexec.exe`) stop at
///   the first whitespace.
pub fn split_command(command: &str) -> Option<CommandLine> {
    let command = command.trim();
    if command.is_empty() {
        return None;
    }
    if let Some(rest) = command.strip_prefix('"') {
        let end = rest.find('"')?;
        let executable = rest[..end].trim();
        if executable.is_empty() {
            return None;
        }
        let arguments = rest[end + 1..].trim_start().to_string();
        return Some(CommandLine {
            executable: executable.to_string(),
            arguments,
            quoted: true,
        });
    }

    let first_token_end = command.find(char::is_whitespace).unwrap_or(command.len());
    let first_token = &command[..first_token_end];
    if !looks_like_path(first_token) {
        return Some(CommandLine {
            executable: first_token.trim_matches('"').to_string(),
            arguments: command[first_token_end..].trim_start().to_string(),
            quoted: false,
        });
    }

    let lower = command.to_ascii_lowercase();
    for extension in [
        ".exe", ".com", ".bat", ".cmd", ".scr", ".dll", ".sys", ".msc", ".cpl",
    ] {
        let mut search_from = 0usize;
        while let Some(relative) = lower[search_from..].find(extension) {
            let end = search_from + relative + extension.len();
            let boundary = end == command.len()
                || command
                    .as_bytes()
                    .get(end)
                    .map(|byte| byte.is_ascii_whitespace())
                    .unwrap_or(false);
            if boundary {
                let executable = command[..end].trim().trim_matches('"');
                if !executable.is_empty() {
                    return Some(CommandLine {
                        executable: executable.to_string(),
                        arguments: command[end..].trim_start().to_string(),
                        quoted: false,
                    });
                }
            }
            search_from = end;
        }
    }

    Some(CommandLine {
        executable: first_token.trim_matches('"').to_string(),
        arguments: command[first_token_end..].trim_start().to_string(),
        quoted: false,
    })
}

/// True when a string is explicitly addressable as a file system path.
/// Bare command names are not paths because Windows resolves them through
/// `PATH`.
pub fn looks_like_path(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    if value.contains('\\') || value.contains('/') {
        return true;
    }
    value.as_bytes().get(1) == Some(&b':')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_command_with_arguments() {
        let parsed = split_command(r#""C:\Program Files\App\app.exe" /background"#).unwrap();
        assert_eq!(parsed.executable, r"C:\Program Files\App\app.exe");
        assert_eq!(parsed.arguments, "/background");
        assert!(parsed.quoted);
    }

    #[test]
    fn unquoted_path_with_spaces() {
        let parsed = split_command(r"C:\Program Files\App\app.exe --min").unwrap();
        assert_eq!(parsed.executable, r"C:\Program Files\App\app.exe");
        assert_eq!(parsed.arguments, "--min");
        assert!(!parsed.quoted);
    }

    #[test]
    fn bare_system_command() {
        let parsed = split_command(r"rundll32.exe C:\Tools\thing.dll,Run").unwrap();
        assert_eq!(parsed.executable, "rundll32.exe");
        assert_eq!(parsed.arguments, r"C:\Tools\thing.dll,Run");
    }
}
