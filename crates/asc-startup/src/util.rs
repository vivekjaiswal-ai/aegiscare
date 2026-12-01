//! Small filesystem/text helpers shared by the startup scanner, manager and
//! boot-report parser.
//!
//! The shipped product stores several of its databases (`startupService.db`,
//! `StartupInfoBlack.db`) as UTF-16LE text even though the `.db` extension is
//! normally SQLite. [`read_text_file`] therefore detects the BOM before
//! falling back to UTF-8.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use asc_core::AppPaths;

/// Read a text file that may be UTF-8, UTF-8 with BOM, UTF-16LE or UTF-16BE.
pub fn read_text_file(path: impl AsRef<Path>) -> io::Result<String> {
    let bytes = std::fs::read(path.as_ref())?;
    Ok(decode_text(&bytes))
}

/// Decode bytes using the encodings observed in the installation.
pub fn decode_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        decode_utf16(&bytes[2..], true)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        decode_utf16(&bytes[2..], false)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(&bytes[3..]).into_owned()
    } else if looks_like_utf16le(bytes) {
        decode_utf16(bytes, true)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn looks_like_utf16le(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let sample = &bytes[..bytes.len().min(512)];
    let zeros_at_odd = sample
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|b| **b == 0)
        .count();
    let odd = sample.len() / 2;
    // Plain ASCII UTF-16LE has a zero in almost every high byte.
    odd > 0 && zeros_at_odd * 100 / odd > 40
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let arr = [pair[0], pair[1]];
        units.push(if little_endian {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        });
    }
    String::from_utf16_lossy(&units)
}

/// The roaming app-data root (`%APPDATA%` on Windows, `<root>/appdata` in the
/// Linux simulation). `AppPaths::data_dir` is
/// `<appdata>/IObit/Advanced SystemCare`, so moving up two levels is portable.
pub fn user_appdata(paths: &AppPaths) -> PathBuf {
    #[cfg(windows)]
    if paths.is_native() {
        if let Some(dir) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(dir);
        }
        return paths.user_profile.join("AppData").join("Roaming");
    }
    if paths
        .data_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("aegiscare"))
    {
        return paths
            .data_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| paths.data_dir.clone());
    }
    if paths
        .data_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("advanced systemcare"))
    {
        if let Some(iobit) = paths.data_dir.parent() {
            if iobit
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("iobit"))
            {
                if let Some(root) = iobit.parent() {
                    return root.to_path_buf();
                }
            }
        }
    }
    if paths
        .data_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("appdata") || n.eq_ignore_ascii_case("roaming"))
    {
        return paths.data_dir.clone();
    }
    paths.user_profile.join("AppData").join("Roaming")
}

/// The local app-data root (`%LOCALAPPDATA%` on Windows).
pub fn local_appdata(paths: &AppPaths) -> PathBuf {
    #[cfg(windows)]
    {
        if paths.is_native() {
            if let Some(dir) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
                return PathBuf::from(dir);
            }
        }
        paths.user_profile.join("AppData").join("Local")
    }
    #[cfg(not(windows))]
    {
        let host_profile = paths.user_profile.join("AppData").join("Local");
        if host_profile.exists() {
            return host_profile;
        }
        if let Some(root) = paths
            .local_low_dir
            .ancestors()
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("locallow"))
            })
            .and_then(Path::parent)
        {
            return root.join("appdata").join("Local");
        }
        host_profile
    }
}

/// Location of the Linux simulation file: `$ASC_ROOT/startup.json`.
pub fn simulation_path(paths: &AppPaths) -> PathBuf {
    if let Some(root) = std::env::var_os("ASC_ROOT") {
        return PathBuf::from(root).join("startup.json");
    }
    #[cfg(not(windows))]
    {
        if let Some(root) = paths.data_dir.ancestors().nth(3) {
            return root.join("startup.json");
        }
    }
    paths.install_dir.join("startup.json")
}

/// Expand `%VAR%` references using the known product layout plus (when
/// `paths.is_native()` is true) the process environment. Unknown variables in
/// non-native sandboxes are preserved verbatim so host env vars never leak.
pub fn expand_env(paths: &AppPaths, input: &str) -> String {
    let vars = env_map(paths);
    let allow_host_env = paths.is_native();
    let mut out = String::with_capacity(input.len() + 16);
    let mut index = 0usize;
    while index < input.len() {
        let rest = &input[index..];
        if let Some(after) = rest.strip_prefix('%') {
            if let Some(end) = after.find('%') {
                let name = &after[..end];
                if !name.is_empty() {
                    let lower = name.to_ascii_lowercase();
                    if let Some(value) = vars.get(&lower) {
                        out.push_str(value);
                        index += end + 2;
                        continue;
                    }
                    if allow_host_env {
                        if let Some(value) = std::env::var_os(name) {
                            out.push_str(&value.to_string_lossy());
                            index += end + 2;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = rest.chars().next().expect("non-empty rest");
        out.push(ch);
        index += ch.len_utf8();
    }
    if let Some(stripped) = out.strip_prefix("~/") {
        out = paths
            .user_profile
            .join(stripped)
            .to_string_lossy()
            .into_owned();
    }
    out
}

fn env_map(paths: &AppPaths) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut insert = |name: &str, value: PathBuf| {
        map.entry(name.to_ascii_lowercase())
            .or_insert_with(|| value.to_string_lossy().into_owned());
    };
    insert("APPDATA", user_appdata(paths));
    insert("LOCALAPPDATA", local_appdata(paths));
    insert("USERPROFILE", paths.user_profile.clone());
    insert("HOME", paths.user_profile.clone());
    insert("PROGRAMFILES", paths.program_files.clone());
    insert("PROGRAMFILES(X86)", paths.program_files_x86.clone());
    insert("PROGRAMW6432", paths.program_files.clone());
    insert("COMMONPROGRAMFILES", paths.program_files.clone());
    insert("COMMONPROGRAMFILES(X86)", paths.program_files_x86.clone());
    insert("WINDIR", paths.windows_dir.clone());
    insert("SYSTEMROOT", paths.windows_dir.clone());
    insert("PROGRAMDATA", paths.common_app_data.clone());
    insert("ALLUSERSPROFILE", paths.common_app_data.clone());
    insert("COMMONAPPDATA", paths.common_app_data.clone());
    insert("TEMP", paths.temp_dir.clone());
    insert("TMP", paths.temp_dir.clone());
    let public = if cfg!(windows) {
        paths
            .user_profile
            .parent()
            .unwrap_or(&paths.user_profile)
            .join("Public")
    } else {
        paths
            .common_app_data
            .parent()
            .unwrap_or(&paths.common_app_data)
            .join("Public")
    };
    insert("PUBLIC", public);
    let drive: String = paths
        .windows_dir
        .to_string_lossy()
        .chars()
        .take(2)
        .collect();
    if drive.ends_with(':') {
        map.insert("systemdrive".into(), drive);
    }
    if paths.is_native() {
        for name in ["USERNAME", "COMPUTERNAME", "HOMEDRIVE", "HOMEPATH"] {
            if let Some(value) = std::env::var_os(name) {
                map.insert(
                    name.to_ascii_lowercase(),
                    value.to_string_lossy().into_owned(),
                );
            }
        }
    }
    map
}

/// Strip a trailing NUL and surrounding quotes from a registry value.
pub fn clean_registry_string(value: &str) -> String {
    let trimmed = value.trim_matches('\0').trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Return the final component of a Windows or Unix path.
pub fn base_name(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

/// Split a command line into an executable and its arguments.
///
/// Run-key values are frequently unquoted (`C:\Program Files\App\app.exe -x`),
/// so candidate prefixes ending in a known executable extension are preferred
/// over the first whitespace-delimited token.
pub fn split_command_line(input: &str) -> (String, Vec<String>) {
    let input = input.trim();
    if input.is_empty() {
        return (String::new(), Vec::new());
    }

    let (exe, rest) = if input.starts_with('"') {
        take_quoted_token(input)
    } else if Path::new(input).exists() {
        (input.to_string(), String::new())
    } else {
        let mut best: Option<(usize, String)> = None;
        for (index, ch) in input.char_indices() {
            if !ch.is_whitespace() {
                continue;
            }
            let candidate = &input[..index];
            if looks_like_executable(candidate) || Path::new(candidate).exists() {
                best = Some((index, candidate.to_string()));
            }
        }
        if let Some((index, candidate)) = best {
            (candidate, input[index..].trim_start().to_string())
        } else if let Some((first, rest)) = input.split_once(char::is_whitespace) {
            (first.to_string(), rest.trim_start().to_string())
        } else {
            (input.to_string(), String::new())
        }
    };

    (exe, parse_args(&rest))
}

fn looks_like_executable(candidate: &str) -> bool {
    let lower = candidate.trim().to_ascii_lowercase();
    [".exe", ".com", ".bat", ".cmd", ".lnk", ".scr", ".pif"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

/// Return the executable and the unconsumed tail of a command line whose
/// executable is enclosed in double quotes. Windows quoting rules apply:
/// `\"` is a literal quote and `\\"` is a backslash followed by the closing
/// quote. A trailing backslash survives (`"C:\Tools\App\\" -x`).
fn take_quoted_token(input: &str) -> (String, String) {
    let chars: Vec<char> = input.chars().collect();
    let mut index = 1usize; // skip the opening quote
    let mut token = String::new();
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' {
            let start = index;
            while index < chars.len() && chars[index] == '\\' {
                index += 1;
            }
            let count = index - start;
            if index < chars.len() && chars[index] == '"' {
                // 2n backslashes + quote -> n backslashes, quote is special;
                // 2n+1 backslashes + quote -> n backslashes + literal quote.
                for _ in 0..count / 2 {
                    token.push('\\');
                }
                if count % 2 == 1 {
                    token.push('"');
                    index += 1;
                }
                // For even counts the quote is processed by the next branch.
            } else {
                for _ in 0..count {
                    token.push('\\');
                }
            }
            continue;
        }
        if ch == '"' {
            // Inside a quoted executable a doubled quote is a literal quote.
            if index + 1 < chars.len() && chars[index + 1] == '"' {
                token.push('"');
                index += 2;
                continue;
            }
            let rest: String = chars[index + 1..].iter().collect();
            return (token, rest.trim_start().to_string());
        }
        token.push(ch);
        index += 1;
    }
    (token, String::new())
}

/// Parse an argument tail using the Windows CommandLineToArgvW / CRT rules:
///
/// * whitespace separates arguments outside quotes;
/// * text inside double quotes is one argument;
/// * `\"` is a literal quote;
/// * `2n` backslashes before a quote become `n` backslashes and the quote
///   toggles quoting; `2n+1` become `n` backslashes and a literal quote;
/// * backslashes not followed by a quote are preserved verbatim.
pub fn parse_args(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut args = Vec::new();
    let mut index = 0usize;

    while index < chars.len() {
        while index < chars.len() && chars[index].is_whitespace() {
            index += 1;
        }
        if index >= chars.len() {
            break;
        }

        let mut current = String::new();
        let mut in_quotes = false;
        let mut token_started = false;

        while index < chars.len() {
            let ch = chars[index];
            if ch == '\\' {
                let start = index;
                while index < chars.len() && chars[index] == '\\' {
                    index += 1;
                }
                let count = index - start;
                if index < chars.len() && chars[index] == '"' {
                    for _ in 0..count / 2 {
                        current.push('\\');
                    }
                    if count % 2 == 1 {
                        current.push('"');
                        index += 1;
                    }
                    token_started = true;
                    continue;
                }
                for _ in 0..count {
                    current.push('\\');
                }
                token_started = true;
                continue;
            }
            if ch == '"' {
                if in_quotes && index + 1 < chars.len() && chars[index + 1] == '"' {
                    current.push('"');
                    index += 2;
                    token_started = true;
                    continue;
                }
                in_quotes = !in_quotes;
                index += 1;
                token_started = true;
                continue;
            }
            if ch.is_whitespace() && !in_quotes {
                break;
            }
            current.push(ch);
            index += 1;
            token_started = true;
        }

        if token_started {
            args.push(current);
        }
        // The outer loop skips the separator (or notices end-of-input).
    }
    args
}

/// Render an executable + argument vector back into a command line. The
/// executable and arguments are quoted only when required, and backslashes
/// immediately before a quote or the closing quote are doubled so the result
/// round-trips through [`parse_args`].
pub fn command_line(command: &str, args: &[String]) -> String {
    let mut out = if command.contains(' ') && !command.starts_with('"') {
        quote_arg(command)
    } else {
        command.to_string()
    };
    for arg in args {
        out.push(' ');
        out.push_str(&quote_arg(arg));
    }
    out
}

fn quote_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg.chars().any(|ch| ch.is_whitespace() || ch == '"') && !arg.ends_with('\\') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                out.push('\\');
                backslashes += 1;
            }
            '"' => {
                // Double the preceding backslashes, then escape the quote.
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push('\\');
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    // A trailing backslash would escape the closing quote; duplicate it.
    for _ in 0..backslashes {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Normalise a string for case-insensitive database comparisons.
pub fn norm_key(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_command_lines() {
        let (exe, args) =
            split_command_line(r#""C:\Program Files\App\app.exe" --flag "two words""#);
        assert_eq!(exe, r"C:\Program Files\App\app.exe");
        assert_eq!(args, vec!["--flag", "two words"]);
    }

    #[test]
    fn parses_unquoted_program_files_paths() {
        let (exe, args) = split_command_line(r"C:\Program Files\App\app.exe -minimized");
        assert_eq!(exe, r"C:\Program Files\App\app.exe");
        assert_eq!(args, vec!["-minimized"]);
    }

    #[test]
    fn parses_a_scheduled_task_action() {
        let (exe, args) = split_command_line(r#""C:\Files\Acme\update.exe" /quiet"#);
        assert_eq!(exe, r"C:\Files\Acme\update.exe");
        assert_eq!(args, vec!["/quiet"]);
    }

    #[test]
    fn applies_windows_backslash_quote_rules() {
        assert_eq!(parse_args(r#"a\"b"#), vec![r#"a"b"#]);
        assert_eq!(parse_args(r#"a\\"b"#), vec![r#"a\b"#]);
        assert_eq!(parse_args(r#""one two""#), vec!["one two"]);
        assert_eq!(parse_args(r#""a b" "c d""#), vec!["a b", "c d"]);
        assert_eq!(parse_args(r#"plain\\path"#), vec![r#"plain\\path"#]);
    }

    #[test]
    fn preserves_a_trailing_backslash_before_the_closing_quote() {
        let (exe, args) = split_command_line(r#""C:\Tools\App\\" -x"#);
        assert_eq!(exe, r"C:\Tools\App\");
        assert_eq!(args, vec!["-x"]);
        assert_eq!(
            command_line(r"C:\Program Files\App\", &["-x".to_string()]),
            r#""C:\Program Files\App\\" -x"#
        );
    }

    #[test]
    fn decodes_utf16_with_bom() {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "hello".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode_text(&bytes), "hello");
    }

    #[test]
    fn user_and_local_appdata_never_climb_above_shallow_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let sandbox = dir.path().join("sandbox");
        let paths = AppPaths {
            install_dir: sandbox.join("install"),
            data_dir: sandbox.join("appdata"),
            local_low_dir: sandbox.join("locallow"),
            common_app_data: sandbox.join("programdata"),
            program_files: sandbox.join("program-files"),
            program_files_x86: sandbox.join("program-files-x86"),
            windows_dir: sandbox.join("windows"),
            temp_dir: sandbox.join("temp"),
            user_profile: sandbox.join("user"),
        };
        assert!(!paths.is_native());
        assert!(user_appdata(&paths).starts_with(&sandbox));
        assert!(local_appdata(&paths).starts_with(&sandbox));
    }
}
