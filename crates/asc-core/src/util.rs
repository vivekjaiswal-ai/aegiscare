use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

/// Short, stable identifier used by ignore lists and backup manifests.
pub fn stable_id(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    hex_lower(&digest[..16])
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex_lower(&hasher.finalize())
}

pub fn hash_file(path: impl AsRef<Path>) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Human readable size using the same style as the product's
/// `Format('%.2n GB')` output: `881 MB`, `2.2 GB`, `16.7 GB`.
pub fn human_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.1} TB", b / TB)
    } else if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.0} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        let minutes = ms / 60_000;
        let seconds = (ms % 60_000) / 1000;
        format!("{minutes}m {seconds}s")
    }
}

/// Parse the original's `-1/0/1` tri-state checkboxes (`ShowNotify=-1`).
pub fn parse_tristate(value: &str) -> Option<i8> {
    match value.trim().parse::<i8>() {
        Ok(-1) => Some(-1),
        Ok(0) => Some(0),
        Ok(1) => Some(1),
        _ => None,
    }
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    // Best-effort: the Windows implementation in asc-registry/asc-service uses
    // the full token check; this is only used for UI hints.
    std::env::var_os("ASC_FORCE_ELEVATED").is_some()
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    libc_geteuid() == 0
}

#[cfg(not(windows))]
fn libc_geteuid() -> u32 {
    // Avoid a libc dependency just for this hint; /proc/self/status is enough.
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(1)
}

/// Strip characters that Windows forbids in file names.
pub fn sanitize_file_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || ch.is_control() {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim_matches([' ', '.']).to_string();
    if trimmed.is_empty() {
        "unnamed".into()
    } else {
        trimmed
    }
}

/// Windows long-path prefix (`\\?\`) where needed.
pub fn long_path(path: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if s.len() >= 240 && !s.starts_with(r"\\?\") {
            if let Some(stripped) = s.strip_prefix(r"\\") {
                return std::path::PathBuf::from(format!(r"\\?\UNC\{stripped}"));
            }
            return std::path::PathBuf::from(format!(r"\\?\{s}"));
        }
    }
    path.to_path_buf()
}

/// Join a root with a relative path while rejecting `..` escapes.
pub fn safe_join(root: &Path, relative: &str) -> Option<std::path::PathBuf> {
    let candidate = root.join(relative);
    let normalized = candidate.canonicalize().unwrap_or(candidate.clone());
    let root_norm = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    if normalized.starts_with(&root_norm) {
        Some(candidate)
    } else {
        None
    }
}

/// Normalize path separators and lexical `.` / `..` segments for exclusion matching.
fn normalize_for_match(path: &Path) -> Vec<String> {
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut parts: Vec<String> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            parts.pop();
            continue;
        }
        #[cfg(windows)]
        {
            parts.push(segment.to_ascii_lowercase());
        }
        #[cfg(not(windows))]
        {
            parts.push(segment.to_string());
        }
    }
    parts
}

/// True when `path` equals or is located inside any directory in `exclusions`.
/// Handles mixed `/` and `\` separators across Windows and Unix.
pub fn is_path_excluded(path: &Path, exclusions: &[std::path::PathBuf]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let candidate = normalize_for_match(path);
    if candidate.is_empty() {
        return false;
    }
    for ex in exclusions {
        let ex_parts = normalize_for_match(ex);
        if ex_parts.is_empty() {
            continue;
        }
        if candidate.len() >= ex_parts.len() && candidate[..ex_parts.len()] == ex_parts[..] {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_observed_style() {
        assert_eq!(human_size(881 * 1024 * 1024), "881 MB");
        assert_eq!(
            human_size((2.2 * 1024.0 * 1024.0 * 1024.0) as u64),
            "2.2 GB"
        );
        assert_eq!(
            human_size((16.7 * 1024.0 * 1024.0 * 1024.0) as u64),
            "16.7 GB"
        );
    }

    #[test]
    fn ids_are_stable() {
        assert_eq!(stable_id("abc"), stable_id("abc"));
        assert_ne!(stable_id("abc"), stable_id("abd"));
    }

    #[test]
    fn sanitizes() {
        assert_eq!(sanitize_file_name("a:b/c"), "a_b_c");
    }
}
