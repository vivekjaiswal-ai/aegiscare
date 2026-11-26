//! Path and symlink validation shared by [`crate::SafeFolderVault`] and
//! [`crate::QuarantineVault`].

use std::fs;
use std::path::{Component, Path, PathBuf};

use asc_core::{AscError, Result};

/// Write `bytes` atomically (write sibling temp file + rename) with `0o600`
/// permissions on Unix.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| AscError::io(parent, e))?;
    }
    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault".into()),
        std::process::id()
    );
    let tmp = path.with_file_name(tmp_name);
    fs::write(&tmp, bytes).map_err(|e| AscError::io(&tmp, e))?;
    set_private_file_permissions(&tmp);
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(path, bytes).map_err(|e| AscError::io(path, e))?;
        set_private_file_permissions(path);
    }
    Ok(())
}

#[cfg(unix)]
pub fn set_private_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn set_private_file_permissions(_path: &Path) {}

#[cfg(unix)]
pub fn set_private_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub fn set_private_dir_permissions(_path: &Path) {}

/// Validate a safe single-segment identifier (no `/`, `\`, `..`, or NUL).
pub fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
    {
        return Err(AscError::InvalidData(format!("invalid vault id: {id:?}")));
    }
    Ok(())
}

/// Validate a source file before encrypting/quarantining (must be a regular
/// non-symlink file outside protected OS roots and `reference/`).
pub fn validate_source_file(path: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path).map_err(|e| AscError::io(path, e))?;
    if meta.file_type().is_symlink() {
        return Err(AscError::Permission(format!(
            "refusing to process symlink {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(AscError::InvalidData(format!(
            "source path is not a regular file: {}",
            path.display()
        )));
    }
    let resolved = canonicalize_with_tail(path);
    for candidate in [path, resolved.as_path()] {
        if contains_reference_component(candidate) {
            return Err(AscError::Permission(
                "refusing to modify read-only reference/ tree".into(),
            ));
        }
        if is_protected_root(candidate) {
            return Err(AscError::Permission(format!(
                "refusing to touch protected system path {}",
                candidate.display()
            )));
        }
    }
    Ok(meta)
}

/// Validate a destination file before restoring/extracting (must be absolute,
/// no `..`, not a symlink, not inside `reference/` or protected OS roots).
pub fn validate_restore_target(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(AscError::Permission(
            "restore target must be an absolute path".into(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AscError::Permission(
            "restore target contains parent-dir traversal".into(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AscError::Permission(format!(
                "refusing to overwrite symlink {}",
                path.display()
            )));
        }
    }
    let resolved = canonicalize_with_tail(path);
    for candidate in [path, resolved.as_path()] {
        if contains_reference_component(candidate) {
            return Err(AscError::Permission(
                "refusing to write inside read-only reference/ tree".into(),
            ));
        }
        if is_protected_root(candidate) {
            return Err(AscError::Permission(format!(
                "refusing to restore into protected system root {}",
                candidate.display()
            )));
        }
    }
    Ok(())
}

pub fn contains_reference_component(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|part| part.eq_ignore_ascii_case("reference"))
    })
}

pub fn is_protected_root(path: &Path) -> bool {
    let normalized = path
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if normalized.is_empty() || normalized == "/" {
        return true;
    }
    let bytes = normalized.as_bytes();
    if normalized.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    if normalized.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &normalized[2..];
        if rest == "/windows"
            || (rest.starts_with("/windows/") && !rest.starts_with("/windows/temp/"))
            || rest == "/program files"
            || rest.starts_with("/program files/")
            || rest == "/program files (x86)"
            || rest.starts_with("/program files (x86)/")
            || rest == "/programdata"
            || rest == "/users"
        {
            return true;
        }
    }
    const PROTECTED_SUBTREES: &[&str] = &[
        "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys",
        "/system",
    ];
    if PROTECTED_SUBTREES
        .iter()
        .any(|root| normalized == *root || normalized.starts_with(&format!("{root}/")))
    {
        return true;
    }
    const PROTECTED_EXACT: &[&str] = &[
        "/var",
        "/home",
        "/root",
        "/tmp",
        "/library",
        "/applications",
    ];
    PROTECTED_EXACT.contains(&normalized.as_str())
}

fn canonicalize_with_tail(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut current = path;
    loop {
        if let Ok(canonical) = fs::canonicalize(current) {
            let mut out = canonical;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        let Some(name) = current.file_name() else {
            return path.to_path_buf();
        };
        tail.push(name.to_os_string());
        match current.parent() {
            Some(parent) => current = parent,
            None => return path.to_path_buf(),
        }
    }
}
