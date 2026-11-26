//! Recycle-bin access.
//!
//! Windows uses the Shell API (`SHQueryRecycleBinW` / `SHEmptyRecycleBinW`).
//! The portable build simulates a bin under `ASC_ROOT/recycle-bin` so the
//! complete scan -> clean -> report pipeline can run in CI.

use std::path::{Path, PathBuf};

use asc_core::{AppPaths, AscError, Result};

/// Root of the simulated recycle bin used on non-Windows hosts.
pub fn default_bin_root(paths: &AppPaths) -> PathBuf {
    if let Some(value) = std::env::var_os("ASC_RECYCLE_BIN") {
        return PathBuf::from(value);
    }
    let candidate = if paths
        .windows_dir
        .file_name()
        .map(|n| n.eq_ignore_ascii_case("windows"))
        .unwrap_or(false)
    {
        // `<ASC_ROOT>/windows` -> `<ASC_ROOT>/recycle-bin`; this also keeps
        // test fixtures isolated when `ASC_ROOT` is set globally.
        paths
            .windows_dir
            .parent()
            .unwrap_or(&paths.windows_dir)
            .join("recycle-bin")
    } else if let Some(root) = std::env::var_os("ASC_ROOT") {
        PathBuf::from(root).join("recycle-bin")
    } else {
        paths.data_dir.join("recycle-bin")
    };
    // Never point the simulated bin at the installation directory.
    if candidate.starts_with(&paths.install_dir) || candidate == paths.install_dir {
        paths.temp_dir.join("recycle-bin")
    } else {
        candidate
    }
}

/// Recycle-bin roots that belong to the current platform layout.
pub fn bin_roots(paths: &AppPaths) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        paths
            .fixed_drives()
            .into_iter()
            .map(|drive| paths.drive_root(&drive).join("$Recycle.Bin"))
            .collect()
    }
    #[cfg(not(windows))]
    {
        vec![default_bin_root(paths)]
    }
}

/// Total bytes currently waiting in the bin(s).
pub fn query_size(paths: &AppPaths) -> u64 {
    #[cfg(windows)]
    {
        let mut total = 0u64;
        for drive in paths.fixed_drives() {
            total = total.saturating_add(query_root(&paths.drive_root(&drive)));
        }
        if total == 0 {
            // A NULL root queries all drives; useful when a drive letter was
            // not enumerated by `fixed_drives`.
            total = query_all_windows();
        }
        total
    }
    #[cfg(not(windows))]
    {
        query_root(&default_bin_root(paths))
    }
}

/// Size of a single bin root. On Windows `root` may be either a drive root
/// (`C:\`) or the `$Recycle.Bin` directory.
pub fn query_root(root: &Path) -> u64 {
    #[cfg(windows)]
    {
        query_windows(&shell_root(root)).unwrap_or(0)
    }
    #[cfg(not(windows))]
    {
        directory_size(root)
    }
}

/// Empty all bins and return the number of bytes that were freed.
pub fn empty(paths: &AppPaths) -> Result<u64> {
    #[cfg(windows)]
    {
        let mut total = 0u64;
        let mut errors = Vec::new();
        for drive in paths.fixed_drives() {
            match empty_root(&paths.drive_root(&drive)) {
                Ok(bytes) => total = total.saturating_add(bytes),
                Err(err) => errors.push(err.to_string()),
            }
        }
        if errors.is_empty() {
            Ok(total)
        } else {
            Err(AscError::Other(format!(
                "failed to empty recycle bin: {}",
                errors.join("; ")
            )))
        }
    }
    #[cfg(not(windows))]
    {
        empty_root(&default_bin_root(paths))
    }
}

/// Empty one bin root and return the number of bytes that were freed.
pub fn empty_root(root: &Path) -> Result<u64> {
    #[cfg(windows)]
    {
        empty_windows(&shell_root(root))
    }
    #[cfg(not(windows))]
    {
        empty_simulated(root)
    }
}

#[cfg(windows)]
fn shell_root(root: &Path) -> PathBuf {
    if root
        .file_name()
        .map(|name| name.to_string_lossy().eq_ignore_ascii_case("$Recycle.Bin"))
        .unwrap_or(false)
    {
        root.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| root.to_path_buf())
    } else {
        root.to_path_buf()
    }
}

#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

#[cfg(windows)]
fn query_windows(root: &Path) -> Option<u64> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};

    let wide = wide(root);
    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        i64Size: 0,
        i64NumItems: 0,
    };
    let result = unsafe { SHQueryRecycleBinW(PCWSTR(wide.as_ptr()), &mut info) };
    result.ok().map(|_| info.i64Size.max(0) as u64)
}

#[cfg(windows)]
fn query_all_windows() -> u64 {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};

    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        i64Size: 0,
        i64NumItems: 0,
    };
    let result = unsafe { SHQueryRecycleBinW(PCWSTR::null(), &mut info) };
    if result.is_ok() {
        info.i64Size.max(0) as u64
    } else {
        0
    }
}

#[cfg(windows)]
fn empty_windows(root: &Path) -> Result<u64> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::{
        SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
    };

    let before = query_windows(root).unwrap_or(0);
    let wide = wide(root);
    let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
    let result =
        unsafe { SHEmptyRecycleBinW(HWND::default(), windows::core::PCWSTR(wide.as_ptr()), flags) };
    result.map(|_| before).map_err(|err| {
        AscError::Other(format!(
            "SHEmptyRecycleBinW({}) failed: {err}",
            root.display()
        ))
    })
}

#[cfg(not(windows))]
fn empty_simulated(root: &Path) -> Result<u64> {
    if root.as_os_str().is_empty() || root.parent().is_none() {
        return Err(AscError::InvalidData(format!(
            "refusing to empty suspicious recycle-bin path {}",
            root.display()
        )));
    }
    let before = directory_size(root);
    if !root.exists() {
        return Ok(0);
    }
    let entries = std::fs::read_dir(root).map_err(|e| AscError::io(root, e))?;
    let mut errors = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                errors.push(err.to_string());
                continue;
            }
        };
        let path = entry.path();
        let result = match entry.file_type() {
            Ok(file_type) if file_type.is_dir() && !file_type.is_symlink() => {
                std::fs::remove_dir_all(&path)
            }
            _ => std::fs::remove_file(&path),
        };
        if let Err(err) = result {
            errors.push(format!("{}: {err}", path.display()));
        }
    }
    // Keep the simulated bin available for the next scan.
    std::fs::create_dir_all(root).map_err(|e| AscError::io(root, e))?;
    if errors.is_empty() {
        Ok(before)
    } else {
        Err(AscError::Other(format!(
            "failed to empty simulated recycle bin: {}",
            errors.join("; ")
        )))
    }
}

#[cfg(not(windows))]
fn directory_size(root: &Path) -> u64 {
    let Ok(metadata) = std::fs::symlink_metadata(root) else {
        return 0;
    };
    if !metadata.is_dir() {
        return metadata.len();
    }
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if visited >= 200_000 {
                return total;
            }
            visited += 1;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn simulated_bin_empty_reports_freed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("recycle-bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("deleted.txt"), b"12345").unwrap();
        assert_eq!(query_root(&bin), 5);
        assert_eq!(empty_root(&bin).unwrap(), 5);
        assert_eq!(query_root(&bin), 0);
        assert!(bin.is_dir());
    }
}
