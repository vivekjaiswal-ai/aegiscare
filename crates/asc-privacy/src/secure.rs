//! Optional overwrite-before-delete support.

use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use asc_core::{AscError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureDeleteReport {
    pub path: PathBuf,
    pub bytes: u64,
    pub passes: u32,
}

/// Overwrite a file (or every file in a directory) `passes` times, then
/// remove it. `passes == 0` performs a normal delete.
///
/// This is deliberately **off by default**; flash storage and copy-on-write
/// filesystems cannot guarantee that overwritten blocks are physically
/// replaced, so the UI must opt in explicitly.
pub fn secure_delete(path: impl AsRef<Path>, passes: u32) -> Result<u64> {
    let path = path.as_ref();
    let meta = std::fs::symlink_metadata(path).map_err(|e| AscError::io(path, e))?;

    if meta.file_type().is_symlink() {
        std::fs::remove_file(path).map_err(|e| AscError::io(path, e))?;
        return Ok(0);
    }

    if meta.is_file() {
        let size = meta.len();
        if passes > 0 {
            overwrite(path, size, passes)?;
        }
        make_writable(path, &meta);
        std::fs::remove_file(path).map_err(|e| AscError::io(path, e))?;
        return Ok(size);
    }

    if meta.is_dir() {
        make_writable(path, &meta);
        let mut total = 0;
        for entry in std::fs::read_dir(path).map_err(|e| AscError::io(path, e))? {
            let entry = entry.map_err(|e| AscError::io(path, e))?;
            total += secure_delete(entry.path(), passes)?;
        }
        std::fs::remove_dir(path).map_err(|e| AscError::io(path, e))?;
        return Ok(total);
    }

    Ok(0)
}

/// Same as [`secure_delete`], but keeps the path/passes for logs and tests.
pub fn secure_delete_with_report(
    path: impl AsRef<Path>,
    passes: u32,
) -> Result<SecureDeleteReport> {
    let path = path.as_ref().to_path_buf();
    let bytes = secure_delete(&path, passes)?;
    Ok(SecureDeleteReport {
        path,
        bytes,
        passes,
    })
}

fn overwrite(path: &Path, size: u64, passes: u32) -> Result<()> {
    make_writable(
        path,
        &std::fs::symlink_metadata(path).map_err(|e| AscError::io(path, e))?,
    );
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| AscError::io(path, e))?;
    let mut buffer = vec![0u8; 64 * 1024];
    for pass in 0..passes {
        let fill = if pass + 1 == passes {
            0x00
        } else if pass % 2 == 0 {
            0xA5
        } else {
            0x5A
        };
        buffer.fill(fill);
        file.seek(SeekFrom::Start(0))
            .map_err(|e| AscError::io(path, e))?;
        let mut remaining = size;
        while remaining > 0 {
            let chunk = remaining.min(buffer.len() as u64) as usize;
            file.write_all(&buffer[..chunk])
                .map_err(|e| AscError::io(path, e))?;
            remaining -= chunk as u64;
        }
        file.flush().map_err(|e| AscError::io(path, e))?;
        file.sync_all().map_err(|e| AscError::io(path, e))?;
    }
    Ok(())
}

#[allow(clippy::permissions_set_readonly_false)]
fn make_writable(path: &Path, meta: &std::fs::Metadata) {
    if meta.permissions().readonly() {
        let mut permissions = meta.permissions();
        permissions.set_readonly(false);
        let _ = std::fs::set_permissions(path, permissions);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_passes_is_a_plain_delete() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("trace");
        std::fs::write(&file, b"12345").unwrap();
        let bytes = secure_delete(&file, 0).unwrap();
        assert_eq!(bytes, 5);
        assert!(!file.exists());
    }

    #[test]
    fn overwrites_then_removes_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("trace");
        std::fs::write(&file, vec![0x11u8; 4096]).unwrap();
        let report = secure_delete_with_report(&file, 3).unwrap();
        assert_eq!(report.bytes, 4096);
        assert_eq!(report.passes, 3);
        assert!(!file.exists());
    }

    #[test]
    fn removes_directory_trees() {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("Cache");
        std::fs::create_dir_all(tree.join("nested")).unwrap();
        std::fs::write(tree.join("a.bin"), b"abc").unwrap();
        std::fs::write(tree.join("nested/b.bin"), b"defg").unwrap();
        let bytes = secure_delete(&tree, 1).unwrap();
        assert_eq!(bytes, 7);
        assert!(!tree.exists());
    }
}
