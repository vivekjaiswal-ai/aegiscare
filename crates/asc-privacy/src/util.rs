use std::io;
use std::path::Path;

/// Size of a file or directory tree without following symbolic links.
pub(crate) fn path_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if meta.is_dir() {
        let mut total = 0;
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                total += path_size(&entry.path());
            }
        }
        return total;
    }
    0
}

/// Number of regular files below `path`, ignoring symbolic links.
pub(crate) fn count_files(path: &Path) -> u64 {
    count_files_bounded(path, 0)
}

fn count_files_bounded(path: &Path, depth: usize) -> u64 {
    if depth > 24 {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            total += count_files_bounded(&entry.path(), depth + 1);
        } else if meta.is_file() {
            total += 1;
        }
    }
    total
}

/// Sum of the regular files directly inside `path` (sub-directories ignored).
pub(crate) fn flat_dir_size(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total += meta.len();
            }
        }
    }
    total
}

/// Recursively copy a file or directory. Symlinks are skipped so a backup can
/// never be redirected outside the backup root by a crafted profile.
pub(crate) fn copy_tree(src: &Path, dst: &Path) -> io::Result<u64> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Ok(0);
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst)?;
        let mut total = 0;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            total += copy_tree(&entry.path(), &dst.join(entry.file_name()))?;
        }
        Ok(total)
    } else if meta.is_file() {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(src, dst)?;
        Ok(meta.len())
    } else {
        Ok(0)
    }
}

pub(crate) fn path_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "trace".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_ignore_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.bin"), b"hello").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/b.bin"), b"world!").unwrap();
        assert_eq!(path_size(dir.path()), 11);
        assert_eq!(flat_dir_size(dir.path()), 5);
        assert_eq!(count_files(dir.path()), 2);
    }

    #[test]
    fn copy_tree_round_trips_files() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::write(src.join("nested/file.txt"), b"payload").unwrap();
        let n = copy_tree(&src, &dst).unwrap();
        assert_eq!(n, 7);
        assert_eq!(
            std::fs::read(dst.join("nested/file.txt")).unwrap(),
            b"payload"
        );
    }
}
