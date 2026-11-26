//! v20 "Custom Clean": large-file and duplicate-file scanning.
//!
//! Evidence: `reference/asc/CustomClean.log` records a `C:` scan of 122,983
//! files, 143 large files (16.7 GB) sent through `SendLargeBatch`, and 41,050
//! duplicate files (2.2 GB) found by `TCloneScanThread.FilterCloneFiles`;
//! `History.txt` for v20.0 says Custom Clean "quickly identifies duplicate and
//! large files". The rebuild keeps the same two result sets:
//!
//! - [`LargeFileScanner`] reports regular files at or above
//!   [`CustomCleanOptions::min_large_bytes`].
//! - [`DuplicateScanner`] groups files by size, then by a cheap
//!   size + first/last 64 KiB SHA-256 prehash, and only on a prehash collision
//!   reads the whole file and compares full SHA-256 digests.
//!
//! Both scanners share one hardened walk. It never follows symlinks, reparse
//! points or directory junctions; it skips the ASC install tree, `reference/`,
//! `Backup`, and Windows system trees; it refuses to leave a selected root;
//! and it caps the number of inspected files so memory and runtime stay
//! bounded on a whole-drive scan. Zero-length files are never reported.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use asc_core::util::hash_file;
use asc_core::AppPaths;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::{DirEntry, WalkDir};

use crate::scanner::{normalize, ProtectedPaths};

/// Default large-file threshold: 100 MiB.
pub const DEFAULT_MIN_LARGE_BYTES: u64 = 100 * 1024 * 1024;
/// Default duplicate candidate threshold: 1 MiB.
pub const DEFAULT_MIN_DUPLICATE_BYTES: u64 = 1024 * 1024;
/// Default cap on inspected files for one scan.
pub const DEFAULT_MAX_FILES: usize = 500_000;
/// Default directory depth (the drive root is depth 0).
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Bytes read from the head and tail of a candidate for the cheap prehash.
const PREHASH_CHUNK: u64 = 64 * 1024;

/// Options for a Custom Clean scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomCleanOptions {
    /// Drives or directories the user selected. Empty means nothing is
    /// scanned; relative paths are resolved against the current directory.
    pub roots: Vec<PathBuf>,
    /// Files at or above this size are reported by [`LargeFileScanner`].
    pub min_large_bytes: u64,
    /// Files below this size are not considered duplicate candidates.
    pub min_duplicate_bytes: u64,
    /// Hard cap on regular files inspected across all roots.
    pub max_files: usize,
    /// Maximum directory depth below each root.
    pub max_depth: usize,
    /// Include dot-files/dot-directories and Windows hidden entries.
    pub include_hidden: bool,
    /// Reserved for parity with the original UI. Symlinks and reparse points
    /// are always skipped, even when this is `true`.
    pub follow_links: bool,
}

impl Default for CustomCleanOptions {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_large_bytes: DEFAULT_MIN_LARGE_BYTES,
            min_duplicate_bytes: DEFAULT_MIN_DUPLICATE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            max_depth: DEFAULT_MAX_DEPTH,
            include_hidden: false,
            follow_links: false,
        }
    }
}

impl CustomCleanOptions {
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            roots: roots.into_iter().collect(),
            ..Self::default()
        }
    }

    pub fn with_roots(mut self, roots: impl IntoIterator<Item = PathBuf>) -> Self {
        self.roots = roots.into_iter().collect();
        self
    }

    pub fn with_min_large_bytes(mut self, bytes: u64) -> Self {
        self.min_large_bytes = bytes;
        self
    }

    pub fn with_min_duplicate_bytes(mut self, bytes: u64) -> Self {
        self.min_duplicate_bytes = bytes;
        self
    }

    pub fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files.max(1);
        self
    }

    pub fn with_max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }

    pub fn include_hidden(mut self, include: bool) -> Self {
        self.include_hidden = include;
        self
    }
}

/// One file reported by [`LargeFileScanner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<DateTime<Utc>>,
}

/// One path inside a duplicate group.
///
/// `hardlink_id` is set only when the file has more than one hard link at scan
/// time, so the cleaner can avoid treating one inode as several reclaimable
/// files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFile {
    pub path: PathBuf,
    pub modified: Option<DateTime<Utc>>,
    pub hardlink_id: Option<String>,
}

/// Files with the same byte size and full SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub size: u64,
    pub hash: String,
    pub files: Vec<DuplicateFile>,
}

impl DuplicateGroup {
    /// Disk bytes that could be reclaimed by keeping one distinct inode.
    /// Repeated hard links of the same inode do not count as extra waste.
    pub fn wasted_bytes(&self) -> u64 {
        let mut inodes: HashSet<String> = HashSet::new();
        for file in &self.files {
            match &file.hardlink_id {
                Some(id) => {
                    inodes.insert(format!("h:{id}"));
                }
                None => {
                    inodes.insert(format!("p:{}", file.path.display()));
                }
            }
        }
        self.size
            .saturating_mul(inodes.len().saturating_sub(1) as u64)
    }
}

/// Combined result of the two Custom Clean scans.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomCleanPlan {
    pub large: Vec<LargeFile>,
    pub duplicates: Vec<DuplicateGroup>,
    /// Sum of all large files plus duplicate waste. The two result sets are
    /// independent, so a file may appear in both; callers that delete both
    /// sets should track paths to avoid double-counting in their own UI.
    pub total_reclaimable: u64,
}

impl CustomCleanPlan {
    pub fn is_empty(&self) -> bool {
        self.large.is_empty() && self.duplicates.is_empty()
    }

    pub fn duplicate_file_count(&self) -> usize {
        self.duplicates.iter().map(|group| group.files.len()).sum()
    }
}

/// Scanner for files at or above [`CustomCleanOptions::min_large_bytes`].
pub struct LargeFileScanner;

impl LargeFileScanner {
    /// Walk the selected roots and return large files, biggest first.
    pub fn scan(options: &CustomCleanOptions) -> Vec<LargeFile> {
        let mut files: Vec<LargeFile> = walk_files(options)
            .into_iter()
            .filter(|file| file.size != 0 && file.size >= options.min_large_bytes)
            .map(|file| LargeFile {
                path: file.path,
                size: file.size,
                modified: file.modified,
            })
            .collect();
        files.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
        files
    }
}

/// Scanner for groups of byte-identical files.
pub struct DuplicateScanner;

impl DuplicateScanner {
    /// Group candidates by size, prehash, then full SHA-256.
    ///
    /// Groups with fewer than two readable files are dropped. Results and the
    /// paths inside each group are sorted deterministically.
    pub fn scan(options: &CustomCleanOptions) -> Vec<DuplicateGroup> {
        let mut by_size: BTreeMap<u64, Vec<WalkedFile>> = BTreeMap::new();
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();
        for file in walk_files(options) {
            if file.size == 0 || file.size < options.min_duplicate_bytes {
                continue;
            }
            let key = normalize(&file.path);
            if !seen_paths.insert(key) {
                continue;
            }
            by_size.entry(file.size).or_default().push(file);
        }

        let mut groups: Vec<DuplicateGroup> = Vec::new();
        for (size, candidates) in by_size {
            if candidates.len() < 2 {
                continue;
            }
            let mut by_prehash: BTreeMap<String, Vec<WalkedFile>> = BTreeMap::new();
            for file in candidates {
                if let Ok(prehash) = prehash_file(&file.path, size) {
                    by_prehash.entry(prehash).or_default().push(file);
                }
            }
            for candidates in by_prehash.into_values() {
                if candidates.len() < 2 {
                    continue;
                }
                let mut by_hash: BTreeMap<String, Vec<WalkedFile>> = BTreeMap::new();
                for file in candidates {
                    // Only a prehash collision reaches the full-file read.
                    if let Ok(hash) = hash_file(&file.path) {
                        by_hash.entry(hash).or_default().push(file);
                    }
                }
                for (hash, mut matched) in by_hash {
                    if matched.len() < 2 {
                        continue;
                    }
                    matched.sort_by(|a, b| a.path.cmp(&b.path));
                    groups.push(DuplicateGroup {
                        size,
                        hash,
                        files: matched
                            .into_iter()
                            .map(|file| DuplicateFile {
                                path: file.path,
                                modified: file.modified,
                                hardlink_id: file.hardlink_id,
                            })
                            .collect(),
                    });
                }
            }
        }

        groups.sort_by(|a, b| {
            b.size
                .cmp(&a.size)
                .then_with(|| b.files.len().cmp(&a.files.len()))
                .then_with(|| a.hash.cmp(&b.hash))
        });
        groups
    }
}

/// Run both scanners with the same options.
pub fn plan(options: &CustomCleanOptions) -> CustomCleanPlan {
    let large = LargeFileScanner::scan(options);
    let duplicates = DuplicateScanner::scan(options);
    let total_reclaimable = large
        .iter()
        .map(|file| file.size)
        .sum::<u64>()
        .saturating_add(
            duplicates
                .iter()
                .map(DuplicateGroup::wasted_bytes)
                .sum::<u64>(),
        );
    CustomCleanPlan {
        large,
        duplicates,
        total_reclaimable,
    }
}

#[derive(Debug, Clone)]
struct WalkedFile {
    path: PathBuf,
    size: u64,
    modified: Option<DateTime<Utc>>,
    hardlink_id: Option<String>,
}

/// Safety roots resolved once per scan.
struct Safety {
    /// Install tree, app data, backup and `reference/`.
    protected: ProtectedPaths,
    /// Windows, Program Files and ProgramData for the active layout.
    system_roots: Vec<PathBuf>,
}

impl Safety {
    fn discover() -> Self {
        let paths = AppPaths::discover();
        let protected = ProtectedPaths::scan(&paths, None);
        let mut system_roots = Vec::new();
        for root in [
            &paths.windows_dir,
            &paths.program_files,
            &paths.program_files_x86,
            &paths.common_app_data,
        ] {
            let lexical = normalize(root);
            let resolved = canonical_or_normalized(root);
            if !system_roots.contains(&lexical) {
                system_roots.push(lexical);
            }
            if !system_roots.contains(&resolved) {
                system_roots.push(resolved);
            }
        }
        Self {
            protected,
            system_roots,
        }
    }

    fn blocks(&self, path: &Path) -> bool {
        if has_protected_component(path) {
            return true;
        }
        if self.protected.is_protected(path) {
            return true;
        }
        let normalized = normalize(path);
        if self
            .system_roots
            .iter()
            .any(|root| normalized == *root || normalized.starts_with(root))
        {
            return true;
        }
        let resolved = canonical_or_normalized(path);
        self.system_roots
            .iter()
            .any(|root| resolved == *root || resolved.starts_with(root))
    }
}

/// Directory/file names that Custom Clean never enters. This is deliberately
/// case-insensitive because the original product targets Windows and may be
/// pointed at a case-preserving mount on another platform.
pub(crate) fn has_protected_component(path: &Path) -> bool {
    path.components().any(|component| match component {
        Component::Normal(name) => {
            let name = name.to_string_lossy().to_ascii_lowercase();
            matches!(
                name.as_str(),
                "windows"
                    | "program files"
                    | "program files (x86)"
                    | "programdata"
                    | "backup"
                    | "reference"
                    | "$recycle.bin"
                    | "system volume information"
            )
        }
        _ => false,
    })
}

fn normalized_roots(options: &CustomCleanOptions) -> Vec<PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut roots: Vec<PathBuf> = options
        .roots
        .iter()
        .filter(|root| !root.as_os_str().is_empty())
        .map(|root| {
            if root.is_absolute() {
                normalize(root)
            } else {
                normalize(&cwd.join(root))
            }
        })
        .collect();
    roots.sort();
    roots.dedup();
    // Drop roots that are already covered by another selected root so a file
    // is never reported twice for overlapping selections.
    let mut unique = Vec::new();
    for root in roots {
        if unique
            .iter()
            .any(|parent: &PathBuf| root == *parent || root.starts_with(parent))
        {
            continue;
        }
        unique.push(root);
    }
    unique
}

/// The single hardened directory walk shared by both scanners.
fn walk_files(options: &CustomCleanOptions) -> Vec<WalkedFile> {
    let safety = Safety::discover();
    let roots = normalized_roots(options);
    let max_files = options.max_files.max(1);
    let mut files = Vec::new();
    let mut inspected = 0usize;

    'roots: for root in &roots {
        if safety.blocks(root) {
            continue;
        }
        let Ok(root_meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if is_reparse_or_symlink(&root_meta) {
            continue;
        }

        if root_meta.is_file() {
            if root_meta.len() == 0 {
                continue;
            }
            inspected += 1;
            if inspected > max_files {
                break;
            }
            files.push(walked_file(root.clone(), &root_meta));
            continue;
        }
        if !root_meta.is_dir() {
            continue;
        }

        let walker = WalkDir::new(root)
            .max_depth(options.max_depth)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|entry| entry_allowed(entry, options, &safety));

        for entry in walker {
            let Ok(entry) = entry else {
                continue;
            };
            if entry.depth() == 0 {
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(path) else {
                continue;
            };
            if is_reparse_or_symlink(&metadata) || metadata.len() == 0 {
                continue;
            }
            // WalkDir never follows links, but keep the containment check as
            // a final lexical guard against a crafted root/entry.
            if !path.starts_with(root) {
                continue;
            }
            inspected += 1;
            if inspected > max_files {
                break 'roots;
            }
            files.push(walked_file(path.to_path_buf(), &metadata));
        }
    }

    files
}

fn entry_allowed(entry: &DirEntry, options: &CustomCleanOptions, safety: &Safety) -> bool {
    if entry.depth() == 0 {
        return true;
    }
    let path = entry.path();
    if safety.blocks(path) {
        return false;
    }
    if !options.include_hidden && is_hidden(entry) {
        return false;
    }
    let file_type = entry.file_type();
    if file_type.is_symlink() {
        return false;
    }
    if file_type.is_dir() {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return false;
        };
        if is_reparse_or_symlink(&metadata) {
            return false;
        }
    }
    true
}

fn walked_file(path: PathBuf, metadata: &fs::Metadata) -> WalkedFile {
    let hardlink_id = hardlink_id(&path, metadata);
    WalkedFile {
        path,
        size: metadata.len(),
        modified: metadata.modified().ok().map(DateTime::<Utc>::from),
        hardlink_id,
    }
}

#[cfg(not(windows))]
fn is_hidden(entry: &DirEntry) -> bool {
    entry.file_name().to_string_lossy().starts_with('.')
}

#[cfg(windows)]
fn is_hidden(entry: &DirEntry) -> bool {
    if entry.file_name().to_string_lossy().starts_with('.') {
        return true;
    }
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    if let Ok(metadata) = fs::symlink_metadata(entry.path()) {
        return metadata.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0;
    }
    false
}

/// SHA-256 over the file size and up to 64 KiB from each end. This is not a
/// content identity proof; it only avoids reading every full file when sizes
/// are unique. A collision falls through to [`hash_file`].
fn prehash_file(path: &Path, size: u64) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    hasher.update(size.to_be_bytes());

    let mut head = vec![0u8; PREHASH_CHUNK as usize];
    let head_len = read_up_to(&mut file, &mut head)?;
    hasher.update(&head[..head_len]);

    if size > PREHASH_CHUNK {
        file.seek(SeekFrom::Start(size.saturating_sub(PREHASH_CHUNK)))?;
        let mut tail = vec![0u8; PREHASH_CHUNK as usize];
        let tail_len = read_up_to(&mut file, &mut tail)?;
        hasher.update(&tail[..tail_len]);
    }

    Ok(digest_hex(hasher.finalize()))
}

fn read_up_to(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

fn digest_hex(digest: impl AsRef<[u8]>) -> String {
    use std::fmt::Write as _;
    let bytes = digest.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn canonical_or_normalized(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .map(|resolved| normalize(&resolved))
        .unwrap_or_else(|_| normalize(path))
}

#[cfg(windows)]
pub(crate) fn is_reparse_or_symlink(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
pub(crate) fn is_reparse_or_symlink(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(unix)]
pub(crate) fn inode_key(_path: &Path, metadata: &fs::Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    Some(format!("{}:{}", metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
pub(crate) fn inode_key(path: &Path, _metadata: &fs::Metadata) -> Option<String> {
    windows_file_info(path).map(|(key, _)| key)
}

#[cfg(windows)]
fn windows_file_info(path: &Path) -> Option<(String, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let file = fs::File::open(path).ok()?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let handle = HANDLE(file.as_raw_handle() as *mut _);
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok.is_err() {
        return None;
    }
    Some((
        format!(
            "{}:{}:{}",
            info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
        ),
        info.nNumberOfLinks,
    ))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn inode_key(_path: &Path, _metadata: &fs::Metadata) -> Option<String> {
    None
}

/// Public hard-link marker: only present when the inode really has more than
/// one link. The cleaner uses [`inode_key`] internally so it can still avoid
/// deleting two names of the same inode after the first unlink.
pub(crate) fn hardlink_id(path: &Path, metadata: &fs::Metadata) -> Option<String> {
    if link_count(path, metadata) > 1 {
        inode_key(path, metadata)
    } else {
        None
    }
}

#[cfg(unix)]
pub(crate) fn link_count(_path: &Path, metadata: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink()
}

#[cfg(windows)]
pub(crate) fn link_count(path: &Path, _metadata: &fs::Metadata) -> u64 {
    windows_file_info(path)
        .map(|(_, links)| links as u64)
        .unwrap_or(1)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn link_count(_path: &Path, _metadata: &fs::Metadata) -> u64 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prehash_distinguishes_tail_bytes_for_large_files() {
        let dir = tempfile::tempdir().unwrap();
        let first = vec![b'a'; 200 * 1024];
        let mut second = first.clone();
        // Beyond the first 64 KiB and before the last 64 KiB: the cheap
        // prehash cannot see this, so only the full SHA-256 catches it.
        second[100 * 1024] = b'z';
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        fs::write(&a, &first).unwrap();
        fs::write(&b, &second).unwrap();

        let size = 200 * 1024;
        assert_eq!(
            prehash_file(&a, size).unwrap(),
            prehash_file(&b, size).unwrap()
        );
        assert_ne!(hash_file(&a).unwrap(), hash_file(&b).unwrap());
    }

    #[test]
    fn duplicate_waste_ignores_repeated_hardlink_inode() {
        let group = DuplicateGroup {
            size: 10,
            hash: "abc".into(),
            files: vec![
                DuplicateFile {
                    path: PathBuf::from("/a"),
                    modified: None,
                    hardlink_id: Some("1:2".into()),
                },
                DuplicateFile {
                    path: PathBuf::from("/b"),
                    modified: None,
                    hardlink_id: Some("1:2".into()),
                },
            ],
        };
        assert_eq!(group.wasted_bytes(), 0);
    }
}
