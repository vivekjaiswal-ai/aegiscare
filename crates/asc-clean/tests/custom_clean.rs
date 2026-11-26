//! Integration coverage for the v20 Custom Clean scanner and cleaner.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use asc_clean::{
    apply_duplicate_plan, delete_large, plan, Cleaner, CustomCleanOptions, CustomCleanPlan,
    DuplicateFile, DuplicateGroup, DuplicatePolicy, DuplicateScanner, LargeFileScanner,
};
use asc_core::model::FixContext;
use asc_core::{AppConfig, AppPaths, Edition};
use tempfile::TempDir;

struct Fixture {
    dir: TempDir,
    paths: AppPaths,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let paths = AppPaths {
            install_dir: root.join("install"),
            data_dir: root.join("appdata"),
            local_low_dir: root.join("locallow"),
            common_app_data: root.join("programdata"),
            program_files: root.join("program-files"),
            program_files_x86: root.join("program-files-x86"),
            windows_dir: root.join("windows"),
            temp_dir: root.join("temp"),
            user_profile: root.join("profile"),
        };
        for directory in [
            &paths.install_dir,
            &paths.data_dir,
            &paths.local_low_dir,
            &paths.common_app_data,
            &paths.program_files,
            &paths.program_files_x86,
            &paths.windows_dir,
            &paths.temp_dir,
            &paths.user_profile,
        ] {
            fs::create_dir_all(directory).unwrap();
        }
        Self { dir, paths }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root().join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, bytes).unwrap();
        path
    }

    fn options(&self) -> CustomCleanOptions {
        CustomCleanOptions {
            roots: vec![self.root().to_path_buf()],
            min_large_bytes: 1,
            min_duplicate_bytes: 1,
            ..CustomCleanOptions::default()
        }
    }

    fn ctx(&self, dry_run: bool, backup: bool) -> FixContext {
        let mut ctx = FixContext::new(self.paths.clone(), AppConfig::default(), Edition::Free);
        ctx.dry_run = dry_run;
        ctx.backup = backup;
        ctx.backup_dir = self.paths.install_dir.join("Backup");
        ctx
    }
}

fn plan_of(groups: Vec<DuplicateGroup>) -> CustomCleanPlan {
    CustomCleanPlan {
        large: Vec::new(),
        duplicates: groups,
        total_reclaimable: 0,
    }
}

fn payload(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| tag.wrapping_add(index as u8))
        .collect()
}

fn set_mtime(path: &Path, seconds: u64) {
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds))
        .unwrap();
}

/// Three identical files with modification times that make each keep policy
/// choose a different path: a=middle, b=oldest, c=newest.
fn three_copies(fixture: &Fixture) -> (PathBuf, PathBuf, PathBuf) {
    let a = fixture.write("data/a.bin", &payload(7, 8192));
    let b = fixture.write("data/b.bin", &payload(7, 8192));
    let c = fixture.write("data/c.bin", &payload(7, 8192));
    set_mtime(&a, 2_000_000_000);
    set_mtime(&b, 1_000_000_000);
    set_mtime(&c, 3_000_000_000);
    (a, b, c)
}

fn one_group(fixture: &Fixture) -> Vec<DuplicateGroup> {
    let groups = DuplicateScanner::scan(&fixture.options());
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].files.len(), 3);
    groups
}

#[test]
fn large_file_threshold_includes_equal_and_skips_smaller() {
    let fixture = Fixture::new();
    let small = fixture.write("data/small.bin", &[1u8; 100]);
    let large = fixture.write("data/large.bin", &[2u8; 101]);

    let mut options = fixture.options();
    options.min_large_bytes = 101;
    let files = LargeFileScanner::scan(&options);

    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, large);
    assert_eq!(files[0].size, 101);
    assert!(files[0].modified.is_some());
    assert!(!files.iter().any(|file| file.path == small));
}

#[test]
fn duplicate_grouping_groups_exact_copies_only() {
    let fixture = Fixture::new();
    let a = fixture.write("data/a.bin", b"the same bytes");
    let b = fixture.write("data/b.bin", b"the same bytes");
    let c = fixture.write("data/c.bin", b"the same bytes");
    fixture.write("data/d.bin", b"different!!!!!");

    let groups = DuplicateScanner::scan(&fixture.options());
    assert_eq!(groups.len(), 1);
    let group = &groups[0];
    assert_eq!(group.size, 14);
    assert_eq!(group.files.len(), 3);
    assert_eq!(group.hash.len(), 64);
    assert_eq!(
        group
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>(),
        vec![a, b, c]
    );
    assert!(group.files.iter().all(|file| file.hardlink_id.is_none()));
}

#[test]
fn same_size_different_middle_content_is_not_a_duplicate() {
    let fixture = Fixture::new();
    let base = vec![b'a'; 200 * 1024];
    let mut changed = base.clone();
    // Outside the 64 KiB head and tail read by the cheap prehash.
    changed[100 * 1024] = b'z';

    let a = fixture.write("data/a.bin", &base);
    let b = fixture.write("data/b.bin", &base);
    let c = fixture.write("data/c.bin", &changed);

    let groups = DuplicateScanner::scan(&fixture.options());
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].files.len(), 2);
    assert_eq!(
        groups[0]
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>(),
        vec![a, b]
    );
    assert!(!groups[0].files.iter().any(|file| file.path == c));
}

#[cfg(unix)]
#[test]
fn hardlinks_and_symlinks_are_safe() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let a = fixture.write("data/a.bin", &payload(3, 4096));
    let b = fixture.root().join("data/b.bin");
    fs::hard_link(&a, &b).unwrap();
    let link = fixture.root().join("data/link.bin");
    symlink(&a, &link).unwrap();

    let groups = DuplicateScanner::scan(&fixture.options());
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].files.len(), 2);
    assert!(!groups[0].files.iter().any(|file| file.path == link));
    let ids: Vec<_> = groups[0]
        .files
        .iter()
        .filter_map(|file| file.hardlink_id.clone())
        .collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], ids[1]);

    let result = apply_duplicate_plan(
        &plan_of(groups),
        DuplicatePolicy::KeepFirst,
        &fixture.ctx(false, true),
    );
    // Both names point at the same inode: neither is deleted twice and the
    // kept inode is never unlinked.
    assert_eq!(result.fixed, 0);
    assert_eq!(result.failed, 0);
    assert_eq!(result.bytes_freed, 0);
    assert!(a.exists());
    assert!(b.exists());
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());

    // Even a hand-built plan that omits hardlink_id must not unlink the kept
    // inode through a second name.
    let manual = DuplicateGroup {
        size: 4096,
        hash: "manual".into(),
        files: vec![
            DuplicateFile {
                path: a.clone(),
                modified: None,
                hardlink_id: None,
            },
            DuplicateFile {
                path: b.clone(),
                modified: None,
                hardlink_id: None,
            },
        ],
    };
    let result = apply_duplicate_plan(
        &plan_of(vec![manual]),
        DuplicatePolicy::KeepPath(a.clone()),
        &fixture.ctx(false, true),
    );
    assert_eq!(result.fixed, 0);
    assert_eq!(result.failed, 0);
    assert!(a.exists());
    assert!(b.exists());
}

#[test]
fn keep_first_keeps_the_first_path() {
    let fixture = Fixture::new();
    let (a, b, c) = three_copies(&fixture);

    let result = apply_duplicate_plan(
        &plan_of(one_group(&fixture)),
        DuplicatePolicy::KeepFirst,
        &fixture.ctx(false, true),
    );

    assert_eq!(result.fixed, 2);
    assert_eq!(result.bytes_freed, 16_384);
    assert!(a.exists());
    assert!(!b.exists());
    assert!(!c.exists());
}

#[test]
fn keep_oldest_keeps_the_earliest_modified() {
    let fixture = Fixture::new();
    let (a, b, c) = three_copies(&fixture);

    let result = apply_duplicate_plan(
        &plan_of(one_group(&fixture)),
        DuplicatePolicy::KeepOldest,
        &fixture.ctx(false, true),
    );

    assert_eq!(result.fixed, 2);
    assert!(!a.exists());
    assert!(b.exists());
    assert!(!c.exists());
}

#[test]
fn keep_newest_keeps_the_latest_modified() {
    let fixture = Fixture::new();
    let (a, b, c) = three_copies(&fixture);

    let result = apply_duplicate_plan(
        &plan_of(one_group(&fixture)),
        DuplicatePolicy::KeepNewest,
        &fixture.ctx(false, true),
    );

    assert_eq!(result.fixed, 2);
    assert!(!a.exists());
    assert!(!b.exists());
    assert!(c.exists());
}

#[test]
fn keep_path_keeps_the_requested_copy() {
    let fixture = Fixture::new();
    let (a, b, c) = three_copies(&fixture);

    let result = apply_duplicate_plan(
        &plan_of(one_group(&fixture)),
        DuplicatePolicy::KeepPath(b.clone()),
        &fixture.ctx(false, false),
    );

    assert_eq!(result.fixed, 2);
    assert!(!a.exists());
    assert!(b.exists());
    assert!(!c.exists());
}

#[test]
fn dry_run_reports_but_does_not_delete() {
    let fixture = Fixture::new();
    let (a, b, c) = three_copies(&fixture);

    let result = apply_duplicate_plan(
        &plan_of(one_group(&fixture)),
        DuplicatePolicy::KeepFirst,
        &fixture.ctx(true, true),
    );

    assert_eq!(result.fixed, 2);
    assert_eq!(result.bytes_freed, 16_384);
    assert!(result.backup_id.is_none());
    assert!(a.exists());
    assert!(b.exists());
    assert!(c.exists());
}

#[test]
fn backup_and_restore_round_trip() {
    let fixture = Fixture::new();
    let content = payload(9, 4096);
    let a = fixture.write("data/a.bin", &content);
    let b = fixture.write("data/b.bin", &content);
    let groups = DuplicateScanner::scan(&fixture.options());
    assert_eq!(groups.len(), 1);

    let ctx = fixture.ctx(false, true);
    let result = apply_duplicate_plan(&plan_of(groups), DuplicatePolicy::KeepFirst, &ctx);

    assert_eq!(result.fixed, 1);
    assert_eq!(result.bytes_freed, 4096);
    assert!(a.exists());
    assert!(!b.exists());
    let backup_id = result.backup_id.expect("backup id");

    let restored = Cleaner::restore(&ctx.backup_dir, &backup_id).unwrap();
    assert_eq!(restored.restored, 1);
    assert_eq!(restored.failed, 0);
    assert!(b.exists());
    assert_eq!(fs::read(&b).unwrap(), content);
}

#[cfg(unix)]
#[test]
fn scan_does_not_follow_symlinked_directories_outside_a_root() {
    use std::os::unix::fs::symlink;

    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.bin");
    fs::write(&secret, vec![1u8; 8192]).unwrap();

    let fixture = Fixture::new();
    let link_dir = fixture.root().join("data/escape");
    fs::create_dir_all(fixture.root().join("data")).unwrap();
    symlink(outside.path(), &link_dir).unwrap();

    let files = LargeFileScanner::scan(&fixture.options());
    assert!(!files.iter().any(|file| file.path == secret));
    assert!(files.is_empty());

    // A selected root that is itself a symlink is refused too.
    let mut options = fixture.options();
    options.roots = vec![link_dir];
    assert!(LargeFileScanner::scan(&options).is_empty());
}

#[test]
fn delete_guard_refuses_system_backup_and_reference_paths() {
    let fixture = Fixture::new();
    let windows = fixture.paths.windows_dir.join("evil.bin");
    fs::write(&windows, b"windows payload").unwrap();
    let reference = fixture.root().join("reference").join("evil.bin");
    fs::create_dir_all(reference.parent().unwrap()).unwrap();
    fs::write(&reference, b"reference payload").unwrap();
    let backup = fixture.paths.install_dir.join("Backup").join("evil.bin");
    fs::create_dir_all(backup.parent().unwrap()).unwrap();
    fs::write(&backup, b"backup payload").unwrap();
    let keep = fixture.write("data/keep.bin", b"keep payload");

    for protected in [&windows, &backup, &reference] {
        let group = DuplicateGroup {
            size: 4,
            hash: "deadbeef".into(),
            files: vec![
                DuplicateFile {
                    path: keep.clone(),
                    modified: None,
                    hardlink_id: None,
                },
                DuplicateFile {
                    path: protected.clone(),
                    modified: None,
                    hardlink_id: None,
                },
            ],
        };
        // Keep the regular file so only the protected candidate is validated.
        let result = apply_duplicate_plan(
            &plan_of(vec![group]),
            DuplicatePolicy::KeepPath(keep.clone()),
            &fixture.ctx(false, true),
        );
        assert_eq!(result.fixed, 0, "{} must be refused", protected.display());
        assert_eq!(result.failed, 1);
        assert!(protected.exists());
    }
    assert!(windows.exists());
}

#[cfg(unix)]
#[test]
fn delete_guard_refuses_symlink_plan_entries() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let target = fixture.write("data/target.bin", b"target bytes");
    let link = fixture.root().join("data/link.bin");
    symlink(&target, &link).unwrap();

    let group = DuplicateGroup {
        size: 12,
        hash: "cafebabe".into(),
        files: vec![
            DuplicateFile {
                path: target.clone(),
                modified: None,
                hardlink_id: None,
            },
            DuplicateFile {
                path: link.clone(),
                modified: None,
                hardlink_id: None,
            },
        ],
    };
    let result = apply_duplicate_plan(
        &plan_of(vec![group]),
        DuplicatePolicy::KeepPath(target.clone()),
        &fixture.ctx(false, true),
    );
    assert_eq!(result.fixed, 0);
    assert_eq!(result.failed, 1);
    assert!(target.exists());
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
}

#[test]
fn zero_length_files_are_ignored_by_both_scanners() {
    let fixture = Fixture::new();
    fixture.write("data/empty-a.bin", b"");
    fixture.write("data/empty-b.bin", b"");
    fixture.write("data/empty-c.bin", b"");
    let real = fixture.write("data/real.bin", b"0123456789");

    let mut options = fixture.options();
    options.min_large_bytes = 0;
    options.min_duplicate_bytes = 0;

    let large = LargeFileScanner::scan(&options);
    assert_eq!(large.len(), 1);
    assert_eq!(large[0].path, real);
    assert!(DuplicateScanner::scan(&options).is_empty());
}

#[test]
fn hidden_files_need_the_include_hidden_option() {
    let fixture = Fixture::new();
    let hidden = fixture.write("data/.hidden.bin", &payload(1, 512));
    let visible = fixture.write("data/visible.bin", &payload(2, 512));

    let default_files = LargeFileScanner::scan(&fixture.options());
    assert_eq!(default_files.len(), 1);
    assert_eq!(default_files[0].path, visible);

    let mut options = fixture.options();
    options.include_hidden = true;
    let all = LargeFileScanner::scan(&options);
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|file| file.path == hidden));
}

#[test]
fn duplicate_minimum_size_filters_small_groups() {
    let fixture = Fixture::new();
    fixture.write("data/a.bin", &payload(5, 512));
    fixture.write("data/b.bin", &payload(5, 512));

    let mut options = fixture.options();
    options.min_duplicate_bytes = 1024;
    assert!(DuplicateScanner::scan(&options).is_empty());

    options.min_duplicate_bytes = 0;
    assert_eq!(DuplicateScanner::scan(&options).len(), 1);
}

#[test]
fn plan_combines_large_and_duplicate_sets() {
    let fixture = Fixture::new();
    let large = fixture.write("data/large-unique.bin", &vec![b'L'; 200 * 1024]);
    fixture.write("data/dup-a.bin", &payload(2, 8192));
    fixture.write("data/dup-b.bin", &payload(2, 8192));

    let mut options = fixture.options();
    options.min_large_bytes = 100 * 1024;
    options.min_duplicate_bytes = 1;
    let combined = plan(&options);

    assert_eq!(combined.large.len(), 1);
    assert_eq!(combined.large[0].path, large);
    assert_eq!(combined.duplicates.len(), 1);
    assert_eq!(combined.duplicate_file_count(), 2);
    assert_eq!(combined.total_reclaimable, 200 * 1024 + 8192);
    assert!(!combined.is_empty());
}

#[test]
fn delete_large_supports_dry_run_backup_and_restore() {
    let fixture = Fixture::new();
    let content = payload(4, 4096);
    let path = fixture.write("data/large.bin", &content);
    let mut options = fixture.options();
    options.min_large_bytes = 1;
    let files = LargeFileScanner::scan(&options);
    assert_eq!(files.len(), 1);

    let dry = delete_large(&files, &fixture.ctx(true, true));
    assert_eq!(dry.fixed, 1);
    assert_eq!(dry.bytes_freed, 4096);
    assert!(path.exists());

    let ctx = fixture.ctx(false, true);
    let result = delete_large(&files, &ctx);
    assert_eq!(result.fixed, 1);
    assert_eq!(result.bytes_freed, 4096);
    assert!(!path.exists());
    let backup_id = result.backup_id.expect("backup id");

    let restored = Cleaner::restore(&ctx.backup_dir, &backup_id).unwrap();
    assert_eq!(restored.restored, 1);
    assert_eq!(fs::read(&path).unwrap(), content);
}

#[test]
fn max_files_caps_a_100k_synthetic_tree() {
    let fixture = Fixture::new();
    let bulk = fixture.root().join("bulk");
    fs::create_dir_all(&bulk).unwrap();
    for index in 0..100_010u32 {
        fs::write(bulk.join(format!("f{index:06}")), [1u8]).unwrap();
    }

    let mut options = fixture.options();
    options.min_large_bytes = 1;
    options.max_files = 100_000;
    options.max_depth = 2;

    let files = LargeFileScanner::scan(&options);
    assert_eq!(files.len(), 100_000);
}
