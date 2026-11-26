//! Staging of resources.
//!
//! Clean-room policy: `xtask stage-resources` only emits **original** content
//! (our own English strings, sample configuration, rule sets and documentation).
//! Proprietary IObit assets are never copied into `resources/` or packaged.
//!
//! Users who want to exercise the compatibility paths against their own
//! installation can pass `--from-install <dir>`; the selected files are then
//! linked (or copied) under `resources/local/`, which is git-ignored and
//! explicitly excluded by `xtask package`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use asc_core::ini::encode_utf16le;
use asc_core::ModuleId;

use crate::hash::sha256_file;
use crate::manifest::{build_entry, ResourceManifest, MANIFEST_NAME};
use crate::util::{ensure_dir, is_safe_relative, path_to_slash, remove_file_if_present};

const LOCAL_DIR: &str = "local";
const LOCAL_MANIFEST: &str = "manifest.json";

#[derive(Debug, Clone)]
pub struct StageOptions<'a> {
    /// Resource root, normally `<workspace>/resources`.
    pub resources: &'a Path,
    /// Optional user-owned installation used only for local testing.
    pub from_install: Option<&'a Path>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LocalStageReport {
    pub enabled: bool,
    pub linked: usize,
    pub copied: usize,
    pub bytes: u64,
    pub manifest_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct StageReport {
    /// Original files written from the built-in templates.
    pub generated: usize,
    /// Existing original rule/seed files under resources/rules and
    /// resources/Database that were adopted into the manifest unchanged.
    pub adopted: usize,
    pub removed: usize,
    pub bytes: u64,
    pub manifest_path: PathBuf,
    pub kinds: BTreeMap<String, usize>,
    pub local: LocalStageReport,
}

struct GeneratedFile {
    relative: &'static str,
    kind: &'static str,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalManifest {
    schema: u32,
    generator: String,
    generated_at: String,
    install_dir: String,
    note: String,
    files: Vec<LocalFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalFile {
    path: String,
    source: String,
    kind: String,
    bytes: u64,
    sha256: String,
    /// `symlink` or `copy`. Symlinks are preferred on Unix; Windows falls back
    /// to a copy when link creation needs privileges it does not have.
    mode: String,
}

pub fn stage_resources(options: &StageOptions<'_>) -> Result<StageReport> {
    guard_not_reference(options.resources)?;

    let generated = generated_files();
    if generated.is_empty() {
        bail!("internal error: no generated resources defined");
    }

    let manifest_path = options.resources.join(MANIFEST_NAME);
    let previous = ResourceManifest::load_optional(&manifest_path)?;
    let mut keep_paths: BTreeSet<String> = generated
        .iter()
        .map(|file| file.relative.to_string())
        .collect();
    let mut adopted = collect_adopted_original_files(options.resources)?;
    adopted.retain(|(path, _)| !keep_paths.contains(&path_to_slash(path)));
    keep_paths.extend(adopted.iter().map(|(path, _)| path_to_slash(path)));

    let mut removed = 0usize;
    if options.dry_run {
        let bytes = generated
            .iter()
            .map(|file| file.bytes.len() as u64)
            .sum::<u64>()
            + adopted
                .iter()
                .filter_map(|(path, _)| fs::metadata(options.resources.join(path)).ok())
                .map(|metadata| metadata.len())
                .sum::<u64>();
        let local = inspect_local(options)?;
        return Ok(StageReport {
            generated: generated.len(),
            adopted: adopted.len(),
            removed: 0,
            bytes,
            manifest_path,
            kinds: combined_kinds(&generated, &adopted),
            local,
        });
    }

    ensure_dir(options.resources)?;

    if let Some(previous) = &previous {
        removed = remove_stale_entries(options.resources, previous, &keep_paths)?;
    }

    for file in &generated {
        let destination = options.resources.join(file.relative);
        if let Some(parent) = destination.parent() {
            ensure_dir(parent)?;
        }
        // Remove first so a read-only leftover from an older revision cannot
        // make `write` fail.
        remove_file_if_present(&destination)?;
        fs::write(&destination, &file.bytes)
            .with_context(|| format!("writing generated resource {}", destination.display()))?;
    }

    let mut files = Vec::with_capacity(generated.len() + adopted.len());
    for file in &generated {
        let relative = Path::new(file.relative);
        files.push(build_entry(
            options.resources,
            relative,
            format!("builtin:xtask/{}", path_to_slash(relative)),
            file.kind,
            false,
        )?);
    }
    let workspace = crate::util::workspace_root();
    for (relative, kind) in &adopted {
        let source = if options.resources.join(relative).starts_with(&workspace) {
            path_to_slash(
                options
                    .resources
                    .join(relative)
                    .strip_prefix(&workspace)
                    .unwrap_or(relative),
            )
        } else {
            format!(
                "existing:{}",
                path_to_slash(&options.resources.join(relative))
            )
        };
        files.push(build_entry(
            options.resources,
            relative,
            source,
            kind,
            *kind == "database-seed",
        )?);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));

    let mut manifest = ResourceManifest::new(
        "builtin:xtask (original ASC-RS content; no proprietary assets)",
        Some(env!("CARGO_PKG_VERSION").to_string()),
    );
    manifest.files = files;
    manifest.save(&manifest_path)?;

    let local = stage_local(options)?;
    Ok(StageReport {
        generated: generated.len(),
        adopted: adopted.len(),
        removed,
        bytes: manifest.total_bytes(),
        manifest_path,
        kinds: manifest
            .by_kind()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        local,
    })
}

/// Verify `resources/manifest.json` against disk. Used by doctor and tests.
pub fn verify_resources(resources: &Path) -> Result<Vec<crate::manifest::ManifestIssue>> {
    let manifest = ResourceManifest::load(&resources.join(MANIFEST_NAME))?;
    manifest.verify(resources)
}

fn guard_not_reference(resources: &Path) -> Result<()> {
    let workspace = crate::util::workspace_root();
    let reference = workspace.join("reference");
    let normalized = real_path(resources);
    let protected = real_path(&reference);
    if normalized.starts_with(&protected) {
        bail!(
            "refusing to write resources inside the read-only reference tree: {}\n\
             choose a path outside {}",
            resources.display(),
            reference.display()
        );
    }
    Ok(())
}

/// Resolve symlinks for existing paths, falling back to a lexical absolute
/// path for a directory that is about to be created.
fn real_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let absolute = absolute_lexical(path);
    if let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) {
        if let Ok(canonical) = fs::canonicalize(parent) {
            return canonical.join(name);
        }
    }
    absolute
}

/// Make a path absolute and remove `.` without touching the filesystem.
fn absolute_lexical(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn combined_kinds(
    generated: &[GeneratedFile],
    adopted: &[(PathBuf, &'static str)],
) -> BTreeMap<String, usize> {
    let mut kinds = BTreeMap::new();
    for file in generated {
        *kinds.entry(file.kind.to_string()).or_insert(0) += 1;
    }
    for (_, kind) in adopted {
        *kinds.entry((*kind).to_string()).or_insert(0) += 1;
    }
    kinds
}

/// Rule packs and seeds are authored by the scanner crates under
/// `resources/rules` / `resources/Database`. `stage-resources` adopts them
/// into the integrity manifest without rewriting them.
fn collect_adopted_original_files(resources: &Path) -> Result<Vec<(PathBuf, &'static str)>> {
    let mut out = Vec::new();
    for (top, kind) in [
        ("rules", "rules"),
        ("Database", "database-seed"),
        ("original", "original"),
        ("branding", "branding"),
    ] {
        let dir = resources.join(top);
        if !dir.is_dir() {
            continue;
        }
        collect_files_recursive(&dir, resources, kind, &mut out)?;
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn forbidden_adopted_extension(name: &str) -> bool {
    matches!(
        name.rsplit_once('.').map(|(_, extension)| extension),
        Some("exe" | "dll" | "dbd" | "lng" | "sys" | "drv")
    )
}

/// Test fixtures and anything named after EasyList are deliberately kept out
/// of the redistributed bundle. They may exist in the working tree, but only
/// original runtime rule packs belong in `resources/rules/`.
fn is_test_or_easylist_fixture(name: &str) -> bool {
    name.contains("easylist") || name.contains("fixture") || name.contains("demo")
}

fn collect_files_recursive(
    dir: &Path,
    resources: &Path,
    kind: &'static str,
    out: &mut Vec<(PathBuf, &'static str)>,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("reading {}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_files_recursive(&path, resources, kind, out)?;
        } else if file_type.is_file() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with('.')
                || forbidden_adopted_extension(&name)
                || is_test_or_easylist_fixture(&name)
            {
                continue;
            }
            if let Ok(relative) = path.strip_prefix(resources) {
                out.push((relative.to_path_buf(), kind));
            }
        }
    }
    Ok(())
}

fn remove_stale_entries(
    resources: &Path,
    previous: &ResourceManifest,
    keep: &BTreeSet<String>,
) -> Result<usize> {
    let mut removed = 0usize;
    for entry in &previous.files {
        if keep.contains(&entry.path) {
            continue;
        }
        let relative = Path::new(&entry.path);
        // Never touch user-owned local files, even if an old manifest mentions
        // them.
        if relative
            .components()
            .next()
            .map(|c| c.as_os_str() == LOCAL_DIR)
            .unwrap_or(false)
        {
            continue;
        }
        if !is_safe_relative(relative) {
            continue;
        }
        if remove_file_if_present(&resources.join(relative))? {
            removed += 1;
        }
    }
    Ok(removed)
}

fn inspect_local(options: &StageOptions<'_>) -> Result<LocalStageReport> {
    let Some(install) = options.from_install else {
        return Ok(LocalStageReport::default());
    };
    let assets = collect_install_assets(install)?;
    let mut bytes = 0u64;
    let mut linked = 0usize;
    for relative in assets.keys() {
        let source = install.join(relative);
        let metadata =
            fs::metadata(&source).with_context(|| format!("reading {}", source.display()))?;
        bytes += metadata.len();
        // Dry-run cannot know whether the symlink will succeed; report the
        // intended primary mode.
        #[cfg(unix)]
        {
            linked += 1;
        }
        #[cfg(not(unix))]
        {
            let _ = &mut linked;
        }
    }
    Ok(LocalStageReport {
        enabled: true,
        linked,
        copied: 0,
        bytes,
        manifest_path: Some(options.resources.join(LOCAL_DIR).join(LOCAL_MANIFEST)),
    })
}

fn stage_local(options: &StageOptions<'_>) -> Result<LocalStageReport> {
    let Some(install) = options.from_install else {
        return Ok(LocalStageReport::default());
    };
    if !install.is_dir() {
        bail!(
            "--from-install path is not a directory: {}\n\
             expected an installed Advanced SystemCare folder",
            install.display()
        );
    }
    let local_root = options.resources.join(LOCAL_DIR);
    if absolute_lexical(install).starts_with(absolute_lexical(&local_root))
        || absolute_lexical(&local_root).starts_with(absolute_lexical(install))
    {
        bail!(
            "--from-install must not overlap resources/local ({} and {})",
            install.display(),
            local_root.display()
        );
    }

    let assets = collect_install_assets(install)?;
    if assets.is_empty() {
        bail!(
            "no supported runtime assets found under {}\n\
             expected Language/*.lng, Config/*.ini, skin/*.dll, Database/*.db or \
             Surfing Protection files from an installed copy",
            install.display()
        );
    }

    ensure_dir(&local_root)?;
    let previous = load_local_manifest(&local_root.join(LOCAL_MANIFEST))?;
    let keep: BTreeSet<String> = assets.keys().map(|path| path_to_slash(path)).collect();
    if let Some(previous) = &previous {
        for entry in &previous.files {
            if keep.contains(&entry.path) {
                continue;
            }
            let relative = Path::new(&entry.path);
            if is_safe_relative(relative) {
                remove_file_if_present(&local_root.join(relative))?;
            }
        }
    }

    let mut files = Vec::with_capacity(assets.len());
    let mut linked = 0usize;
    let mut copied = 0usize;
    let mut bytes = 0u64;
    for (relative, kind) in &assets {
        let source = install.join(relative);
        let destination = local_root.join(relative);
        if let Some(parent) = destination.parent() {
            ensure_dir(parent)?;
        }
        remove_file_if_present(&destination)?;
        let mode = if link_file(&source, &destination).is_ok() {
            linked += 1;
            "symlink"
        } else {
            fs::copy(&source, &destination).with_context(|| {
                format!(
                    "copying user-owned {} to {}",
                    source.display(),
                    destination.display()
                )
            })?;
            copied += 1;
            "copy"
        };
        let metadata = fs::metadata(&destination)
            .with_context(|| format!("reading {}", destination.display()))?;
        bytes += metadata.len();
        files.push(LocalFile {
            path: path_to_slash(relative),
            source: absolute_lexical(&source).to_string_lossy().into_owned(),
            kind: (*kind).to_string(),
            bytes: metadata.len(),
            sha256: sha256_file(&destination)?,
            mode: mode.to_string(),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = LocalManifest {
        schema: 1,
        generator: format!("xtask {}", crate::XTASK_VERSION),
        generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        install_dir: absolute_lexical(install).to_string_lossy().into_owned(),
        note: "Local testing only. User-owned files. Never commit and never package.".into(),
        files,
    };
    write_local_manifest(&local_root.join(LOCAL_MANIFEST), &manifest)?;
    Ok(LocalStageReport {
        enabled: true,
        linked,
        copied,
        bytes,
        manifest_path: Some(local_root.join(LOCAL_MANIFEST)),
    })
}

fn load_local_manifest(path: &Path) -> Result<Option<LocalManifest>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    match serde_json::from_slice(&raw) {
        Ok(manifest) => Ok(Some(manifest)),
        Err(err) => {
            eprintln!(
                "warning: ignoring unreadable local manifest {}: {err}",
                path.display()
            );
            Ok(None)
        }
    }
}

fn write_local_manifest(path: &Path, manifest: &LocalManifest) -> Result<()> {
    let mut json = serde_json::to_string_pretty(manifest).context("serialising local manifest")?;
    json.push('\n');
    fs::write(path, json).with_context(|| format!("writing {}", path.display()))
}

fn link_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(source, destination)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(source, destination)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (source, destination);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "symlinks not supported on this platform",
        ))
    }
}

/// Runtime asset allow-list used only for `--from-install`.
///
/// This intentionally mirrors the compatibility files a user might need to
/// exercise localisation, skins and lists. Executables and non-skin DLLs are
/// never selected.
fn collect_install_assets(install: &Path) -> Result<BTreeMap<PathBuf, &'static str>> {
    let mut out = BTreeMap::new();
    if !install.is_dir() {
        return Ok(out);
    }
    walk_install(install, install, 0, &mut out)?;
    Ok(out)
}

fn walk_install(
    root: &Path,
    current: &Path,
    depth: usize,
    out: &mut BTreeMap<PathBuf, &'static str>,
) -> Result<()> {
    if depth > 8 {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(current)
        .with_context(|| format!("reading {}", current.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("reading {}", current.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("reading file type for {}", path.display()))?;
        if file_type.is_dir() {
            walk_install(root, &path, depth + 1, out)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let relative = match path.strip_prefix(root) {
            Ok(relative) => relative.to_path_buf(),
            Err(_) => continue,
        };
        if let Some(kind) = classify_install_asset(&relative) {
            out.insert(relative, kind);
        }
    }
    Ok(())
}

fn classify_install_asset(relative: &Path) -> Option<&'static str> {
    let name = relative.file_name()?.to_str()?;
    let parent = relative.parent().unwrap_or_else(|| Path::new(""));
    let lower_name = name.to_ascii_lowercase();
    let extension = lower_name
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .unwrap_or("");
    let parent_text = path_to_slash(parent).to_ascii_lowercase();

    if parent_text == "language" && extension == "lng" {
        return Some("language");
    }
    if parent_text == "toolbox_language" && extension == "lng" {
        return Some("toolbox-language");
    }
    if parent_text == "config" && extension == "ini" {
        return Some("config");
    }
    if parent_text == "update" && extension == "ini" {
        return Some("update");
    }
    if parent_text == "skin" && extension == "dll" {
        return Some("skin");
    }
    if parent_text == "database" && extension == "db" {
        return Some("database");
    }
    if parent_text == "surfing protection/adblock/db" && extension == "txt" {
        return Some("adblock-db");
    }
    if parent_text == "surfing protection/adblock/js" && extension == "js" {
        return Some("adblock-js");
    }
    let native_manifest = (lower_name.starts_with("nativemsg") && extension == "json")
        || lower_name == "appmanifest.json";
    if native_manifest {
        return Some("native-messaging");
    }
    None
}

fn generated_files() -> Vec<GeneratedFile> {
    let version = env!("CARGO_PKG_VERSION");
    vec![
        GeneratedFile {
            relative: "Language/English.lng",
            kind: "language",
            bytes: encode_utf16le(&english_language_text()),
        },
        GeneratedFile {
            relative: "Config/Common.ini",
            kind: "config",
            bytes: encode_utf16le(&common_config_text()),
        },
        GeneratedFile {
            relative: "Update/Update.ini",
            kind: "update",
            bytes: encode_utf16le(&sample_update_text(version)),
        },
        GeneratedFile {
            relative: "Update/appver-ac.ini",
            kind: "update",
            bytes: encode_utf16le(&sample_appver_text(version)),
        },
        GeneratedFile {
            relative: "Surfing Protection/Adblock/db/asc-rs-rules.txt",
            kind: "adblock-db",
            bytes: ADBLOCK_RULES.as_bytes().to_vec(),
        },
        GeneratedFile {
            relative: "Surfing Protection/Adblock/db/asc-rs-whitelist.txt",
            kind: "adblock-db",
            bytes: ADBLOCK_WHITELIST.as_bytes().to_vec(),
        },
        GeneratedFile {
            relative: "Surfing Protection/Adblock/js/asc-rs-inject.js",
            kind: "adblock-js",
            bytes: ADBLOCK_JS.as_bytes().to_vec(),
        },
        GeneratedFile {
            relative: "skin/README.txt",
            kind: "skin-note",
            bytes: SKIN_README.as_bytes().to_vec(),
        },
        GeneratedFile {
            relative: "Database/README.txt",
            kind: "database-note",
            bytes: DATABASE_README.as_bytes().to_vec(),
        },
        GeneratedFile {
            relative: "README.md",
            kind: "docs",
            bytes: RESOURCES_README.as_bytes().to_vec(),
        },
    ]
}

fn english_language_text() -> String {
    let mut text = String::from(
        "; ASC-RS original English UI strings, generated by xtask.\r\n\
         [ASC_RS]\r\n",
    );
    for (key, label) in module_labels() {
        text.push_str(&format!("{key}={label}\r\n"));
    }
    for (key, value) in [
        ("Button_Scan", "Scan"),
        ("Button_Clean", "Clean"),
        ("Button_Optimize", "Optimize"),
        ("Button_Protect", "Protect"),
        ("Button_Toolbox", "Toolbox"),
        ("Button_Settings", "Settings"),
        ("Button_Exit", "Exit"),
        ("Label_Health", "System Health"),
        ("Label_Ready", "Ready to scan"),
        ("Label_Scanning", "Scanning..."),
        ("Label_Cleaning", "Cleaning..."),
        ("Label_Complete", "Complete"),
        ("Label_NoProblems", "No problems found"),
        ("Label_Problems", "Problems found"),
    ] {
        text.push_str(&format!("{key}={value}\r\n"));
    }
    text
}

fn module_labels() -> Vec<(&'static str, String)> {
    const EXTRA_KEYS: [&str; 6] = [
        "wmStartupOptimize",
        "wmDriverUpdater",
        "wmSoftwareUpdater",
        "wmRamClean",
        "wmBrowserClean",
        "wmPluginClean",
    ];
    let mut keys: Vec<&'static str> = ModuleId::ALL.iter().map(|id| id.key()).collect();
    keys.extend(EXTRA_KEYS);
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        if let Some(module) = ModuleId::from_key(key) {
            out.push((module.label_key(), humanize_variant(&format!("{module:?}"))));
        }
    }
    out
}

fn humanize_variant(variant: &str) -> String {
    let mut out = String::new();
    let mut previous_lower = false;
    for ch in variant.chars() {
        if ch.is_ascii_uppercase() && previous_lower {
            out.push(' ');
        }
        out.push(ch);
        previous_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    out
}

fn common_config_text() -> String {
    format!(
        "; ASC-RS original sample configuration. Safe to edit for local experiments.\r\n\
         ; The real application writes user settings under %APPDATA%/IObit/Advanced SystemCare.\r\n\
         [Main]\r\n\
         Language=English\r\n\
         Skin=default\r\n\
         Edition=Free\r\n\
         AutoCare=1\r\n\
         AutoSweep=1\r\n\
         AutoCleanTime=3\r\n\
         AutoCleanNum=150\r\n\
         AutoCleanSize=524288000\r\n\
         DeepScan=0\r\n\
         BackupBeforeFix=1\r\n\
         Notify=1\r\n\
         MinimizeToTray=1\r\n\
         StartWithWindows=0\r\n\
         [Protect]\r\n\
         BrowserProtection=1\r\n\
         DNSProtect=0\r\n\
         RealTimeProtect=1\r\n\
         [Update]\r\n\
         Channel=stable\r\n\
         ProductVersion={}\r\n",
        env!("CARGO_PKG_VERSION")
    )
}

fn sample_update_text(version: &str) -> String {
    format!(
        "; ASC-RS original sample update manifest.\r\n\
         ; Replace the example.invalid endpoints with your own distribution server.\r\n\
         [Version]\r\nMain={version}\r\n\r\n\
         [FreeServer]\r\n0=https://example.invalid/asc-rs/update/\r\n\r\n\
         [FreeUpdate]\r\n\
         DisplayName=AegisCare {version}\r\n\
         AppName=aegiscare-update\r\n\
         MD5=00000000000000000000000000000000\r\n\
         Size=0\r\n\
         Info=Placeholder manifest generated by ASC-RS xtask.\r\n\r\n\
         [FreeUpdatePmt]\r\nPmt=/S\r\n\
         Pmt2=/S /NoRestart\r\n"
    )
}

fn sample_appver_text(version: &str) -> String {
    format!(
        "; ASC-RS original component version sample.\r\n\
         [Appversion]\r\nasc={version}\r\n"
    )
}

const ADBLOCK_RULES: &str = "\
! Title: ASC-RS original starter rules
! Homepage: https://example.invalid/asc-rs
! These rules were authored for the clean-room rebuild. They deliberately use
! reserved example.invalid host names so they are safe to ship and test.
||ads.example.invalid^
||analytics.example.invalid^
||tracker.example.invalid^
/ads/banner_$image
/analytics/collect$script
##.asc-rs-sponsored
##[data-asc-rs-ad]
";

const ADBLOCK_WHITELIST: &str = "\
! ASC-RS original whitelist sample. Keep entries local to this file.
@@||example.com^$document
@@||example.org^$document
";

const ADBLOCK_JS: &str = "\
// ASC-RS original cosmetic helper. No IObit code or data is included.
// It hides elements marked by the bundled original rule set.
(function () {
  'use strict';
  if (typeof document === 'undefined') return;
  var selectors = ['.asc-rs-sponsored', '[data-asc-rs-ad]'];
  function sweep() {
    for (var i = 0; i < selectors.length; i += 1) {
      var nodes = document.querySelectorAll(selectors[i]);
      for (var j = 0; j < nodes.length; j += 1) {
        if (nodes[j] && nodes[j].style) nodes[j].style.display = 'none';
      }
    }
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', sweep, { once: true });
  } else {
    sweep();
  }
})();
";

const SKIN_README: &str = "\
ASC-RS does not bundle or redistribute IObit skin DLLs.
The GUI draws its default theme when no skin is present.

For local testing against your own installation, run:

  cargo run -p xtask -- stage-resources --from-install \"<installed copy>\"

That materialises user-owned files under resources/local/ (git-ignored and
never packaged). Point ASC_INSTALL_DIR at the installed copy to load skins
directly without copying anything.
";

const DATABASE_README: &str = "\
ASC-RS does not bundle or redistribute IObit database files (*.db, *.dbd).
The rebuild generates its own original rule data at runtime or ships small
text rule sets authored for this project.

For local compatibility testing, `stage-resources --from-install` may link
files from your own installation into resources/local/. That directory is
git-ignored and excluded by `xtask package`.
";

const RESOURCES_README: &str = "\
# ASC-RS bundled resources

Everything in this directory except `local/` is original content. Most files
are generated by `cargo run -p xtask -- stage-resources`; original rule packs
under `rules/`, seeds under `Database/` and assets under `original/` may be
authored by the feature crates and are adopted into `manifest.json` unchanged.
The bundle contains:

- generated English UI strings (`Language`, `Toolbox_Language`);
- sample configuration and update manifests (`Config`, `Update`);
- an original, deliberately small adblock rule set and cosmetic script;
- original scanner rule packs (`rules/`) and original assets (`original/`);
- documentation placeholders for skins and databases.

No proprietary IObit `.lng`, `.dll`, `.db`, `.dbd`, EasyList-derived list or
other shipped asset is copied here.

## Local testing with a user-owned installation

`--from-install <dir>` links or copies runtime assets from a copy of the
product you own into `resources/local/`, which is git-ignored and never
included in a package. The application should prefer `resources/local/` when
present and otherwise fall back to the original resources and English strings.

See `docs/BUILD.md` for details.
";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ManifestFile, ResourceManifest};

    fn write(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, bytes).expect("write");
    }

    #[test]
    fn generates_only_original_resources() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = dir.path().join("resources");
        let report = stage_resources(&StageOptions {
            resources: &resources,
            from_install: None,
            dry_run: false,
        })
        .expect("stage");
        assert!(report.generated >= 10);
        assert!(report.local.manifest_path.is_none());
        assert!(!resources.join(LOCAL_DIR).exists());
        assert!(resources.join("Language/English.lng").is_file());
        assert!(resources
            .join("Surfing Protection/Adblock/db/asc-rs-rules.txt")
            .is_file());

        let manifest = ResourceManifest::load(&resources.join(MANIFEST_NAME)).expect("manifest");
        assert_eq!(manifest.files.len(), report.generated + report.adopted);
        assert!(manifest.verify(&resources).expect("verify").is_empty());
        for entry in &manifest.files {
            assert!(
                entry.source.starts_with("builtin:xtask/"),
                "unexpected source {}",
                entry.source
            );
            assert!(!entry.path.to_ascii_lowercase().ends_with(".dll"));
            assert!(!entry.path.to_ascii_lowercase().ends_with(".exe"));
            assert!(!entry.path.to_ascii_lowercase().ends_with(".db"));
        }

        // No proprietary extensions are staged by the default command.
        let all_paths: Vec<String> = manifest.files.iter().map(|f| f.path.clone()).collect();
        assert!(!all_paths
            .iter()
            .any(|p| p.contains("Toolbox_Language/English.lng")
                && p != "Toolbox_Language/English.lng"));
    }

    #[test]
    fn dry_run_writes_nothing() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = dir.path().join("resources");
        let report = stage_resources(&StageOptions {
            resources: &resources,
            from_install: None,
            dry_run: true,
        })
        .expect("dry run");
        assert!(report.generated > 0);
        assert!(!resources.exists());
    }

    #[test]
    fn stale_generated_files_are_removed_but_local_is_protected() {
        let dir = tempfile::tempdir().expect("temp");
        let resources = dir.path().join("resources");
        write(&resources.join("Language/Old.lng"), b"old");
        write(&resources.join("local/manual.lng"), b"user-owned");
        let mut previous = ResourceManifest::new("test", None);
        previous.files.push(ManifestFile {
            path: "Language/Old.lng".into(),
            source: "old".into(),
            bytes: 3,
            sha256: crate::hash::sha256_bytes(b"old"),
            kind: "language".into(),
            read_only: false,
        });
        previous.files.push(ManifestFile {
            path: "local/manual.lng".into(),
            source: "user".into(),
            bytes: 10,
            sha256: crate::hash::sha256_bytes(b"user-owned"),
            kind: "language".into(),
            read_only: false,
        });
        previous
            .save(&resources.join(MANIFEST_NAME))
            .expect("previous manifest");
        stage_resources(&StageOptions {
            resources: &resources,
            from_install: None,
            dry_run: false,
        })
        .expect("stage");
        assert!(!resources.join("Language/Old.lng").exists());
        assert_eq!(
            fs::read(resources.join("local/manual.lng")).expect("local"),
            b"user-owned"
        );
    }

    #[test]
    fn from_install_stays_under_local() {
        let dir = tempfile::tempdir().expect("temp");
        let install = dir.path().join("install");
        let resources = dir.path().join("resources");
        write(&install.join("Language/English.lng"), b"user lng");
        write(&install.join("skin/classic.dll"), b"user skin");
        write(&install.join("Database/seed.db"), b"user db");
        write(&install.join("ASC.exe"), b"never copied");
        write(&install.join("plugin.dll"), b"never copied");
        write(
            &install.join("Surfing Protection/Adblock/db/easylist.txt"),
            b"list",
        );
        write(
            &install.join("Surfing Protection/Adblock/js/inject.js"),
            b"js",
        );

        let report = stage_resources(&StageOptions {
            resources: &resources,
            from_install: Some(&install),
            dry_run: false,
        })
        .expect("stage");
        assert!(report.local.enabled);
        assert_eq!(report.local.copied + report.local.linked, 5);

        assert!(resources.join("local/Language/English.lng").is_file());
        assert!(resources.join("local/skin/classic.dll").is_file());
        assert!(!resources.join("local/ASC.exe").exists());
        assert!(!resources.join("local/plugin.dll").exists());
        // The generated standalone English file exists, but it is our content.
        let staged = fs::read(resources.join("Language/English.lng")).expect("generated");
        assert_ne!(staged, b"user lng");

        let manifest = ResourceManifest::load(&resources.join(MANIFEST_NAME)).expect("manifest");
        assert!(manifest
            .files
            .iter()
            .all(|file| !file.path.starts_with("local/")));
        assert!(resources.join("local/manifest.json").is_file());
    }

    #[test]
    fn generated_english_contains_module_strings() {
        let text = english_language_text();
        assert!(text.contains("M_JunkFiles=Junk Files Clean"));
        assert!(text.contains("M_MalwareRemoval=Malware Removal"));
        assert!(!text.contains("IObit"));
    }
}
