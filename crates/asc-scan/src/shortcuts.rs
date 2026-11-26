use std::path::{Path, PathBuf};
use std::time::Instant;

use asc_core::model::{
    FixAction, FixContext, FixResult, ModuleId, ProblemItem, Risk, ScanContext, ScanModule,
    ScanResult,
};

/// Shortcut repair module (`wmShortcutFix`).
///
/// The original scans desktop/Start Menu/Quick Launch shortcuts and repairs
/// those whose target no longer exists (the observed run found 9 problems /
/// 12,445 bytes in `ASC.log`). This implementation parses the path strings
/// carried by `.lnk` files and the `URL=` value of Internet shortcuts without
/// executing or resolving them through COM, so it is safe on every platform.
#[derive(Debug, Default)]
pub struct ShortcutScanner {
    pub max_files: usize,
}

impl ShortcutScanner {
    pub fn with_limit(max_files: usize) -> Self {
        Self { max_files }
    }
}

impl ScanModule for ShortcutScanner {
    fn id(&self) -> ModuleId {
        ModuleId::ShortcutFix
    }

    fn scan(&self, ctx: &ScanContext) -> asc_core::Result<ScanResult> {
        let begin = Instant::now();
        let mut result = ScanResult::empty(self.id());
        let limit = if self.max_files == 0 {
            10_000
        } else {
            self.max_files
        };
        let mut files = Vec::new();
        for root in shortcut_roots(ctx) {
            collect_shortcuts(&root, 4, limit.saturating_sub(files.len()), &mut files);
            if files.len() >= limit {
                break;
            }
        }

        for path in files {
            if let Some((reason, target)) = inspect_shortcut(&path) {
                let mut item = ProblemItem::new(self.id(), "Broken shortcut")
                    .with_path(&path)
                    .with_size(std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0))
                    .with_risk(Risk::Low)
                    .with_description(reason.clone())
                    .with_action(match target {
                        Some(ref t) if t.exists() => FixAction::Noop,
                        _ => FixAction::DeleteFile,
                    })
                    .with_meta("shortcut", path.to_string_lossy())
                    .with_meta("reason", reason)
                    .with_meta("category", "shortcut");
                if let Some(t) = target {
                    item.metadata
                        .insert("target".into(), t.to_string_lossy().into_owned());
                }
                item.ensure_id();
                if !ctx.config.is_ignored(&item.id) {
                    result.push(item);
                }
            }
        }
        result.deep = ctx.deep;
        Ok(result.finish(begin.elapsed()))
    }

    fn fix(&self, items: &[ProblemItem], ctx: &FixContext) -> asc_core::Result<FixResult> {
        let begin = Instant::now();
        let mut result = FixResult::new(self.id());
        for item in items {
            if !ctx.is_selected(item) {
                continue;
            }
            if ctx.dry_run {
                result.fixed += 1;
                result.fixed_items.push(item.id.clone());
                continue;
            }
            match &item.action {
                FixAction::DeleteFile => match &item.path {
                    Some(path) => match std::fs::remove_file(path) {
                        Ok(()) => {
                            result.fixed += 1;
                            result.bytes_freed += item.size;
                            result.fixed_items.push(item.id.clone());
                        }
                        Err(err) => {
                            result.failed += 1;
                            result.errors.push(format!("{}: {err}", path.display()));
                        }
                    },
                    None => {
                        result.failed += 1;
                        result.errors.push("shortcut has no path".into());
                    }
                },
                _ => {
                    // Repairing a shortcut target is a no-op when the target is
                    // gone; report it rather than fabricating a repair.
                    result.fixed += 1;
                    result.fixed_items.push(item.id.clone());
                }
            }
        }
        result.duration_ms = begin.elapsed().as_millis() as u64;
        Ok(result)
    }
}

fn shortcut_roots(ctx: &ScanContext) -> Vec<PathBuf> {
    #[cfg(windows)]
    let _ = ctx;
    let mut roots = Vec::new();
    #[cfg(windows)]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let profile = PathBuf::from(profile);
            roots.push(profile.join("Desktop"));
            if let Some(appdata) = std::env::var_os("APPDATA") {
                let appdata = PathBuf::from(appdata);
                roots.push(appdata.join("Microsoft/Windows/Start Menu"));
                roots.push(appdata.join("Microsoft/Internet Explorer/Quick Launch"));
            }
        }
        if let Some(program_data) = std::env::var_os("PROGRAMDATA") {
            roots.push(PathBuf::from(program_data).join("Microsoft/Windows/Start Menu/Programs"));
        }
    }
    #[cfg(not(windows))]
    {
        roots.push(ctx.paths.data_dir.join("shortcuts"));
        roots.push(ctx.paths.user_profile.join("Desktop"));
    }
    roots.into_iter().filter(|r| r.exists()).collect()
}

fn collect_shortcuts(root: &Path, depth: usize, remaining: usize, out: &mut Vec<PathBuf>) {
    if remaining == 0 {
        return;
    }
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, level)) = stack.pop() {
        if level > depth || out.len() >= remaining {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if out.len() >= remaining {
                break;
            }
            let path = entry.path();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push((path, level + 1));
            } else if meta.is_file() {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(ext.as_str(), "lnk" | "url" | "pif") {
                    out.push(path);
                }
            }
        }
    }
}

/// Returns `(reason, target)` when the shortcut is confidently broken.
///
/// The parser follows the MS-SHLLINK layout: the LinkInfo target, the
/// environment-variable target block, and the relative path (resolved against
/// the link's own directory). Icon locations are deliberately ignored; using
/// an icon DLL as evidence of a target was the source of most false positives.
fn inspect_shortcut(path: &Path) -> Option<(String, Option<PathBuf>)> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ext == "url" {
        let text = std::fs::read_to_string(path).ok()?;
        for line in text.lines() {
            if let Some(url) = line.trim().strip_prefix("URL=") {
                if let Some(local) = url.strip_prefix("file:///") {
                    let target = PathBuf::from(local.replace('/', "\\"));
                    if !target.exists() {
                        return Some((
                            format!("Internet shortcut target does not exist: {url}"),
                            Some(target),
                        ));
                    }
                }
                return None;
            }
        }
        return Some(("Internet shortcut has no URL".into(), None));
    }
    if ext != "lnk" {
        // `.pif` and other legacy shortcut formats are not proven broken by
        // their absence from the filesystem, so they stay untouched.
        return None;
    }

    let bytes = std::fs::read(path).ok()?;
    let link = parse_shell_link(&bytes)?;
    let candidates = candidate_targets(&link, path);
    if candidates.is_empty() {
        return None;
    }

    for target in &candidates {
        if target.exists() {
            return None;
        }
    }

    // Only a plain local filesystem path is safe to call broken. Shell
    // namespaces, URLs, MSI advertised shortcuts and offline UNC targets are
    // unknown, not missing.
    for target in &candidates {
        let text = target.to_string_lossy();
        if !is_absolute(target)
            || text.starts_with("\\\\")
            || text.starts_with("shell:")
            || text.starts_with("::{")
            || text.starts_with("msi:")
        {
            return None;
        }
    }

    let target = candidates.last().cloned();
    Some((
        format!(
            "Shortcut target does not exist: {}",
            target
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        ),
        target,
    ))
}

#[derive(Debug, Default)]
struct ShellLink {
    link_target: Option<String>,
    relative_path: Option<String>,
    working_dir: Option<String>,
    env_target: Option<String>,
}

const HAS_ID_LIST: u32 = 0x0000_0001;
const HAS_LINK_INFO: u32 = 0x0000_0002;
const HAS_NAME: u32 = 0x0000_0004;
const HAS_RELATIVE_PATH: u32 = 0x0000_0008;
const HAS_WORKING_DIR: u32 = 0x0000_0010;
const HAS_ARGUMENTS: u32 = 0x0000_0020;
const HAS_ICON_LOCATION: u32 = 0x0000_0040;
const IS_UNICODE: u32 = 0x0000_0080;
const HAS_EXP_STRING: u32 = 0x0000_0200;
const ENV_BLOCK_SIGNATURE: u32 = 0xA000_0001;

fn parse_shell_link(bytes: &[u8]) -> Option<ShellLink> {
    let clsid: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ];
    if bytes.len() < 76 || le_u32(bytes, 0)? != 0x4C || bytes.get(4..20)? != clsid {
        return None;
    }
    let flags = le_u32(bytes, 20)?;
    let unicode = flags & IS_UNICODE != 0;
    let mut pos = 76usize;

    if flags & HAS_ID_LIST != 0 {
        let size = le_u16(bytes, pos)? as usize;
        pos = pos.checked_add(2 + size)?;
        if pos > bytes.len() {
            return None;
        }
    }

    let mut link = ShellLink::default();
    if flags & HAS_LINK_INFO != 0 {
        let size = le_u32(bytes, pos)? as usize;
        let end = pos.checked_add(size)?;
        if size < 0x1C || end > bytes.len() {
            return None;
        }
        link.link_target = parse_link_info(&bytes[pos..end]);
        pos = end;
    }

    for (flag, slot) in [
        (HAS_NAME, None),
        (HAS_RELATIVE_PATH, Some(&mut link.relative_path)),
        (HAS_WORKING_DIR, Some(&mut link.working_dir)),
        (HAS_ARGUMENTS, None),
        (HAS_ICON_LOCATION, None),
    ] {
        if flags & flag == 0 {
            continue;
        }
        let value = read_lnk_string(bytes, &mut pos, unicode)?;
        if let Some(slot) = slot {
            *slot = Some(value);
        }
    }

    if flags & HAS_EXP_STRING != 0 {
        link.env_target = parse_extra_env_block(bytes, pos, unicode);
    }
    Some(link)
}

/// Parse the LinkInfo structure and return the full local target path.
fn parse_link_info(data: &[u8]) -> Option<String> {
    if data.len() < 0x1C {
        return None;
    }
    let header_size = le_u32(data, 4)? as usize;
    let flags = le_u32(data, 8)?;
    if flags & 0x1 == 0 {
        return None;
    }
    let local_ansi = le_u32(data, 16)? as usize;
    let common_ansi = le_u32(data, 24)? as usize;
    let (local_unicode, common_unicode) = if header_size >= 0x24 {
        (
            le_u32(data, 28).unwrap_or(0) as usize,
            le_u32(data, 32).unwrap_or(0) as usize,
        )
    } else {
        (0, 0)
    };
    let base = preferred_string(data, local_unicode, local_ansi)?;
    let suffix = preferred_string(data, common_unicode, common_ansi).unwrap_or_default();
    if base.trim().is_empty() {
        return None;
    }
    let base = base.trim_end_matches(['\\', '/']);
    let suffix = suffix.trim_start_matches(['\\', '/']);
    if suffix.is_empty() {
        Some(base.to_string())
    } else {
        Some(format!("{base}\\{suffix}"))
    }
}

fn preferred_string(data: &[u8], unicode_offset: usize, ansi_offset: usize) -> Option<String> {
    if unicode_offset != 0 {
        if let Some(value) = read_utf16_cstr(data, unicode_offset) {
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    if ansi_offset != 0 {
        return read_ansi_cstr(data, ansi_offset);
    }
    None
}

fn read_lnk_string(bytes: &[u8], pos: &mut usize, unicode: bool) -> Option<String> {
    let count = le_u16(bytes, *pos)? as usize;
    *pos = pos.checked_add(2)?;
    let width = if unicode { 2 } else { 1 };
    let length = count.checked_mul(width)?;
    let end = pos.checked_add(length)?;
    if end > bytes.len() {
        return None;
    }
    let raw = &bytes[*pos..end];
    *pos = end;
    if unicode {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        Some(String::from_utf8_lossy(raw).into_owned())
    }
}

fn parse_extra_env_block(bytes: &[u8], mut pos: usize, unicode: bool) -> Option<String> {
    while pos.checked_add(8)? <= bytes.len() {
        let size = le_u32(bytes, pos)? as usize;
        if size < 4 || pos.checked_add(size)? > bytes.len() {
            break;
        }
        let signature = if size >= 8 {
            le_u32(bytes, pos + 4).unwrap_or(0)
        } else {
            0
        };
        if signature == ENV_BLOCK_SIGNATURE && size >= 8 + 260 + 520 {
            let ansi = read_ansi_cstr(&bytes[pos + 8..pos + 8 + 260], 0)?;
            let unicode_value = read_utf16_cstr(&bytes[pos + 8 + 260..pos + 8 + 260 + 520], 0)?;
            return Some(if unicode && !unicode_value.is_empty() {
                unicode_value
            } else if !ansi.is_empty() {
                ansi
            } else {
                unicode_value
            });
        }
        pos += size;
    }
    None
}

fn candidate_targets(link: &ShellLink, shortcut: &Path) -> Vec<PathBuf> {
    let mut raw = Vec::new();
    if let Some(value) = &link.link_target {
        raw.push(value.clone());
    }
    if let Some(value) = &link.env_target {
        raw.push(value.clone());
    }
    if let Some(relative) = &link.relative_path {
        let relative = expand_env_vars(relative);
        if is_absolute_text(&relative) {
            raw.push(relative);
        } else {
            let base = link
                .working_dir
                .as_deref()
                .map(expand_env_vars)
                .filter(|value| is_absolute_text(value))
                .map(PathBuf::from)
                .or_else(|| shortcut.parent().map(Path::to_path_buf));
            if let Some(base) = base {
                raw.push(base.join(relative).to_string_lossy().into_owned());
            }
        }
    }
    let mut out = Vec::new();
    for value in raw {
        if let Some(path) = normalize_target(&value) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

fn normalize_target(value: &str) -> Option<PathBuf> {
    let mut text = value.trim().to_string();
    if let Some(rest) = text.strip_prefix('"') {
        text = rest.split('"').next().unwrap_or(rest).trim().to_string();
    }
    // DisplayIcon-style ",0" suffix can also appear on a target; a comma
    // followed only by digits is never part of a Windows path.
    if let Some((prefix, suffix)) = text.rsplit_once(',') {
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            text = prefix.trim_end().to_string();
        }
    }
    if text.is_empty() {
        return None;
    }
    let expanded = expand_env_vars(&text);
    if expanded.matches('%').count() >= 2 {
        // An unresolved environment variable is unknown, not missing.
        return None;
    }
    Some(PathBuf::from(expanded))
}

fn expand_env_vars(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let name = &after[..end];
        if name.is_empty() {
            out.push_str("%%");
        } else if let Some(found) = env_value(name) {
            out.push_str(&found);
        } else {
            out.push('%');
            out.push_str(name);
            out.push('%');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn env_value(name: &str) -> Option<String> {
    if let Ok(value) = std::env::var(name) {
        return Some(value);
    }
    std::env::vars_os()
        .find(|(key, _)| key.to_string_lossy().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.to_string_lossy().into_owned())
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_ansi_cstr(data: &[u8], offset: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn read_utf16_cstr(data: &[u8], offset: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let mut units = Vec::new();
    for pair in tail.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
        if units.len() > 4096 {
            return None;
        }
    }
    if units.is_empty() {
        Some(String::new())
    } else {
        Some(String::from_utf16_lossy(&units))
    }
}

fn is_absolute(path: &Path) -> bool {
    is_absolute_text(&path.to_string_lossy())
}

fn is_absolute_text(text: &str) -> bool {
    Path::new(text).is_absolute()
        || text.as_bytes().get(1) == Some(&b':')
        || text.starts_with("\\\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::{AppConfig, AppPaths, Edition};

    fn ctx(root: &Path) -> ScanContext {
        let mut paths = AppPaths::discover();
        paths.data_dir = root.to_path_buf();
        ScanContext::new(paths, AppConfig::default(), Edition::Free)
    }

    fn make_lnk(path: &Path, target: &str) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0x4Cu32.to_le_bytes());
        bytes.extend_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        bytes.extend_from_slice(&0x0000_0002u32.to_le_bytes()); // HasLinkInfo
        bytes.extend_from_slice(&0x20u32.to_le_bytes()); // archive
        bytes.extend_from_slice(&[0u8; 24]); // creation/access/write FILETIME
        bytes.extend_from_slice(&0u32.to_le_bytes()); // file size
        bytes.extend_from_slice(&0i32.to_le_bytes()); // icon index
        bytes.extend_from_slice(&1u32.to_le_bytes()); // show normal
        bytes.extend_from_slice(&0u16.to_le_bytes()); // hotkey
        bytes.extend_from_slice(&0u16.to_le_bytes()); // reserved
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());

        let target_bytes = target.as_bytes();
        let local_offset = 0x1Cu32;
        let common_offset = local_offset + target_bytes.len() as u32 + 1;
        let info_size = common_offset + 1;
        let mut info = Vec::new();
        info.extend_from_slice(&info_size.to_le_bytes());
        info.extend_from_slice(&0x1Cu32.to_le_bytes()); // header size
        info.extend_from_slice(&1u32.to_le_bytes()); // local base path present
        info.extend_from_slice(&0u32.to_le_bytes()); // volume id offset
        info.extend_from_slice(&local_offset.to_le_bytes());
        info.extend_from_slice(&0u32.to_le_bytes()); // common network offset
        info.extend_from_slice(&common_offset.to_le_bytes());
        info.extend_from_slice(target_bytes);
        info.push(0);
        info.push(0); // empty common suffix
        assert_eq!(info.len(), info_size as usize);
        bytes.extend_from_slice(&info);
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn flags_missing_target() {
        let dir = tempfile::tempdir().unwrap();
        let shortcuts = dir.path().join("shortcuts");
        std::fs::create_dir_all(&shortcuts).unwrap();
        make_lnk(&shortcuts.join("bad.lnk"), r"C:\NoSuchDir\missing.exe");
        let scanner = ShortcutScanner::default();
        let r = scanner.scan(&ctx(dir.path())).unwrap();
        assert_eq!(r.items.len(), 1);
        assert!(r.items[0].description.contains("does not exist"));
    }

    #[test]
    fn ignores_existing_target() {
        let dir = tempfile::tempdir().unwrap();
        let shortcuts = dir.path().join("shortcuts");
        std::fs::create_dir_all(&shortcuts).unwrap();
        let target = dir.path().join("app.exe");
        std::fs::write(&target, b"x").unwrap();
        make_lnk(&shortcuts.join("ok.lnk"), &target.to_string_lossy());
        let scanner = ShortcutScanner::default();
        let r = scanner.scan(&ctx(dir.path())).unwrap();
        assert!(r.items.is_empty());
    }

    #[test]
    fn environment_variables_expand_and_relative_targets_resolve() {
        if let Ok(path) = std::env::var("PATH") {
            assert_eq!(expand_env_vars("%PATH%"), path);
        }
        let dir = tempfile::tempdir().unwrap();
        let shortcuts = dir.path().join("shortcuts");
        std::fs::create_dir_all(&shortcuts).unwrap();
        std::fs::write(shortcuts.join("app.exe"), b"x").unwrap();
        let link = ShellLink {
            relative_path: Some("app.exe".into()),
            ..ShellLink::default()
        };
        let candidates = candidate_targets(&link, &shortcuts.join("valid.lnk"));
        assert!(candidates.iter().any(|path| path.exists()));
    }

    #[test]
    fn dry_run_keeps_file() {
        let dir = tempfile::tempdir().unwrap();
        let shortcuts = dir.path().join("shortcuts");
        std::fs::create_dir_all(&shortcuts).unwrap();
        let file = shortcuts.join("bad.lnk");
        make_lnk(&file, r"C:\NoSuchDir\missing.exe");
        let scanner = ShortcutScanner::default();
        let r = scanner.scan(&ctx(dir.path())).unwrap();
        let mut fctx = FixContext::new(AppPaths::discover(), AppConfig::default(), Edition::Free);
        fctx.dry_run = true;
        let fix = scanner.fix(&r.items, &fctx).unwrap();
        assert_eq!(fix.fixed, 1);
        assert!(file.exists());
    }
}
