//! `.reg` backup export and restore.
//!
//! Files are written the way `regedit.exe` writes them: a UTF-16LE BOM,
//! `Windows Registry Editor Version 5.00`, CRLF line endings, `@` for the
//! default value and `dword:`/`hex(...)` encodings for non-string types.
//!
//! An optional `; asc-view=32` comment precedes keys that live in the 32/64
//! bit `WOW64` view; regedit ignores it and [`restore_reg`] uses it to put the
//! data back into the right view.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Local;

use asc_core::{AppPaths, AscError, Result};

use crate::backend::RegistryBackend;
use crate::key::{
    display_value_name, RegistryKey, RegistryValue, RegistryView, DEFAULT_VALUE_NAME,
};

/// A backup file created by [`RegistryBackup::export_keys`].
#[derive(Debug, Clone)]
pub struct BackupFile {
    /// File name stem, suitable for `FixResult::backup_id`.
    pub id: String,
    pub path: PathBuf,
    /// Number of key blocks written (including subkeys).
    pub keys: usize,
}

/// Export selected keys (and their subtrees) below a backup directory.
#[derive(Clone)]
pub struct RegistryBackup {
    backend: Arc<dyn RegistryBackend>,
}

impl std::fmt::Debug for RegistryBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryBackup")
            .field("backend", &self.backend.name())
            .finish()
    }
}

impl RegistryBackup {
    pub fn new(backend: Arc<dyn RegistryBackend>) -> Self {
        Self { backend }
    }

    /// Build a backup helper for the platform backend.
    pub fn from_paths(paths: &AppPaths) -> Result<Self> {
        Ok(Self::new(crate::platform_backend_for(paths)?))
    }

    pub fn backend(&self) -> &Arc<dyn RegistryBackend> {
        &self.backend
    }

    /// Export `keys` to a uniquely named `.reg` file in `dir`.
    ///
    /// `prefix` defaults to `RegistryFix` when empty. The returned `id` is the
    /// file stem, which the fix pipeline stores in `FixResult::backup_id`.
    pub fn export_keys(
        &self,
        keys: &[RegistryKey],
        dir: &Path,
        prefix: &str,
    ) -> Result<BackupFile> {
        std::fs::create_dir_all(dir).map_err(|err| AscError::io(dir, err))?;
        let prefix = if prefix.trim().is_empty() {
            "RegistryFix".to_string()
        } else {
            asc_core::util::sanitize_file_name(prefix)
        };
        let stamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
        let path = unique_path(dir, &prefix, &stamp)?;
        let written = export_reg_file(self.backend.as_ref(), keys, &path)?;
        let id = path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("{prefix}_{stamp}"));
        Ok(BackupFile {
            id,
            path,
            keys: written,
        })
    }

    /// Export the keys referenced by `ProblemItem`s. Returns `None` when the
    /// items do not reference any registry key (for example defrag estimates).
    pub fn export_items(
        &self,
        items: &[asc_core::ProblemItem],
        dir: &Path,
        prefix: &str,
    ) -> Result<Option<BackupFile>> {
        let keys = keys_for_items(items)?;
        if keys.is_empty() {
            return Ok(None);
        }
        self.export_keys(&keys, dir, prefix).map(Some)
    }

    /// Restore a `.reg` file through the backend.
    pub fn restore(&self, path: &Path, dry_run: bool) -> Result<RestoreReport> {
        restore_reg(path, self.backend.as_ref(), dry_run)
    }

    /// Alias for [`RegistryBackup::export_keys`].
    pub fn export(&self, keys: &[RegistryKey], dir: &Path, prefix: &str) -> Result<BackupFile> {
        self.export_keys(keys, dir, prefix)
    }

    /// Alias for [`RegistryBackup::export_items`].
    pub fn export_selected(
        &self,
        items: &[asc_core::ProblemItem],
        dir: &Path,
        prefix: &str,
    ) -> Result<Option<BackupFile>> {
        self.export_items(items, dir, prefix)
    }

    /// Alias for [`RegistryBackup::restore`].
    pub fn restore_reg(&self, path: &Path, dry_run: bool) -> Result<RestoreReport> {
        self.restore(path, dry_run)
    }
}

fn unique_path(dir: &Path, prefix: &str, stamp: &str) -> Result<PathBuf> {
    for attempt in 0..10_000u32 {
        let suffix = if attempt == 0 {
            String::new()
        } else {
            format!("_{attempt}")
        };
        let candidate = dir.join(format!("{prefix}_{stamp}{suffix}.reg"));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(AscError::Other(format!(
        "could not allocate a backup file name in {}",
        dir.display()
    )))
}

/// Extract the registry keys referenced by problem items.
pub fn keys_for_items(items: &[asc_core::ProblemItem]) -> Result<Vec<RegistryKey>> {
    let mut keys = Vec::new();
    for item in items {
        if let Some(key) = item_key(item)? {
            keys.push(key);
        }
    }
    Ok(dedupe_keys(keys))
}

fn item_key(item: &asc_core::ProblemItem) -> Result<Option<RegistryKey>> {
    let raw = item.metadata.get("registry_key").cloned().or_else(|| {
        item.path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
    });
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let mut key = match RegistryKey::parse(&raw) {
        Ok(key) => key,
        // `path` is also used for file-system items; silently ignore those
        // when building a registry backup.
        Err(_) if !item.metadata.contains_key("registry_key") => return Ok(None),
        Err(err) => return Err(err),
    };
    if let Some(view) = item
        .metadata
        .get("view")
        .or_else(|| item.metadata.get("registry_view"))
    {
        if let Some(view) = RegistryView::parse(view) {
            key = key.with_view(view);
        }
    }
    Ok(Some(key))
}

fn dedupe_keys(keys: Vec<RegistryKey>) -> Vec<RegistryKey> {
    let mut sorted = keys;
    sorted.sort_by(|a, b| {
        (a.hive, a.view, a.path.to_ascii_lowercase()).cmp(&(
            b.hive,
            b.view,
            b.path.to_ascii_lowercase(),
        ))
    });
    sorted.dedup_by(|a, b| {
        a.hive == b.hive && a.view == b.view && a.path.eq_ignore_ascii_case(&b.path)
    });
    let mut out: Vec<RegistryKey> = Vec::with_capacity(sorted.len());
    for key in sorted {
        if out
            .iter()
            .any(|existing| existing.is_ancestor_or_self(&key))
        {
            continue;
        }
        out.push(key);
    }
    out
}

/// Write `keys` and their subtrees to a valid `.reg` file.
///
/// Returns the number of key blocks written. Keys that do not exist are
/// skipped. When `keys` contains both a parent and a child, only the parent is
/// exported.
pub fn export_reg_file(
    backend: &dyn RegistryBackend,
    keys: &[RegistryKey],
    path: &Path,
) -> Result<usize> {
    let mut existing = Vec::new();
    for key in dedupe_keys(keys.to_vec()) {
        match backend.key_exists(&key) {
            Ok(true) => existing.push(key),
            Ok(false) => {}
            Err(AscError::NotFound(_)) => {}
            Err(err) => return Err(err),
        }
    }
    let mut text = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    let mut written = 0usize;
    for key in &existing {
        written += export_key(backend, key, &mut text)?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| AscError::io(parent, err))?;
    }
    let mut bytes = Vec::with_capacity(text.len() * 2 + 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    write_private(path, &bytes)?;
    Ok(written)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(path).map_err(|err| AscError::io(path, err))?;
    file.write_all(bytes).map_err(|err| AscError::io(path, err))
}

fn export_key(
    backend: &dyn RegistryBackend,
    key: &RegistryKey,
    text: &mut String,
) -> Result<usize> {
    if key.view != RegistryView::Default {
        text.push_str("; asc-view=");
        text.push_str(key.view.key());
        text.push_str("\r\n");
    }
    text.push('[');
    text.push_str(&key.full_path());
    text.push_str("]\r\n");
    let mut count = 1usize;

    let mut values = backend.enum_values(key)?;
    values.sort_by(|a, b| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()));
    for name in values {
        if let Some(value) = backend.read_value(key, &name)? {
            text.push_str(&format_value_line(&name, &value)?);
            text.push_str("\r\n");
        }
    }

    let mut children = backend.enum_keys(key)?;
    children.sort_by(|a, b| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()));
    if !children.is_empty() {
        text.push_str("\r\n");
    }
    for child in children {
        count += export_key(backend, &key.child(&child), text)?;
    }
    text.push_str("\r\n");
    Ok(count)
}

fn format_value_line(name: &str, value: &RegistryValue) -> Result<String> {
    let name_part = if name.is_empty() {
        "@".to_string()
    } else {
        if name.chars().any(char::is_control) {
            return Err(AscError::InvalidData(format!(
                "registry value name contains a control character: {name:?}"
            )));
        }
        format!("\"{}\"", escape_reg_string(name))
    };
    let data = match value {
        RegistryValue::String(text) => {
            if text.chars().any(char::is_control) {
                format!("hex(1):{}", hex_list(&utf16_bytes(text)))
            } else {
                format!("\"{}\"", escape_reg_string(text))
            }
        }
        RegistryValue::ExpandString(text) => format!("hex(2):{}", hex_list(&utf16_bytes(text))),
        RegistryValue::Dword(number) => format!("dword:{number:08x}"),
        RegistryValue::Qword(number) => format!("hex(b):{}", hex_list(&number.to_le_bytes())),
        RegistryValue::Binary(bytes) => format!("hex:{}", hex_list(bytes)),
        RegistryValue::MultiString(values) => {
            format!("hex(7):{}", hex_list(&multi_string_bytes(values)))
        }
        RegistryValue::None => "hex(0):".to_string(),
    };
    Ok(format!("{name_part}={data}"))
}

fn escape_reg_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() * 2 + 2);
    for unit in text.encode_utf16().chain(std::iter::once(0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn multi_string_bytes(values: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in values {
        for unit in value.encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
    }
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn hex_list(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// One logical entry in a `.reg` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegEntry {
    Key {
        key: RegistryKey,
        delete: bool,
    },
    Value {
        key: RegistryKey,
        name: String,
        value: Option<RegistryValue>,
    },
}

/// Parsed contents of a `.reg` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegFile {
    pub entries: Vec<RegEntry>,
}

impl RegFile {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn key_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| matches!(entry, RegEntry::Key { delete: false, .. }))
            .count()
    }
}

/// Read and parse a `.reg` file (UTF-16LE/BE with BOM, or UTF-8/ANSI).
pub fn parse_reg_file(path: &Path) -> Result<RegFile> {
    let bytes = std::fs::read(path).map_err(|err| AscError::io(path, err))?;
    let text = decode_reg_text(&bytes, path)?;
    parse_reg_text(&text)
}

fn decode_reg_text(bytes: &[u8], path: &Path) -> Result<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        decode_utf16(&bytes[2..], true, path)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        decode_utf16(&bytes[2..], false, path)
    } else {
        let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool, path: &Path) -> Result<String> {
    if bytes.len() % 2 != 0 {
        return Err(AscError::InvalidData(format!(
            "truncated UTF-16 registry file: {}",
            path.display()
        )));
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16(&units).map_err(|err| {
        AscError::InvalidData(format!(
            "invalid UTF-16 registry file {}: {err}",
            path.display()
        ))
    })
}

/// Parse `.reg` text. Unknown lines are rejected so a corrupt backup never
/// silently drops keys.
pub fn parse_reg_text(text: &str) -> Result<RegFile> {
    let mut file = RegFile::default();
    let mut current: Option<RegistryKey> = None;
    let mut pending_view = RegistryView::Default;
    let mut logical = String::new();
    for raw in text.trim_start_matches('\u{feff}').lines() {
        let line = raw.trim();
        if logical.is_empty() {
            if line.is_empty() {
                continue;
            }
            if let Some(view) = line.strip_prefix("; asc-view=") {
                pending_view = RegistryView::parse(view).ok_or_else(|| {
                    AscError::InvalidData(format!("invalid .reg view annotation: {line}"))
                })?;
                continue;
            }
            if line.starts_with(';') {
                continue;
            }
        }
        logical.push_str(line);
        if ends_with_continuation(&logical) {
            logical.pop();
            continue;
        }
        let complete = std::mem::take(&mut logical);
        parse_logical_line(
            &complete,
            &mut current,
            &mut pending_view,
            &mut file.entries,
        )?;
    }
    if !logical.is_empty() {
        parse_logical_line(&logical, &mut current, &mut pending_view, &mut file.entries)?;
    }
    Ok(file)
}

fn ends_with_continuation(line: &str) -> bool {
    let trailing = line.chars().rev().take_while(|ch| *ch == '\\').count();
    trailing % 2 == 1
}

fn parse_logical_line(
    line: &str,
    current: &mut Option<RegistryKey>,
    pending_view: &mut RegistryView,
    entries: &mut Vec<RegEntry>,
) -> Result<()> {
    let line = line.trim();
    if line.is_empty() || line.starts_with(';') {
        return Ok(());
    }
    if line.starts_with("Windows Registry Editor") {
        return Ok(());
    }
    if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let (delete, key_text) = match inner.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, inner),
        };
        let mut key = RegistryKey::parse(key_text)?;
        key.view = *pending_view;
        *pending_view = RegistryView::Default;
        *current = Some(key.clone());
        entries.push(RegEntry::Key { key, delete });
        return Ok(());
    }
    let key = current
        .clone()
        .ok_or_else(|| AscError::InvalidData(format!("registry value outside a key: {line}")))?;
    let (name, remainder) = if let Some(rest) = line.strip_prefix('@') {
        (DEFAULT_VALUE_NAME.to_string(), rest)
    } else if line.starts_with('"') {
        let (name, consumed) = parse_quoted(line)?;
        (name, &line[consumed..])
    } else {
        return Err(AscError::InvalidData(format!(
            "invalid .reg value line: {line}"
        )));
    };
    let data = remainder
        .strip_prefix('=')
        .ok_or_else(|| AscError::InvalidData(format!("missing '=' in .reg value line: {line}")))?;
    let value = if data.trim() == "-" {
        None
    } else {
        Some(parse_reg_value(data.trim())?)
    };
    entries.push(RegEntry::Value { key, name, value });
    Ok(())
}

fn parse_quoted(input: &str) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut escaped = false;
    let mut iter = input.char_indices();
    if iter.next().map(|(_, ch)| ch) != Some('"') {
        return Err(AscError::InvalidData("expected quoted string".into()));
    }
    for (index, ch) in iter {
        if escaped {
            match ch {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '0' => out.push('\0'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Ok((out, index + ch.len_utf8()));
        } else {
            out.push(ch);
        }
    }
    Err(AscError::InvalidData(format!(
        "unterminated quoted string: {input}"
    )))
}

fn parse_reg_value(data: &str) -> Result<RegistryValue> {
    if data.is_empty() {
        return Ok(RegistryValue::String(String::new()));
    }
    if data.starts_with('"') {
        let (text, consumed) = parse_quoted(data)?;
        if !data[consumed..].trim().is_empty() {
            return Err(AscError::InvalidData(format!(
                "trailing data after string value: {data}"
            )));
        }
        return Ok(RegistryValue::String(text));
    }
    let lower = data.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("dword:") {
        let number = parse_hex_u32(hex)?;
        return Ok(RegistryValue::Dword(number));
    }
    if lower.strip_prefix("hex:").is_some() {
        let bytes = parse_hex_bytes(&data[4..])?;
        return Ok(RegistryValue::Binary(bytes));
    }
    if let Some(rest) = lower.strip_prefix("hex(") {
        let close = rest.find(')').ok_or_else(|| {
            AscError::InvalidData(format!("invalid hex type in .reg value: {data}"))
        })?;
        let type_id = rest[..close].trim().to_string();
        let payload = rest[close + 1..].strip_prefix(':').ok_or_else(|| {
            AscError::InvalidData(format!("missing ':' in .reg hex value: {data}"))
        })?;
        let bytes = parse_hex_bytes(payload)?;
        return Ok(match type_id.as_str() {
            "0" => RegistryValue::None,
            "1" => RegistryValue::String(decode_utf16_bytes(&bytes)),
            "2" => RegistryValue::ExpandString(decode_utf16_bytes(&bytes)),
            "3" => RegistryValue::Binary(bytes),
            "4" => {
                let mut raw = [0u8; 4];
                let n = bytes.len().min(4);
                raw[..n].copy_from_slice(&bytes[..n]);
                RegistryValue::Dword(u32::from_le_bytes(raw))
            }
            "7" => RegistryValue::MultiString(decode_multi_string_bytes(&bytes)),
            "b" | "11" => {
                if bytes.len() < 8 {
                    return Err(AscError::InvalidData(
                        "truncated REG_QWORD in .reg file".into(),
                    ));
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&bytes[..8]);
                RegistryValue::Qword(u64::from_le_bytes(raw))
            }
            _ => RegistryValue::Binary(bytes),
        });
    }
    Err(AscError::InvalidData(format!(
        "unsupported .reg value encoding: {data}"
    )))
}

fn parse_hex_u32(input: &str) -> Result<u32> {
    let trimmed = input.trim();
    u32::from_str_radix(trimmed, 16)
        .map_err(|_| AscError::InvalidData(format!("invalid dword in .reg file: {input}")))
}

fn parse_hex_bytes(input: &str) -> Result<Vec<u8>> {
    let mut digits = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_hexdigit() {
            digits.push(ch);
        } else if ch.is_ascii_whitespace() || ch == ',' || ch == '\\' {
            continue;
        } else {
            return Err(AscError::InvalidData(format!(
                "invalid character in .reg hex data: {ch:?}"
            )));
        }
    }
    if digits.len() % 2 != 0 {
        return Err(AscError::InvalidData(
            "odd number of hex digits in .reg file".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for index in (0..digits.len()).step_by(2) {
        let byte = u8::from_str_radix(&digits[index..index + 2], 16)
            .map_err(|_| AscError::InvalidData("invalid hex byte in .reg file".into()))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

fn decode_utf16_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn decode_multi_string_bytes(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let mut out = Vec::new();
    let mut start = 0usize;
    for (index, unit) in units.iter().enumerate() {
        if *unit == 0 {
            if index == start {
                break;
            }
            out.push(String::from_utf16_lossy(&units[start..index]));
            start = index + 1;
        }
    }
    out
}

/// Result of importing a `.reg` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub entries: usize,
    pub keys_created: usize,
    pub keys_deleted: usize,
    pub values_written: usize,
    pub values_deleted: usize,
    pub errors: Vec<String>,
    pub dry_run: bool,
}

impl RestoreReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Parse and execute a `.reg` file through `backend`.
pub fn restore_reg(
    path: &Path,
    backend: &dyn RegistryBackend,
    dry_run: bool,
) -> Result<RestoreReport> {
    let file = parse_reg_file(path)?;
    restore_entries(&file.entries, backend, dry_run)
}

/// Parse and execute `.reg` text through `backend`.
pub fn restore_reg_text(
    text: &str,
    backend: &dyn RegistryBackend,
    dry_run: bool,
) -> Result<RestoreReport> {
    let file = parse_reg_text(text)?;
    restore_entries(&file.entries, backend, dry_run)
}

/// Restore the platform registry; on non-Windows this writes to the simulated
/// `ASC_ROOT/registry.json` backend.
pub fn restore_reg_default(path: &Path, dry_run: bool) -> Result<RestoreReport> {
    let backend = crate::platform_backend()?;
    restore_reg(path, backend.as_ref(), dry_run)
}

pub fn restore_entries(
    entries: &[RegEntry],
    backend: &dyn RegistryBackend,
    dry_run: bool,
) -> Result<RestoreReport> {
    let mut report = RestoreReport {
        entries: entries.len(),
        dry_run,
        ..Default::default()
    };
    for entry in entries {
        match entry {
            RegEntry::Key { key, delete: true } => {
                report.keys_deleted += 1;
                if dry_run {
                    continue;
                }
                match backend.key_exists(key) {
                    Ok(false) => {}
                    Ok(true) => {
                        if let Err(err) = backend.delete_key(key, true) {
                            report
                                .errors
                                .push(format!("delete {}: {err}", key.full_path()));
                        }
                    }
                    Err(err) => report
                        .errors
                        .push(format!("open {}: {err}", key.full_path())),
                }
            }
            RegEntry::Key { key, delete: false } => {
                report.keys_created += 1;
                if dry_run {
                    continue;
                }
                if let Err(err) = backend.create_key(key) {
                    report
                        .errors
                        .push(format!("create {}: {err}", key.full_path()));
                }
            }
            RegEntry::Value {
                key,
                name,
                value: Some(value),
            } => {
                report.values_written += 1;
                if dry_run {
                    continue;
                }
                if let Err(err) = backend.write_value(key, name, value) {
                    report.errors.push(format!(
                        "write {}\\{}: {err}",
                        key.full_path(),
                        display_value_name(name)
                    ));
                }
            }
            RegEntry::Value {
                key,
                name,
                value: None,
            } => {
                report.values_deleted += 1;
                if dry_run {
                    continue;
                }
                match backend.read_value(key, name) {
                    Ok(None) => {}
                    Ok(Some(_)) => {
                        if let Err(err) = backend.delete_value(key, name) {
                            report.errors.push(format!(
                                "delete {}\\{}: {err}",
                                key.full_path(),
                                display_value_name(name)
                            ));
                        }
                    }
                    Err(err) => report.errors.push(format!(
                        "read {}\\{}: {err}",
                        key.full_path(),
                        display_value_name(name)
                    )),
                }
            }
        }
    }
    Ok(report)
}

/// A map of exported key paths, useful for manifests and tests.
pub fn exported_key_index(keys: &[RegistryKey]) -> BTreeMap<String, RegistryView> {
    keys.iter()
        .map(|key| (key.full_path().to_ascii_lowercase(), key.view))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_round_trips_a_string() {
        let text = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Test]\r\n\"Path\"=\"C:\\\\Tools\\\\app.exe\"\r\n@=\"default\"\r\n";
        let file = parse_reg_text(text).unwrap();
        assert_eq!(file.entries.len(), 3);
        match &file.entries[1] {
            RegEntry::Value { name, value, .. } => {
                assert_eq!(name, "Path");
                assert_eq!(
                    value,
                    &Some(RegistryValue::String(r"C:\Tools\app.exe".into()))
                );
            }
            other => panic!("unexpected entry: {other:?}"),
        }
    }

    #[test]
    fn parses_hex_types() {
        let text = "[HKCU\\Software\\Test]\n\"Expand\"=hex(2):25,00,50,00,41,00,54,00,48,00,25,00,00,00\n\"Multi\"=hex(7):61,00,00,00,62,00,00,00,00,00\n\"Q\"=hex(b):01,00,00,00,00,00,00,00\n\"Bin\"=hex:de,ad\n";
        let file = parse_reg_text(text).unwrap();
        assert!(matches!(
            &file.entries[1],
            RegEntry::Value { value: Some(RegistryValue::ExpandString(v)), .. } if v == "%PATH%"
        ));
        assert!(matches!(
            &file.entries[2],
            RegEntry::Value { value: Some(RegistryValue::MultiString(v)), .. } if v == &["a", "b"]
        ));
        assert!(matches!(
            &file.entries[3],
            RegEntry::Value {
                value: Some(RegistryValue::Qword(1)),
                ..
            }
        ));
        assert!(matches!(
            &file.entries[4],
            RegEntry::Value { value: Some(RegistryValue::Binary(v)), .. } if v == &[0xde, 0xad]
        ));
    }
}
