//! Windows-only startup enumeration and mutation.
//!
//! Compiled only for `cfg(windows)`; the Linux build uses the JSON simulation
//! in `manager.rs` / `scanner.rs`.

use std::path::PathBuf;
use std::process::Command;

use asc_core::{AppPaths, AscError, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ,
    KEY_WRITE, REG_BINARY, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE, QUERY_SERVICE_CONFIGW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_DISABLED, SERVICE_DRIVER, SERVICE_ERROR,
    SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_START_TYPE, SERVICE_STATE_ALL, SERVICE_WIN32,
};

use crate::item::{StartupItem, StartupLocation, StartupSource};
use crate::schtasks::parse_schtasks_output;
use crate::util::{base_name, clean_registry_string, command_line, parse_args, user_appdata};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_WOW: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_ONCE_WOW: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_SERVICES: &str = r"Software\Microsoft\Windows\CurrentVersion\RunServices";
const WINLOGON: &str = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
const STARTUP_APPROVED_RUN: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const STARTUP_APPROVED_RUN32: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
const STARTUP_APPROVED_FOLDER: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";

struct RegSpec {
    root: HKEY,
    subkey: &'static str,
    location: StartupLocation,
}

fn registry_specs() -> Vec<RegSpec> {
    vec![
        RegSpec {
            root: HKEY_CURRENT_USER,
            subkey: RUN,
            location: StartupLocation::HkcuRun,
        },
        RegSpec {
            root: HKEY_CURRENT_USER,
            subkey: RUN_ONCE,
            location: StartupLocation::HkcuRunOnce,
        },
        RegSpec {
            root: HKEY_LOCAL_MACHINE,
            subkey: RUN,
            location: StartupLocation::HklmRun,
        },
        RegSpec {
            root: HKEY_LOCAL_MACHINE,
            subkey: RUN_WOW,
            location: StartupLocation::HklmRun,
        },
        RegSpec {
            root: HKEY_LOCAL_MACHINE,
            subkey: RUN_ONCE,
            location: StartupLocation::HklmRunOnce,
        },
        RegSpec {
            root: HKEY_LOCAL_MACHINE,
            subkey: RUN_ONCE_WOW,
            location: StartupLocation::HklmRunOnce,
        },
        RegSpec {
            root: HKEY_LOCAL_MACHINE,
            subkey: RUN_SERVICES,
            location: StartupLocation::HklmRunServices,
        },
    ]
}

pub(crate) fn enumerate(paths: &AppPaths) -> Result<Vec<StartupItem>> {
    let mut items = Vec::new();
    enumerate_registry(paths, &mut items);
    enumerate_startup_folders(paths, &mut items);
    enumerate_winlogon(paths, &mut items);
    enumerate_tasks(paths, &mut items);
    enumerate_services(
        paths,
        &mut items,
        SERVICE_WIN32,
        StartupLocation::AutoService,
    );
    enumerate_services(
        paths,
        &mut items,
        SERVICE_DRIVER,
        StartupLocation::DriverService,
    );
    Ok(items)
}

pub(crate) fn set_enabled(item: &StartupItem, paths: &AppPaths, enabled: bool) -> Result<()> {
    match item.location {
        StartupLocation::HkcuRun
        | StartupLocation::HklmRun
        | StartupLocation::HkcuRunOnce
        | StartupLocation::HklmRunOnce
        | StartupLocation::HklmRunServices => registry_toggle(item, enabled),
        StartupLocation::StartupFolderUser | StartupLocation::StartupFolderCommon => {
            folder_toggle(item, paths, enabled)
        }
        StartupLocation::ScheduledTask => task_toggle(item, enabled),
        StartupLocation::AutoService | StartupLocation::DriverService => {
            service_toggle(item, enabled)
        }
        StartupLocation::WinlogonShell
        | StartupLocation::WinlogonUserinit
        | StartupLocation::UwpStartup => Err(AscError::Unsupported(format!(
            "{} cannot be disabled; it is repaired instead",
            item.location.label()
        ))),
    }
}

// ---------------------------------------------------------------------------
// Registry helpers
// ---------------------------------------------------------------------------

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_key(
    root: HKEY,
    subkey: &str,
    access: windows::Win32::System::Registry::REG_SAM_FLAGS,
) -> Option<Key> {
    let wide_subkey = wide(subkey);
    let mut handle = HKEY::default();
    let result = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR::from_raw(wide_subkey.as_ptr()),
            0,
            access,
            &mut handle,
        )
    };
    (result == ERROR_SUCCESS).then_some(Key(handle))
}

fn create_key(root: HKEY, subkey: &str) -> Option<Key> {
    let wide_subkey = wide(subkey);
    let mut handle = HKEY::default();
    let result = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR::from_raw(wide_subkey.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut handle,
            None,
        )
    };
    (result == ERROR_SUCCESS).then_some(Key(handle))
}

fn read_values(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    const MAX_NAME_CHARS: usize = 16_384;
    const MAX_DATA_BYTES: usize = 4 * 1024 * 1024;

    let Some(key) = open_key(root, subkey, KEY_READ) else {
        return Vec::new();
    };
    let mut values = Vec::new();
    let mut index = 0u32;
    let mut name_buf = vec![0u16; 1024];
    let mut data_buf = vec![0u8; 4096];
    while index <= 4096 {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut kind = 0u32;
        let result = unsafe {
            RegEnumValueW(
                key.0,
                index,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if result == ERROR_NO_MORE_ITEMS {
            break;
        }
        if result == ERROR_MORE_DATA {
            let mut grew = false;
            if (data_len as usize) > data_buf.len() {
                let target = (data_len as usize).min(MAX_DATA_BYTES);
                if target > data_buf.len() {
                    data_buf.resize(target, 0);
                    grew = true;
                }
            }
            if !grew && name_buf.len() < MAX_NAME_CHARS {
                let target = (name_buf.len() * 2).min(MAX_NAME_CHARS);
                name_buf.resize(target, 0);
                grew = true;
            }
            if grew {
                continue;
            }
            // Value exceeds our safety cap; skip it rather than losing the rest of the key.
            index += 1;
            continue;
        }
        if result != ERROR_SUCCESS {
            break;
        }
        index += 1;
        if name_len == 0 {
            continue;
        }
        let name_len = (name_len as usize).min(name_buf.len());
        let name = String::from_utf16_lossy(&name_buf[..name_len]);
        if kind != REG_SZ.0 && kind != REG_EXPAND_SZ.0 {
            continue;
        }
        let units: Vec<u16> = data_buf[..(data_len as usize).min(data_buf.len())]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let data = String::from_utf16_lossy(&units);
        let data = data.trim_matches('\0').to_string();
        if !data.is_empty() {
            values.push((name, data));
        }
    }
    values
}

fn read_value(root: HKEY, subkey: &str, name: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
    let key = open_key(root, subkey, KEY_READ)?;
    let wide_name = wide(name);
    let mut kind = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    let result = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR::from_raw(wide_name.as_ptr()),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
    };
    if result != ERROR_SUCCESS {
        return None;
    }
    if size == 0 {
        return Some((kind, Vec::new()));
    }
    let mut data = vec![0u8; size as usize];
    let mut actual = size;
    let result = unsafe {
        RegQueryValueExW(
            key.0,
            PCWSTR::from_raw(wide_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(data.as_mut_ptr()),
            Some(&mut actual),
        )
    };
    if result != ERROR_SUCCESS {
        return None;
    }
    data.truncate(actual as usize);
    Some((kind, data))
}

fn write_value(root: HKEY, subkey: &str, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> bool {
    let Some(key) = create_key(root, subkey) else {
        return false;
    };
    let wide_name = wide(name);
    unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR::from_raw(wide_name.as_ptr()),
            0,
            kind,
            Some(data),
        ) == ERROR_SUCCESS
    }
}

fn write_string(root: HKEY, subkey: &str, name: &str, value: &str) -> bool {
    let data: Vec<u8> = value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    write_value(root, subkey, name, REG_SZ, &data)
}

fn delete_value(root: HKEY, subkey: &str, name: &str) -> bool {
    // Deleting a value requires DELETE access, which KEY_WRITE does not
    // include even though writes to the same key do.
    let Some(key) = open_key(root, subkey, KEY_ALL_ACCESS) else {
        return false;
    };
    let wide_name = wide(name);
    unsafe { RegDeleteValueW(key.0, PCWSTR::from_raw(wide_name.as_ptr())) == ERROR_SUCCESS }
}

fn is_wow64_subkey(subkey: &str) -> bool {
    subkey.eq_ignore_ascii_case(RUN_WOW) || subkey.eq_ignore_ascii_case(RUN_ONCE_WOW)
}

fn approved_subkey_for(location: StartupLocation, is_wow64: bool) -> &'static str {
    match location {
        StartupLocation::StartupFolderUser | StartupLocation::StartupFolderCommon => {
            STARTUP_APPROVED_FOLDER
        }
        StartupLocation::HklmRun | StartupLocation::HklmRunOnce if is_wow64 => {
            STARTUP_APPROVED_RUN32
        }
        _ => STARTUP_APPROVED_RUN,
    }
}

fn approved_enabled(
    root: HKEY,
    location: StartupLocation,
    is_wow64: bool,
    name: &str,
) -> Option<bool> {
    let subkey = approved_subkey_for(location, is_wow64);
    if let Some((kind, data)) = read_value(root, subkey, name) {
        if kind == REG_BINARY && !data.is_empty() {
            return Some(data[0] & 1 == 0);
        }
    }
    None
}

fn set_approved(
    root: HKEY,
    location: StartupLocation,
    is_wow64: bool,
    name: &str,
    enabled: bool,
) -> bool {
    let mut data = [0u8; 12];
    data[0] = if enabled { 0x02 } else { 0x03 };
    let subkey = approved_subkey_for(location, is_wow64);
    let written = write_value(root, subkey, name, REG_BINARY, &data);
    // For machine-wide entries Windows may consult the per-user approval
    // record, so mirror the flag there as a best effort.
    if root == HKEY_LOCAL_MACHINE {
        let user_written = write_value(HKEY_CURRENT_USER, subkey, name, REG_BINARY, &data);
        return written || user_written;
    }
    written
}

fn registry_root(location: StartupLocation) -> Option<HKEY> {
    match location {
        StartupLocation::HkcuRun | StartupLocation::HkcuRunOnce => Some(HKEY_CURRENT_USER),
        StartupLocation::HklmRun
        | StartupLocation::HklmRunOnce
        | StartupLocation::HklmRunServices => Some(HKEY_LOCAL_MACHINE),
        _ => None,
    }
}

fn registry_subkeys(location: StartupLocation) -> Vec<&'static str> {
    match location {
        StartupLocation::HkcuRun => vec![RUN],
        StartupLocation::HklmRun => vec![RUN, RUN_WOW],
        StartupLocation::HkcuRunOnce => vec![RUN_ONCE],
        StartupLocation::HklmRunOnce => vec![RUN_ONCE, RUN_ONCE_WOW],
        StartupLocation::HklmRunServices => vec![RUN_SERVICES],
        _ => Vec::new(),
    }
}

fn backup_subkey(subkey: &str) -> String {
    format!("{subkey}Backup")
}

fn registry_item(
    paths: &AppPaths,
    root: HKEY,
    location: StartupLocation,
    is_wow64: bool,
    name: String,
    value: String,
    enabled: bool,
) -> StartupItem {
    let mut item = StartupItem::new(name, value, location).with_source(StartupSource::Registry);
    if enabled {
        let approved = approved_enabled(root, location, is_wow64, &item.name)
            .or_else(|| approved_enabled(HKEY_CURRENT_USER, location, is_wow64, &item.name));
        item.enabled = approved.unwrap_or(true);
    } else {
        item.enabled = false;
    }
    item.resolve(paths);
    item
}

fn enumerate_registry(paths: &AppPaths, items: &mut Vec<StartupItem>) {
    for spec in registry_specs() {
        let is_wow64 = is_wow64_subkey(spec.subkey);
        for (name, value) in read_values(spec.root, spec.subkey) {
            let value = clean_registry_string(&value);
            if value.is_empty() {
                continue;
            }
            items.push(registry_item(
                paths,
                spec.root,
                spec.location,
                is_wow64,
                name,
                value,
                true,
            ));
        }
        // Values moved aside by a legacy "disable" are still listed so the
        // user can enable them again.
        let backup = backup_subkey(spec.subkey);
        for (name, value) in read_values(spec.root, &backup) {
            let value = clean_registry_string(&value);
            if value.is_empty() {
                continue;
            }
            items.push(registry_item(
                paths,
                spec.root,
                spec.location,
                is_wow64,
                name,
                value,
                false,
            ));
        }
    }
}

fn find_matching_subkey<'a>(
    root: HKEY,
    subkeys: &[&'a str],
    item: &StartupItem,
) -> Option<&'a str> {
    let mut first_match = None;
    let expected_cmd = item.command.trim();
    for &subkey in subkeys {
        if let Some((kind, data)) = read_value(root, subkey, &item.name) {
            if first_match.is_none() {
                first_match = Some(subkey);
            }
            if (kind == REG_SZ || kind == REG_EXPAND_SZ) && !expected_cmd.is_empty() {
                let text = decode_utf16_value(&data);
                if text
                    .to_ascii_lowercase()
                    .contains(&expected_cmd.to_ascii_lowercase())
                {
                    return Some(subkey);
                }
            }
        }
    }
    first_match
}

fn registry_toggle(item: &StartupItem, enabled: bool) -> Result<()> {
    let root = registry_root(item.location).ok_or_else(|| {
        AscError::Unsupported(format!("registry root for {}", item.location.key()))
    })?;
    let subkeys = registry_subkeys(item.location);
    if subkeys.is_empty() {
        return Err(AscError::Unsupported(format!(
            "registry key for {}",
            item.location.key()
        )));
    }

    if enabled {
        // Restore legacy `*Backup` entries if one exists.
        for &subkey in &subkeys {
            let backup = backup_subkey(subkey);
            if let Some((kind, data)) = read_value(root, &backup, &item.name) {
                if !write_value(root, subkey, &item.name, kind, &data) {
                    return Err(AscError::Fix(format!(
                        "cannot restore Run value {}",
                        item.name
                    )));
                }
                let _ = delete_value(root, &backup, &item.name);
                let _ = set_approved(
                    root,
                    item.location,
                    is_wow64_subkey(subkey),
                    &item.name,
                    true,
                );
                return Ok(());
            }
        }
        if let Some(subkey) = find_matching_subkey(root, &subkeys, item) {
            if !set_approved(
                root,
                item.location,
                is_wow64_subkey(subkey),
                &item.name,
                true,
            ) {
                return Err(AscError::Fix(format!(
                    "cannot update StartupApproved for {}",
                    item.name
                )));
            }
            return Ok(());
        }
        // Best-effort recovery when only the manifest survives.
        let subkey = subkeys[0];
        if !item.command.is_empty()
            && write_string(
                root,
                subkey,
                &item.name,
                &command_line(&item.command, &item.args),
            )
        {
            let _ = set_approved(
                root,
                item.location,
                is_wow64_subkey(subkey),
                &item.name,
                true,
            );
            return Ok(());
        }
        return Err(AscError::NotFound(format!(
            "Run value {} and its backup",
            item.name
        )));
    }

    // Disabling keeps the Run key in place and sets the standard Windows Task
    // Manager `StartupApproved` binary flag so Task Manager stays in sync and
    // 64-bit / WOW6432Node entries never collide in a `*Backup` key.
    if let Some(subkey) = find_matching_subkey(root, &subkeys, item) {
        if !set_approved(
            root,
            item.location,
            is_wow64_subkey(subkey),
            &item.name,
            false,
        ) {
            return Err(AscError::Fix(format!(
                "cannot disable Run value {} via StartupApproved",
                item.name
            )));
        }
        return Ok(());
    }
    for &subkey in &subkeys {
        if read_value(root, &backup_subkey(subkey), &item.name).is_some() {
            let _ = set_approved(
                root,
                item.location,
                is_wow64_subkey(subkey),
                &item.name,
                false,
            );
            return Ok(());
        }
    }
    Err(AscError::NotFound(format!("Run value {}", item.name)))
}

// ---------------------------------------------------------------------------
// Startup folders
// ---------------------------------------------------------------------------

fn startup_folder(paths: &AppPaths, location: StartupLocation) -> PathBuf {
    let root = match location {
        StartupLocation::StartupFolderCommon => paths.common_app_data.clone(),
        _ => user_appdata(paths),
    };
    root.join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup")
}

fn enumerate_startup_folders(paths: &AppPaths, items: &mut Vec<StartupItem>) {
    for (location, approval_root) in [
        (StartupLocation::StartupFolderUser, HKEY_CURRENT_USER),
        (StartupLocation::StartupFolderCommon, HKEY_LOCAL_MACHINE),
    ] {
        let dir = startup_folder(paths, location);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let raw_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_string();
            if raw_name.is_empty() || raw_name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let disabled = raw_name.to_ascii_lowercase().ends_with(".disabled");
            let name = if disabled {
                raw_name[..raw_name.len() - ".disabled".len()].to_string()
            } else {
                raw_name.clone()
            };
            let active_path = if disabled {
                dir.join(&name)
            } else {
                path.clone()
            };
            let mut item = StartupItem::new(name.clone(), active_path.to_string_lossy(), location)
                .with_source(StartupSource::StartupFolder);
            let approved = approved_enabled(approval_root, location, false, &name)
                .or_else(|| approved_enabled(HKEY_CURRENT_USER, location, false, &name));
            item.enabled = if disabled {
                false
            } else {
                approved.unwrap_or(true)
            };
            item.file_exists = true;
            item.resolve(paths);
            item.file_exists = true;
            items.push(item);
        }
    }
}

fn folder_toggle(item: &StartupItem, paths: &AppPaths, enabled: bool) -> Result<()> {
    let dir = startup_folder(paths, item.location);
    let name = base_name(&item.command);
    let name = if name.is_empty() {
        item.name.clone()
    } else {
        name
    };
    let active = dir.join(&name);
    let disabled = dir.join(format!("{name}.disabled"));
    let (from, to) = if enabled {
        (&disabled, &active)
    } else {
        (&active, &disabled)
    };
    if !from.exists() {
        if to.exists() {
            return Ok(());
        }
        return Err(AscError::NotFound(format!(
            "startup folder entry {}",
            from.display()
        )));
    }
    std::fs::rename(from, to).map_err(|error| AscError::io(from, error))?;
    let root = match item.location {
        StartupLocation::StartupFolderCommon => HKEY_LOCAL_MACHINE,
        _ => HKEY_CURRENT_USER,
    };
    let _ = set_approved(root, item.location, false, &name, enabled);
    Ok(())
}

// ---------------------------------------------------------------------------
// Winlogon
// ---------------------------------------------------------------------------

fn enumerate_winlogon(paths: &AppPaths, items: &mut Vec<StartupItem>) {
    for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for (value_name, location) in [
            ("Shell", StartupLocation::WinlogonShell),
            ("Userinit", StartupLocation::WinlogonUserinit),
        ] {
            let Some((kind, data)) = read_value(root, WINLOGON, value_name) else {
                continue;
            };
            if kind != REG_SZ && kind != REG_EXPAND_SZ {
                continue;
            }
            let text = decode_utf16_value(&data);
            if text.is_empty() {
                continue;
            }
            let (exe, arg_text) = match text.split_once(',') {
                Some((exe, rest)) => (exe.trim(), rest),
                None => (text.trim(), ""),
            };
            let mut item =
                StartupItem::new(value_name, exe, location).with_source(StartupSource::Winlogon);
            item.args = parse_args(arg_text);
            item.resolve(paths);
            items.push(item);
        }
    }
}

fn decode_utf16_value(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units);
    clean_registry_string(text.trim_end_matches('\0'))
}

// ---------------------------------------------------------------------------
// Scheduled tasks
// ---------------------------------------------------------------------------

fn enumerate_tasks(paths: &AppPaths, items: &mut Vec<StartupItem>) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new("schtasks")
        .args(["/Query", "/FO", "CSV", "/V"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(output) = output else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let text = crate::util::decode_text(&output.stdout);
    items.extend(parse_schtasks_output(&text, paths));
}

fn task_toggle(item: &StartupItem, enabled: bool) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let flag = if enabled { "/ENABLE" } else { "/DISABLE" };
    let status = Command::new("schtasks")
        .args(["/Change", "/TN", &item.name, flag])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|error| AscError::Fix(format!("schtasks: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(AscError::Fix(format!(
            "schtasks {flag} failed for {}",
            item.name
        )))
    }
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn enumerate_services(
    paths: &AppPaths,
    items: &mut Vec<StartupItem>,
    service_type: ENUM_SERVICE_TYPE,
    location: StartupLocation,
) {
    let Ok(manager) = (unsafe {
        OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    }) else {
        return;
    };
    let manager = ScHandle(manager);

    // 1 MiB is comfortably larger than the service database on client Windows.
    let mut buffer = vec![0u64; 128 * 1024];
    let mut needed = 0u32;
    let mut returned = 0u32;
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            buffer.as_mut_ptr() as *mut u8,
            buffer.len() * std::mem::size_of::<u64>(),
        )
    };
    let result = unsafe {
        EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            service_type,
            SERVICE_STATE_ALL,
            Some(bytes),
            &mut needed,
            &mut returned,
            None,
            PCWSTR::null(),
        )
    };
    if result.is_err() || returned == 0 {
        return;
    }

    let entries = unsafe {
        std::slice::from_raw_parts(
            buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
            returned as usize,
        )
    };
    for entry in entries {
        let name = unsafe { entry.lpServiceName.to_string() }.unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let Some((start_type, binary)) = service_config(&manager, &name) else {
            continue;
        };
        if start_type != SERVICE_AUTO_START || binary.is_empty() {
            continue;
        }
        let mut item = StartupItem::new(name, binary, location).with_source(StartupSource::Service);
        item.enabled = true;
        item.resolve(paths);
        items.push(item);
    }
}

fn open_service(manager: &ScHandle, name: &str, access: u32) -> Option<ScHandle> {
    let wide_name = wide(name);
    unsafe { OpenServiceW(manager.0, PCWSTR::from_raw(wide_name.as_ptr()), access) }
        .ok()
        .map(ScHandle)
}

fn service_config(manager: &ScHandle, name: &str) -> Option<(SERVICE_START_TYPE, String)> {
    let service = open_service(manager, name, SERVICE_QUERY_CONFIG)?;
    let mut buffer = vec![0u64; 2048];
    let mut needed = 0u32;
    let size = (buffer.len() * std::mem::size_of::<u64>()) as u32;
    let result = unsafe {
        QueryServiceConfigW(
            service.0,
            Some(buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
            size,
            &mut needed,
        )
    };
    if result.is_err() {
        return None;
    }
    let config = unsafe { &*(buffer.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
    let binary = unsafe { config.lpBinaryPathName.to_string() }.unwrap_or_default();
    Some((config.dwStartType, binary))
}

fn service_toggle(item: &StartupItem, enabled: bool) -> Result<()> {
    let Ok(manager) =
        (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) })
    else {
        return Err(AscError::Permission("open service manager".into()));
    };
    let manager = ScHandle(manager);
    let service = open_service(
        &manager,
        &item.name,
        SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG,
    )
    .ok_or_else(|| AscError::NotFound(format!("service {}", item.name)))?;
    let start_type = if enabled {
        SERVICE_AUTO_START
    } else {
        SERVICE_DISABLED
    };
    let no_change_type = ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE);
    let no_change_error = SERVICE_ERROR(SERVICE_NO_CHANGE);
    let result = unsafe {
        ChangeServiceConfigW(
            service.0,
            no_change_type,
            start_type,
            no_change_error,
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    };
    result.map_err(|error| AscError::Fix(format!("ChangeServiceConfig {}: {error}", item.name)))
}
