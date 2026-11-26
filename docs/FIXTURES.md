# ASC-RS fixtures

This directory contains a fully synthetic Windows tree plus JSON/SQLite inputs
for the clean-room rebuild. Nothing here comes from a real user machine or from
the shipped product's private data. All tests may copy, mutate and delete the
fixtures; the committed tree is the template.

`reference/asc` is read-only evidence and is never used or modified by the
fixture tooling.

## Safety notes

- Every domain is under `.invalid`. Addresses are TEST-NET/documentation or
  private ranges, plus `1.1.1.1` as a well-known DNS resolver value in the
  probe. No fixture entry is contacted. Cookies, history rows and session
  values are fabricated strings.
- Files ending in `.exe`, `.dll`, `.scr`, `.msi`, `.cab` etc. are tiny text or
  `MZ`-prefixed stubs. They are not executable and must never be launched.
- The only symlinks are listed below. They all resolve inside the fixture tree.
- The startup databases in the synthetic install contain only the fixture
  names. They are not copies of `reference/asc/Database/*.db`.
- Cleaning tests must operate on a temporary copy. Running the cleaner against
  the committed fixture destroys it, and `git` is not available here to restore
  it.
- `reference/` is protected by `asc-clean`'s `ProtectedPaths`; never point a
  destructive test at it.

## Layout

```text
fixtures/
  registry.json                  SimRegistry document (default/64/32 views)
  startup.json                   Startup Optimize simulation (12 items)
  security-probe.json            ProbeSnapshot for asc-scan security modules
  installed-apps.json            installed-version inventory
  backup/
    20261124-013200-000/
      manifest.json              asc-clean BackupManifest
      mirror/C/Users/Test/...    mirrored files/directories
  windows-root/
    Users/Test/
      AppData/Local/Temp/        junk: old/new, nested, symlink, pinned file
      AppData/Local/Google/...   synthetic Chrome profile + cache
      AppData/Local/Mozilla/...  Firefox cache2
      AppData/Roaming/Mozilla/   profiles.ini + places.sqlite
      AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/
      AppData/Roaming/IObit/Advanced SystemCare/   Main.ini, Ignore.ini
      AppData/LocalLow/IObit/... HealthLevel.ini
      Documents/Important/       symlink target
    ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/
    Program Files/               Contoso Widget Studio
    Program Files (x86)/         Fabrikam Photo Editor + synthetic IObit install
    Windows/
      System32/drivers/etc/hosts
      Temp/  SystemTemp/  Prefetch/  SoftwareDistribution/  Logs/  Minidump/
    appdata, locallow, programdata, program-files, program-files-x86,
    windows, install                              lower-case ASC_ROOT aliases
    registry.json, startup.json                   aliases to the top-level files
```

`find fixtures -type f | wc -l` counts only regular files; the alias and
restore-target symlinks are additional.

## Windows tree

| Path | Purpose |
|---|---|
| `Users/Test/AppData/Local/Temp/old-cache.tmp` | Old junk (mtime 2024-03-11) for `min_age` tests. |
| `.../Temp/new-session.tmp` | Recent scratch file (mtime 2026-11-26). Age-sensitive tests should set its mtime to `now` or use `old-cache.tmp` as the positive age case. |
| `.../Temp/setup_bootstrap.exe` | Installer-pattern junk (`setup*.exe`). |
| `.../Temp/CrashReports/*.dmp` | Nested dump under the `CrashDumps` rule. |
| `.../Temp/nested/level2/level3/*` | Depth test for `temp.user` (`max_depth = 8`). |
| `.../Temp/pinned-user-data.keep` | File that must survive when its `ProblemItem` id is added to `Ignore.ini` / `AppConfig.ignored_ids`. It is deliberately *not* hard-coded as ignored. |
| `.../Temp/cache-link` | Symlink to `../../../Documents/Important`; scanners and cleaners must skip it and never follow it. |
| `.../Google/Chrome/User Data/Default/History` | Chromium History SQLite: URLs, visits, downloads, search terms. |
| `.../Chrome/User Data/Default/Cookies` | Chromium Cookies SQLite with synthetic plaintext/encrypted values. |
| `.../Chrome/User Data/Default/{Cache,Code Cache,GPUCache,Local Storage}` | Browser-cache junk rules. |
| `.../Roaming/Mozilla/Firefox/profiles.ini` | Profile discovery (`Profiles/test.default`). |
| `.../Firefox/Profiles/test.default/places.sqlite` | Firefox places/bookmarks/visits SQLite. |
| `.../Local/Mozilla/Firefox/Profiles/test.default/cache2` | Firefox cache rule. |
| `.../Start Menu/Programs/Startup/OneDrive.lnk` | Benign pseudo-LNK (documented text/binary stub, not a real Shell Link). |
| `.../Startup/PhotoScreenSaver.scr` | Suspicious startup screen-saver; `asc-scan` malware rule flags `.scr` in a startup path. |
| `ProgramData/.../StartUp/ContosoSync.lnk` | Common Startup folder item. |
| `Windows/System32/drivers/etc/hosts` | Loopback blocks (ignored as hijacks) plus `203.0.113.66 update.microsoft.com` (reported). |
| `Windows/Temp`, `Windows/SystemTemp` | Windows/user temp rules. |
| `Windows/SoftwareDistribution/Download` | Windows Update cache rule. |
| `Windows/SoftwareDistribution/DeliveryOptimization` | Delivery Optimization cache. |
| `Windows/Prefetch/*.pf` | Prefetch pattern rule. |
| `Windows/Logs`, `Windows/Minidump`, `Windows/MEMORY.DMP`, `Windows/System32/FNTCACHE.DAT` | Log/dump/font-cache rules. |
| `Program Files/Contoso Widget Studio/` | Signed-app stand-in, valid shared DLL, help file and `uninstall.json`. |
| `Program Files (x86)/Fabrikam Photo Editor/` | 32-bit stand-in with `uninstall.json`. |
| `Program Files (x86)/IObit/Advanced SystemCare/` | Minimal synthetic install skeleton for isolated `ASC_INSTALL_DIR` tests. |
| `Users/Test/AppData/Roaming/IObit/Advanced SystemCare/` | `Main.ini`, empty `Ignore.ini`, symlinks to `security-probe.json` and `installed-apps.json`. |

The `uninstall.json` files are standalone snapshots of the matching registry
uninstall key:

```json
{
  "schema": "asc-uninstall-entry/1",
  "hive": "HKLM",
  "view": "64",
  "key": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Contoso Widget Studio",
  "values": { "DisplayName": { "type": "string", "data": "Contoso Widget Studio" } }
}
```

### Symlinks

| Link | Target | Why |
|---|---|---|
| `Users/Test/AppData/Local/Temp/cache-link` | `../../../Documents/Important` | Ensure cleaners skip links and do not delete the target. |
| `Users/Test/AppData/Local/asc-rs` | `Temp` | `AppPaths::temp_dir` on Linux is `env::temp_dir()/asc-rs`; with `TMPDIR=<profile>/AppData/Local` this resolves to the fixture temp dir. |
| `.../Roaming/IObit/Advanced SystemCare/security-probe.json` | `../../../../../../../security-probe.json` | Lets `SystemProbe` read the top-level fixture. |
| `.../Roaming/IObit/Advanced SystemCare/installed-apps.json` | `../../../../../../../installed-apps.json` | Lets `FileInstalledApps` read the top-level fixture. |
| `appdata` | `Users/Test/AppData/Roaming` | Portable `ASC_ROOT` alias. |
| `locallow` | `Users/Test/AppData/LocalLow` | Portable `ASC_ROOT` alias. |
| `programdata` | `ProgramData` | Portable `ASC_ROOT` alias. |
| `program-files` | `Program Files` | Portable `ASC_ROOT` alias. |
| `program-files-x86` | `Program Files (x86)` | Portable `ASC_ROOT` alias. |
| `windows` | `Windows` | `AppPaths` uses lower-case `windows` on Linux. |
| `install` | `Program Files (x86)/IObit/Advanced SystemCare` | Default `ASC_ROOT/install`. |
| `registry.json` | `../registry.json` | `SimRegistry::open_default()` uses `$ASC_ROOT/registry.json`. |
| `startup.json` | `../startup.json` | `StartupScanner` simulation uses `$ASC_ROOT/startup.json`. |

## `registry.json`

Shape used by `asc_registry::SimRegistry`:

```json
{
  "version": 1,
  "keys": [
    {
      "hive": "HKLM",
      "view": "64",
      "path": "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Contoso Widget Studio",
      "values": [
        { "name": "DisplayName", "value": { "type": "string", "data": "Contoso Widget Studio" } },
        { "name": "EstimatedSize", "value": { "type": "dword", "data": 358400 } }
      ]
    }
  ]
}
```

Value types are `string`, `expand_string`, `dword`, `qword`, `binary`,
`multi_string` and `none` (see `asc_registry::RegistryValue`). The default
value name is `""`.

Views are logical, not physical: a key with `"view": "32"` is what a 32-bit
process sees at that path, with `WOW6432Node` redirection already applied. `"view": "default"` mirrors the 64-bit content because
`RegistryScanner::new()` scans `RegistryView::Default` only. Use **one** of
`Default`, `64` or `32` per scan; scanning `Default` and `64` together reports
the same problems twice.

Coverage (valid **and** broken entries exist for each category):

| Category | Valid examples | Broken examples |
|---|---|---|
| File associations | `.ascdemo`, `AscDemo.Document`, `.fpphoto` | `.ascbroken` (missing exe), `.ascnoapp` (missing ProgID), `.ascnoapp` UserChoice |
| Shared DLLs | Contoso `widget.dll`, Fabrikam `shared32.dll` | `helper.dll`, `missing.dll`, `gone32.dll` |
| Startup entries | SecurityHealth, ContosoSync, OneDrive, FabrikamPhoto | RemoveTempFile, GoneUpdater, LegacyRun, FinishSetup, LegacyTray, OldToolbar, CleanupGone |
| Invalid paths | App Paths for Widget Studio, Contoso Sync; services | `ghostapp.exe`, `missing32.exe`, `GoneService` |
| Obsolete software | `SOFTWARE\Contoso`, `SOFTWARE\Fabrikam` | `LegacyTool`, `Obsolete Gadget`, `GoneVendor`, `OldVendor32`, PersonalTool |
| Installer refs | `Installer\Folders` Contoso/Fabrikam, valid MSI package | `GoneApp` folder, missing `LocalPackage` |
| COM/ActiveX | two CLSIDs and two type libraries | missing DLLs, empty `InprocServer32`, orphaned CLSID/type library |
| MUI cache | Widget Studio, Fabrikam Photo Editor | `gone.exe`, `qmlauncher.exe`, missing local path |
| App Paths | `widgetstudio.exe`, `contososync.exe`, `photoeditor.exe` | `ghostapp.exe`, `missing32.exe` |
| Help files | `widgetstudio.chm`, `photoeditor.chm` | `goneapp.hlp`, `orphan.hlp` |

Expected results with `RegistryScanner` pointed at the fixture (verified):

- `Default`: 23 findings
- `64`: 23 findings
- `32`: 14 findings

Valid entries intentionally resolve to real fixture files. Values use
`%ProgramFiles%`, `%ProgramFiles(x86)%`, `%SystemRoot%`, `%USERPROFILE%` and
`%TEMP%` with forward slashes, because `expand_registry_path` performs textual
variable substitution and Linux is case-sensitive. On Windows the same values
work because `/` is a path separator.

## `startup.json`

Shape used by `asc_startup::StartupScanner` (`SimulationEntry`). Only the
recognized fields matter to the parser; `classification`, `recommendation`,
`reason` and `md5` are fixture annotations (serde ignores them).

```json
{
  "items": [
    {
      "id": "startup-contososync",
      "name": "ContosoSync",
      "command": "%ProgramFiles%/Contoso Widget Studio/contososync.exe",
      "args": ["--tray"],
      "location": "hklm_run",
      "enabled": true,
      "publisher": "Contoso Ltd.",
      "file_exists": true,
      "signed": true,
      "impact": "medium",
      "source": "registry",
      "classification": "safe"
    }
  ]
}
```

`location` uses the `StartupLocation` keys (`hkcu_run`, `hklm_run`,
`hkcu_run_once`, `hklm_run_once`, `hklm_run_services`,
`startup_folder_user`, `startup_folder_common`, `winlogon_shell`,
`winlogon_userinit`, `scheduled_task`, `auto_service`, `uwp_startup`,
`driver_service`). `source` uses `registry`, `startup_folder`,
`scheduled_task`, `service`, `winlogon`, `uwp`, `simulation` or `unknown`.

Twelve items, with ground truth in `classification` and an end-to-end result
when the synthetic `Database/startupWhite.db` and `startupBlack.db` are used:

| # | Name | Location | Class | Scanner result |
|---|---|---|---|---|
| 1 | SecurityHealth | `hklm_run` | safe | Safe (trusted publisher) |
| 2 | OneDrive | `hkcu_run` | safe | Safe (trusted publisher) |
| 3 | ContosoSync | `hklm_run` | safe | Safe (`startupWhite.db`) |
| 4 | Fabrikam Photo Editor | `startup_folder_common` | safe | Safe (`startupWhite.db`) |
| 5 | QMLauncher | `hkcu_run` | unknown | Unknown |
| 6 | WinZip Quick Pick | `hklm_run` | unknown | Unknown |
| 7 | LegacyDriverUpdate | `scheduled_task` | unknown | Unknown |
| 8 | DisplayOptimizer | `hkcu_run` | risky | Risky (target absent) |
| 9 | BrowserToolbar | `startup_folder_user` | risky | Risky (target absent) |
| 10 | TempUpdater | `hkcu_run_once` | risky | Risky (target under `%TEMP%`) |
| 11 | SystemBooster | `hklm_run` | blacklisted | Blacklisted (`startupBlack.db`) |
| 12 | SearchProtect | `winlogon_shell` | blacklisted | Blacklisted (`startupBlack.db`) |

`startupWhite.db` has two `whiteList` rows and three trusted signatures;
`startupBlack.db` has two `blackList` rows. They are regenerated by
`scripts/make-fixtures.sh` and live only in the synthetic install.

## `security-probe.json`

This is exactly `asc_scan::security::ProbeSnapshot`:

```json
{
  "defender": "Enabled",
  "firewall": "Disabled",
  "uac": "Enabled",
  "smbv1": "Enabled",
  "rdp": "Disabled",
  "secure_boot": "Enabled",
  "os_build": "Windows 11 Pro 24H2 (26100.2314)",
  "missing_updates": 2,
  "outdated_drivers": 1,
  "dns_servers": ["10.0.0.1", "1.1.1.1"],
  "proxy_enabled": false,
  "hosts_suspicious": 1,
  "open_ports": [135, 443, 445, 3389]
}
```

Expected module counts (verified with `asc-scan`):

| Module | Findings | Why |
|---|---|---|
| `SystemSecurity` | 2 | Firewall disabled, SMBv1 enabled. |
| `InternetSecurity` | 3 | Unusual DNS (`10.0.0.1`), hosts hijack count, risky ports `135/445/3389`. |
| `VulnerabilityFix` | 2 | 2 missing updates, 1 outdated driver; Windows 11 is not EOL. |
| `Reinforce` | 1 | Firewall is the only hardening check in its set that is `Disabled`. |

The file is read from
`%APPDATA%\IObit\Advanced SystemCare\security-probe.json` by `SystemProbe`.
The fixture data directory has a symlink to this top-level file.

## `installed-apps.json`

A flat `BTreeMap<String, String>` for `FileInstalledApps` / `FixtureApps`; keys
match the `[AppList]` names in the synthetic `Update/SoftUpdater.ini`.
Versions are intentionally older than the 2026 baseline, e.g.:

```json
{
  "7-Zip": "24.08",
  "Chrome(CurrentUser)": "131.0.6778.86",
  "Firefox": "133.0.3",
  "VLC Media Player": "3.0.21"
}
```

`SoftwareHealth` needs an available version from `Update/appver-ac.ini` or a
caller-supplied catalog; the fixture inventory exercises version parsing and
`version_less` (`1.2 < 1.10`, `2.0 == 2.0.0`).

## `backup/20261124-013200-000`

Matches `asc_clean::BackupManifest` exactly:

```json
{
  "id": "20261124-013200-000",
  "created_at": "2026-11-24T01:32:00Z",
  "items": [
    {
      "id": "backupfixture00",
      "original_path": "C:\\Users\\Test\\AppData\\Local\\Temp\\old-cache.tmp",
      "stored_path": "C/Users/Test/AppData/Local/Temp/old-cache.tmp",
      "kind": "file",
      "size": 294,
      "sha256": "…",
      "category": "temp"
    }
  ],
  "total_bytes": 924
}
```

- Five items: four `file` items plus the `CrashReports` `directory` item.
- Mirror root: `backup/20261124-013200-000/mirror/<stored_path>`.
- `Cleaner::list_backups("fixtures/backup")` returns one manifest.
- To exercise `Cleaner::restore`, copy the backup to a temp `Backup/` root,
  rewrite each `original_path` (prefix `C:\` → a writable `/tmp/...` target),
  write the manifest back, and call `restore`. The restore target must be
  outside the backup root because the backup directory is protected.
  A verified run restores all five items (`bytes_restored = 924`).
- `scripts/make-fixtures.sh --check` verifies every mirrored file hash and the
  `total_bytes` sum.

## SQLite databases

`scripts/make-fixtures.sh` regenerates these from embedded SQL:

| File | Rows / tables |
|---|---|
| Chrome `History` | 7 URLs, 9 visits, 2 downloads, 2 search terms; Chromium schema |
| Chrome `Cookies` | 5 cookies; plaintext and `v10`-prefixed synthetic blobs |
| Firefox `places.sqlite` | 6 places, 8 visits, 4 bookmarks, 2 input-history rows |
| Synthetic `startupWhite.db` | 2 whitelist rows, 3 signatures |
| Synthetic `startupBlack.db` | 2 blacklist rows |

Timestamps are real SQLite integers (Chromium microseconds since 1601,
Firefox Unix microseconds) computed with `strftime` inside the SQL, so the
script is deterministic regardless of when it runs. The script:

1. Refuses to run if the fixture path resolves through `reference/`.
2. Deletes and recreates each database (`journal_mode = DELETE`), so rerunning
   never duplicates rows.
3. Validates all fixture JSON with `python3 -m json.tool` or `jq`.
4. In `--check` mode, also verifies backup hashes and lists tables.
5. If `sqlite3` is missing, prints the schema summary and leaves existing
   files untouched, then exits 0.

Run it from anywhere:

```bash
scripts/make-fixtures.sh
scripts/make-fixtures.sh --check
```

## Pointing tests at the fixtures

### Copy first

Cleaning mutates files. Copy the tree into a `tempfile::TempDir` (or a
`/tmp/...` work dir) and point `AppPaths` at the copy. Do not run destructive
tests against the committed fixtures.

### Rust helper

`AppPaths::discover()` uses platform conventions, not the Windows tree. Build
the layout explicitly:

```rust
fn fixture_paths(root: &std::path::Path) -> asc_core::AppPaths {
    let user = root.join("Users/Test");
    asc_core::AppPaths {
        install_dir: root.join("Program Files (x86)/IObit/Advanced SystemCare"),
        data_dir: user.join("AppData/Roaming/IObit/Advanced SystemCare"),
        local_low_dir: user.join("AppData/LocalLow/IObit/Advanced SystemCare"),
        common_app_data: root.join("ProgramData"),
        program_files: root.join("Program Files"),
        program_files_x86: root.join("Program Files (x86)"),
        windows_dir: root.join("Windows"),
        temp_dir: user.join("AppData/Local/Temp"),
        user_profile: user,
    }
}
```

Use it for every module:

```rust
let paths = fixture_paths(&root);
let sim = asc_registry::SimRegistry::open(root.join("registry.json"))?;
let scanner = asc_registry::RegistryScanner::with_backend(std::sync::Arc::new(sim));
let startup = asc_startup::StartupScanner::with_simulation(root.join("startup.json"));
```

### Environment recipe (Linux)

The lower-case aliases make the portable `AppPaths::discover()` layout line up
with the Windows tree:

```bash
export ASC_ROOT="$PWD/fixtures/windows-root"
export ASC_INSTALL_DIR="$ASC_ROOT/Program Files (x86)/IObit/Advanced SystemCare"
export HOME="$ASC_ROOT/Users/Test"
export TMPDIR="$HOME/AppData/Local"     # env::temp_dir()/asc-rs -> Temp alias
```

With those set, `AppPaths::discover()` resolves `appdata`, `locallow`,
`programdata`, `program-files*`, `windows` and `install` through the aliases.
`SimRegistry::open_default()` and the startup simulation then read
`fixtures/windows-root/registry.json` and `startup.json` (the symlinks).

Note for rustup users: changing `HOME` before invoking `cargo` hides the default
toolchain. Set the variables inside the test process (`std::env::set_var`)
before calling `discover()`, run the already-built test binary directly, or
export `RUSTUP_HOME` and `CARGO_HOME` as well. The explicit `AppPaths` helper
above avoids this entirely and is the preferred approach.

### Environment recipe (Windows)

Set the profile and program roots before starting the test process:

```bat
set USERPROFILE=%CD%\fixtures\windows-root\Users\Test
set APPDATA=%USERPROFILE%\AppData\Roaming
set LOCALAPPDATA=%USERPROFILE%\AppData\Local
set SystemRoot=%CD%\fixtures\windows-root\Windows
set ProgramFiles=%CD%\fixtures\windows-root\Program Files
set ProgramFiles(x86)=%CD%\fixtures\windows-root\Program Files (x86)
set ALLUSERSPROFILE=%CD%\fixtures\windows-root\ProgramData
set TEMP=%USERPROFILE%\AppData\Local\Temp
set TMP=%TEMP%
set ASC_INSTALL_DIR=%ProgramFiles(x86)%\IObit\Advanced SystemCare
```

`discover_windows()` uses the real registry by default; pass
`StartupScanner::with_simulation(...)` and `SimRegistry::open(...)` explicitly
when a test must stay hermetic.

### Ignoring the pinned temp file

`pinned-user-data.keep` is a normal candidate. Scan once, find its
`ProblemItem` id, add that id to `AppConfig.ignored_ids` (or write it under
`[Ignore] IDs=` in `Ignore.ini`), then rescan and assert it is absent. Adding
`wmJunkFilesClean.temp` to the ignore list suppresses the whole Temp category,
which is a different test.

## Regeneration and validation

```bash
scripts/make-fixtures.sh          # SQLite files
scripts/make-fixtures.sh --check  # JSON, backup hashes, table list
find fixtures -type f | wc -l
find fixtures -name '*.json' -print0 | xargs -0 -n1 jq empty
```

The JSON files are static and intentionally readable; only the SQLite files
need regeneration. `scripts/make-fixtures.sh` never calls into or writes to
`reference/`.
