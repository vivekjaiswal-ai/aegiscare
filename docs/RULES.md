# ASC-RS rule packs

This document describes the declarative rule packs in `resources/rules/`. They
are original, clean-room content for the Rust rebuild. Nothing here is copied
from IObit databases, binaries, `.dbd` payloads or EasyList; the shipped files
were inspected only to understand format and observable category names.

The packs are data, not code. Crates should load them through `serde` and apply
the semantics documented below. No crate may write to `reference/`.

## Layout and counts

| File | Purpose | Counts |
|---|---|---|
| `junk.json` | Junk Files Clean locations | 14 categories, 28 rules |
| `registry.json` | Registry Fix consistency checks | 9 categories, 26 rules |
| `privacy.json` | Browser profile and trace definitions | 3 profile templates, 8 trace kinds, 23 SQLite entries, 7 exclusions |
| `startup_known.json` | Startup trust and suspicion data | 7 publishers, 26 processes, 10 indicators |
| `malware_heuristics.json` | Malware carrier and behaviour heuristics | 6 locations, 8 LNK rules, 14 hosts domains, 12 extension flags |
| `update_demo.json` | Synthetic update manifest | 1 manifest, 6 test cases |
| `easylist_fixture.txt` | Adblock parser fixture | 30 filters |

All JSON files are UTF-8, object-rooted, and carry `schema_version: 1` plus a
`pack` name. Unknown fields must be ignored by loaders so packs can grow
additively.

## Common conventions

- Paths use `/` as the separator in data. On Windows, loaders may normalise to
  `\` for display but must pass native paths to filesystem APIs.
- Registry key templates also use `/`; registry loaders must replace `/` with
  `\` before calling the platform registry API.
- `risk` values are PascalCase `asc_core::Risk` variants:
  `Info`, `Low`, `Medium`, `High`, `Critical`.
- `action` and `fix_action` values are `asc_core::FixAction` variant names:
  `DeleteFile`, `DeleteDirectory`, `EmptyRecycleBin`, `DeleteRegistryKey`,
  `DeleteRegistryValue`, `SetRegistryValue`, `DisableStartupItem`,
  `EnableStartupItem`, `StopService`, `DisableService`, `RepairShortcut`,
  `RunCommand`, `Custom`, `Noop`.
- Rules are ordered as written. Category-level `risk` and `description` are
  defaults; a rule-level value overrides them.
- Percent variables are expanded with `AppPaths::expand`. Two variables have
  ASC-specific meanings because `AppPaths` maps them to its own data tree:
  `%APPDATA%` is the roaming `IObit` root and `%LOCALAPPDATA%` is the LocalLow
  `IObit` root. Use `%USERPROFILE%/AppData/Roaming/...` or
  `%USERPROFILE%/AppData/Local/...` for generic per-user paths.
- On Linux, `%WINDIR%`, `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%` and
  `%ALLUSERSPROFILE%` resolve under the `ASC_ROOT` simulation tree, and
  `%DATAPATH%/sim/...` is the sandbox for profile, cache and drive fixtures.
  A pack must never assume a real `~/.config` profile exists.
- `resources_dir()` from `AppPaths` is the resource root. The packs live at
  `resources_dir()/rules/<name>.json` in the repository layout and under the
  staged install directory at runtime.

### Glob semantics (junk and privacy file rules)

- `*` matches within one path segment; `**` matches across segments.
- Matching is case-insensitive, matching Windows behaviour.
- `include` patterns are relative to the expanded path root. An empty list is
  equivalent to `["*"]`. A root that names a file is matched directly.
- `exclude` is applied after `include` and always wins.
- `max_depth` counts directory levels below the root. `0` means the root
  itself only.
- `age_days` is a minimum age in days based on file mtime. `0` disables the
  age gate. Symlinks are never followed.

### Safety invariants

Every loader and consumer must enforce these regardless of pack content:

1. Never delete or modify anything under the ASC installation directory.
2. Never follow reparse points or symlinks out of an allowed root.
3. Honour `dry_run`, the ignore list, edition gates and user selection.
4. Back up before the first destructive fix when `FixContext::backup` is set.
5. Treat a rule hit as a finding. Deletion only happens after selection and
   the normal fix path.

## `junk.json`

Top-level fields: `categories[]`. Each category has `key`, `title`, `risk`,
`description`, `rules[]`. Each rule has:

| Field | Meaning |
|---|---|
| `id` | Stable rule id, namespaced by category. |
| `windows` | Windows path templates, expanded with `AppPaths::expand`. |
| `linux` | Isolated Linux-simulation path templates. |
| `include` | Relative globs for files to report. |
| `exclude` | Relative globs that are never reported. |
| `age_days` | Minimum file age in days; `0` disables the gate. |
| `max_depth` | Recursion limit below each root. |
| `risk` | Rule risk; overrides the category default. |
| `action` | `DeleteFile`, `DeleteDirectory` or `EmptyRecycleBin`. |
| `description` | User-facing explanation. |

Categories and rules:

| Category key | Rules |
|---|---|
| `temp` | `temp.user`, `temp.windows`, `temp.setup` |
| `browser_cache` | Chrome, Edge, Firefox, Brave, other Chromium caches |
| `windows_update` | `windows_update.download` |
| `logs` | `logs.windows`, `logs.application`, `logs.installer` |
| `dumps` | `dumps.user`, `dumps.kernel`, `dumps.memory` |
| `thumbnails` | `thumbnails.explorer` |
| `prefetch` | `prefetch.system` |
| `recycle_bin` | `recycle_bin.system`, `recycle_bin.user` |
| `store_cache` | `store_cache.local`, `store_cache.client` |
| `delivery_optimization` | `delivery_optimization.cache` |
| `installers` | `installers.temp`, `installers.downloads` |
| `recent` | `recent.shortcuts`, `recent.jumplists` |
| `font_cache` | `font_cache.system` |
| `old_windows` | `old_windows.root` |

Notes:

- The recycle-bin Windows paths are examples for `C:` and `D:`. A scanner with
  a `drives` list should substitute the selected fixed drives and then call the
  platform empty-bin action for each volume.
- `DeleteDirectory` is only used by `old_windows.root`. Before using it, the
  loader must resolve the root, confirm it is exactly a `Windows.old` directory,
  and confirm no excluded user-document path is inside it.
- `installers.downloads` is `Medium` risk because deleting an installer is not
  equivalent to deleting a cache. It is reported, never auto-selected.
- Cache rules intentionally do not target whole profile directories. They match
  known cache subdirectories so history, cookies and bookmarks remain outside
  the junk module's scope.

## `registry.json`

Top-level fields: `conventions`, `categories[]`. Each category has `key`,
`title`, `risk`, `description`, `rules[]`. Each rule has:

| Field | Meaning |
|---|---|
| `id` | Stable rule id. |
| `key_template` | Registry key with optional `{placeholder}` segments. |
| `enumerate` | `null` for a fixed key, or how to enumerate placeholder values. |
| `value_name` | `(Default)`, a literal value name, `*` for all values, or `null` when the key name itself is the target. |
| `value_name_suffix` | Optional suffix stripped before path validation (MUI cache). |
| `value_filter` | `missing_file`, `empty` or `invalid_path`. |
| `path_source` | How to extract the path from the value or key. |
| `risk` | Rule risk. |
| `fix_action` | `DeleteRegistryKey`, `DeleteRegistryValue`, `SetRegistryValue` or `DisableStartupItem`. |
| `fix_value` | Replacement value for `SetRegistryValue`. |
| `requires` | Optional extra proof, currently `clsid_not_referenced` and `typelib_not_referenced`. |
| `description` | User-facing explanation. |

Hive aliases are `HKLM` (`HKEY_LOCAL_MACHINE`), `HKCU`
(`HKEY_CURRENT_USER`) and `HKCR` (the merged `HKEY_CLASSES_ROOT` view).

### Enumeration

- `kind: "subkeys"` reads direct subkeys of `root`, substitutes them into
  `placeholder`, and uses `select` to filter names:
  - `dot_extension`: names beginning with `.`
  - `exe_subkey`: names ending in `.exe`
  - `guid_subkey`: names matching a brace GUID
  - `any_subkey`: no filter
- `kind: "nested_subkeys"` reads up to `depth` levels below `root` and fills
  `placeholders` in order. It is used for `HKCR/TypeLib/{guid}/{version}`.
- Absence of `enumerate` means the key template has no placeholders.
- `value_name: "*"` iterates every value under each matched key. When
  `path_source` is `value_name` or `value_name_strip_suffix`, the value name is
  the path; this is how SharedDLLs and MUI cache are checked.

### Filters and path sources

- `missing_file`: the extracted path does not exist.
- `empty`: the value is missing, or is an empty/whitespace-only string.
- `invalid_path`: the path is syntactically invalid, relative where an absolute
  path is required, or has a missing parent.
- `value`: use the whole value.
- `value_first_token`: split on comma/whitespace and use the first token
  (`DisplayIcon` is commonly `path,0`).
- `command_first_token`: parse a command line and use `argv[0]`, including
  quoted paths.
- `value_name`, `value_name_strip_suffix`, `key_name`: use the registry value
  name or final key segment as described above.

Categories and rule counts:

| Category key | Rules | Focus |
|---|---|---|
| `invalid_file_association` | 3 | Open commands, UserChoice ProgId |
| `missing_shared_dll` | 3 | 32/64-bit SharedDLLs, COM InprocServer32 |
| `invalid_startup` | 4 | HKCU/HKLM Run, RunOnce, Winlogon Userinit |
| `invalid_uninstall` | 4 | DisplayIcon, UninstallString, InstallLocation, WOW64 |
| `app_paths` | 2 | App Paths executable and search path |
| `orphan_com` | 3 | CLSID InprocServer32, TypeLib win32, interface proxy stub |
| `installer_folders` | 2 | Installer/Folders, SourceList |
| `mui_cache` | 2 | FriendlyAppName and ApplicationCompany |
| `obsolete_software` | 3 | Uninstall records, Applications key |

The `orphan_com` rules require the named reference check before removal. A
missing DLL alone is not enough when an installed component still references
the CLSID/TypeLib. Every destructive fix must write a `.reg` backup first.

## `privacy.json`

Top-level fields: `defaults`, `profiles[]`, `trace_kinds[]`, `exclusions[]`,
`default_exclusions[]`.

### Profiles

Each profile template has `id`, `family` (`chromium` or `firefox`),
`root_is_profile`, `browsers`, `windows_roots`, `linux_sim_roots`,
`profile_globs` and `notes`. For `root_is_profile: false`, the scanner expands
each root, selects directories matching `profile_globs`, and treats each one as
a profile root. For `root_is_profile: true`, the root is already the profile
(Opera).

| Template | Family | Roots | Profile globs |
|---|---|---|---|
| `chromium_profiles` | chromium | Chrome, Edge, Brave, Vivaldi, Chromium `User Data` | `Default`, `Profile *`, `Guest Profile`, `System Profile` |
| `opera_profile` | chromium | Opera Stable | root itself |
| `firefox_profiles` | firefox | Firefox `Profiles` | `*.default*` variants |

### Trace kinds

All eight required kinds are present:

| id | Default | Risk | Data |
|---|---|---|---|
| `history` | on | Low | History DBs and Firefox places visits |
| `cookies` | on | Low | Cookie DBs |
| `cache` | on | Low | Cache/Code Cache/GPUCache/cache2 globs |
| `session` | on | Low | Session/tab snapshot files |
| `formdata` | on | Low | Autofill and formhistory tables |
| `passwords` | **off** | High | Login Data/logins.json/key DBs |
| `downloads` | on | Low | Download-history rows only |
| `site_data` | on | Medium | Local Storage, IndexedDB, service-worker stores |

Each trace entry has `id`, `title`, `risk`, `default_enabled`, `description`,
`sqlite[]` and `files[]`. A SQLite entry has `family`, `database`, `table`,
`where`, `optional` and `description`. A file entry has `family`, `globs` and
`description`. All paths are relative to the profile root.

SQLite `where` templates are passed to `DELETE FROM <table> WHERE <where>`.
The loader should support these substitution placeholders when a caller wants
retention rather than a full clear:

- `{now_unix}`, `{now_unix_micros}`: current time.
- `{now_webkit}`: microseconds since 1601-01-01, Chromium's epoch.
- `{cutoff_unix}`, `{cutoff_unix_micros}`, `{cutoff_webkit}`: cutoff derived
  from the caller's retention window.

The packs currently use `1=1` for a full clear, except Firefox history and
downloads where the `where` clause preserves bookmark rows or targets download
annotations. A loader must skip a database or table marked `optional` when it
does not exist, and must never treat a missing optional table as an error.

### Exclusions

`default_exclusions` is the safe baseline and contains every entry:

| id | Protects |
|---|---|
| `bookmarks.chromium` | `Bookmarks`, `Bookmarks.bak` |
| `bookmarks.firefox` | bookmark HTML/backups and `moz_bookmarks` tables |
| `passwords.chromium` | `Login Data` and journals |
| `passwords.firefox` | `logins.json`, `key4.db`, `key3.db`, `signons.sqlite` |
| `extensions.chromium` | extension code and settings |
| `extensions.firefox` | extension code and settings |
| `browser_preferences` | `Preferences`, `prefs.js`, `user.js` |

Exclusions always win over trace selection. The passwords trace has
`default_enabled: false`, and even if a caller enables it, the loader must also
remove the matching password exclusion only after an explicit password-clean
opt-in. The default sweep must never remove bookmarks or password stores.

Download cleaning removes history rows only; downloaded files on disk are never
deleted by this pack. Site-data cleaning is marked `requires_confirmation`
because it can sign users out or reset site preferences.

## `startup_known.json`

Top-level fields: `trust_levels`, `publishers[]`, `processes[]`,
`suspicious_indicators[]`.

- Publishers: Microsoft, Intel, NVIDIA, AMD, Realtek, Google and Mozilla.
  `aliases` are lowercase signer-name fragments. `trust: "known_good"` is
  advisory only; a known publisher must still have a valid signature and a
  plausible path.
- Processes: 26 entries with `name`, `publisher_id`, `expected_paths`,
  `trust`, `category` and `notes`. `expected_paths` may contain globs. A
  process name that matches but whose path does not match any expected path is
  not automatically trusted.
- Suspicious indicators: 10 entries covering `temp_path`,
  `encoded_powershell`, `mshta`, `wscript`, `unsigned_binary`,
  `rundll32_remote`, `regsvr32_scrobj`, `certutil_download`,
  `user_writable_system_process` and `autorun_in_temp`.
  `field` names the evidence source (`command`, `path`, `signature`), `match`
  is `path_under`, `contains_any`, `equals_any`, `all_of` or
  `file_name_equals`, and `values` are decoded path variables or literal
  strings.

Indicator evaluation is case-insensitive. A suspicious indicator overrides a
known-good publisher; a known-good publisher alone never hides a suspicious
command line.

## `malware_heuristics.json`

Top-level fields: `suspicious_locations[]`, `double_extensions`,
`lnk_arguments[]`, `hosts_hijack`, `browser_extension_red_flags[]`.

- **Suspicious locations (6)**: temp executables, startup folders,
  user-writable system-process names, autorun descriptors, unpacked extensions
  and download scripts. These are evidence leads. They must not be deleted
  automatically; the user selects findings after review.
- **Double extensions**: one regex plus `decoy_extensions` and
  `final_extensions`. The regex is applied to the basename; matching is
  case-insensitive. A match is high risk because Explorer hides the final
  extension by default.
- **LNK arguments (8)**: each has `programs` (`*` means any), `argument_regex`
  (case-insensitive) and a description. Examples include encoded PowerShell,
  MSHTA with remote content, script hosts, Rundll32 proxy execution, command
  shell download cradles, Regsvr32 scriptlets, WMI process creation and a
  temporary-path target.
- **Hosts hijack**: `protected_domains` contains update, identity, safe-browsing
  and certificate-revocation domains. `loopback_addresses` are normal block
  addresses and are reported separately from hijacks. A protected domain
  mapped to a non-loopback address is a hijack; private ranges are an
  additional signal. The policy text is normative.
- **Browser extension red flags (12)**: `all_permissions` is an AND-list;
  `all_host_permissions` and `any_host_permissions` are OR-lists (at least one
  pattern must be present); `contains_any` is an OR over a manifest string or
  array; `absent: true` requires the named manifest field to be missing.
  Sideload detection is represented by the missing `update_url` rule.

## Removed: toolbox marketplace

AegisCare does not ship a Toolbox marketplace or external product shortcuts.
The old `toolbox.json` demo catalog was removed.

Top-level fields: `groups[]`, `tools[]`. The groups use the ids observed in the
shipped Toolbox layout:

| group_id | key | title |
|---|---|---|
| 0 | `featured` | Featured Products |
| 3 | `system_clean` | System Clean |
| 2 | `system_optimize` | System Optimize |
| 1 | `security_repair` | Security & Repair |
| 4 | `more_tools` | More Tools |

The 16 tools are VPN, Driver Booster, Uninstaller, Software Updater, Disk
Defrag, Large Files, Duplicate Finder, Startup Manager, Rescue Center, File
Shredder, Privacy Shield, Browser Protect, DNS Protect, Hardware Monitor, RAM
Clean and Internet Boost. Each entry has `id`, `name`, `group_id`,
`related_module`, an original `description`, `features`, `requires_admin`,
`reversible`, `safety` and `supported_platforms`.

`related_module` is `null` or a `ModuleId::key()` string. The catalog contains
no download URLs, prices or promotions; rendering a tile does not require
network access. `safety` values are advisory labels (`report-only`,
`dry-run-first`, `backup-required`, `reversible-disable`, `restore-capable`,
`destructive-confirm`, `diff-and-rollback`, `no-persistent-change`,
`network-state-only`, `read-only-check`, `read-only`, `selection-guarded`).

## `update_demo.json`

This is an offline test fixture, not a live manifest. Every URL host is in the
reserved `.invalid` TLD:

- `manifest`: mirrors `asc-updater::UpdateManifest` (`version`, `display_name`,
  `app_name`, `url`, `md5`, `size`, `info`, `pmt`, `pmt2`).
- `ini_equivalent`: the same data arranged as `Update.ini` sections. Tests can
  materialise a temporary INI from this object.
- `checksum_fixture`: the MD5 of a zero-byte file, matching `size: 0`.
- `test_cases`: six version-comparison cases including trailing zeros, a `v`
  prefix and a pre-release suffix.
- `unsafe_operations`: all of `allow_download`, `allow_execute` and
  `allow_resolve` are `false`.

Tests must not download, execute or resolve the advertised artifact. A failed
network attempt is expected; no code should retry against the fixture host.

## `easylist_fixture.txt`

The fixture has exactly 30 filter lines (comments and the `[Adblock Plus 2.0]`
header excluded) and uses only `.invalid` hosts:

| Area | Lines | Examples |
|---|---|---|
| Host anchors and separators | 5 | `||adserver...^`, start/end anchors |
| Wildcards and path fragments | 2 | `pixel*`, `&ad_slot=*&` |
| Resource/party options | 11 | `$script,third-party`, `$~third-party`, `$xmlhttprequest`, `$media`, `$websocket` |
| Domain scoping | 2 | `$domain=...`, `$domain=~...` |
| Exceptions | 5 | `@@||...`, `@@/banner_*.gif|$image`, `$generichide`, `$elemhide` |
| Option combination | 1 | `$match-case,important` |
| Cosmetic rules | 3 | `##.ad-banner-fixture`, domain `##`, `#@#` |
| Regex rule | 1 | `/^https?:...$/` |

The parser should accept the subset it supports and treat unknown options as
non-matching, never as a fatal parse error. This fixture is not a substitute
for the EasyList compatibility parser in `asc-surfing`; it is a deterministic
test corpus for anchors, wildcards, exceptions and options.

## Validation

Run from the repository root:

```sh
for f in resources/rules/*.json; do
  python3 -m json.tool "$f" > /dev/null
done

python3 - <<'PY'
import json, glob
for path in sorted(glob.glob("resources/rules/*.json")):
    data = json.load(open(path))
    print(path, data["pack"], "ok")
PY

awk 'NF && $0 !~ /^!/ && $0 !~ /^\[/' resources/rules/easylist_fixture.txt | wc -l
# expected: 30
```

Expected summary:

```text
junk.json               14 categories, 28 rules
registry.json            9 categories, 26 rules
privacy.json             3 profiles, 8 traces, 23 sqlite entries, 7 exclusions
startup_known.json       7 publishers, 26 processes, 10 indicators
malware_heuristics.json  6 locations, 8 LNK rules, 14 domains, 12 extension flags
update_demo.json         1 manifest, 6 test cases
easylist_fixture.txt     30 filters
```

## Maintaining the packs

- Add new rules with a new `id`; never renumber existing ids.
- Keep the `windows` and `linux`/`linux_sim` forms paired so tests can run on
  both platforms.
- Prefer reporting a finding with `risk: "Medium"` over silently deleting
  user data. Installers in Downloads and whole-directory removals are examples.
- Do not add live URLs, vendor signatures, hashes from the proprietary
  databases, or copied EasyList lines.
- If a crate needs a new field, add it optionally and document it here first.
  `CONTRACTS.md` remains the authority for public Rust APIs; this file is the
  authority for rule-pack data.
