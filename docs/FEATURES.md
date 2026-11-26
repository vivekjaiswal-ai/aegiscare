# Features
> **AegisCare 1.0.0** is the open-source product built on this engine. The
> Advanced SystemCare 20 installation under `reference/asc/` is analysis
> evidence only; AegisCare ships no IObit assets and has no licence,
> activation, Toolbox marketplace or promo surfaces.


This is a feature-by-feature walkthrough of Advanced SystemCare 20 as observed
in `reference/asc`, and how AegisCare rebuilds each one. The feature statements
come from [`reference/asc/History.txt`](../reference/asc/History.txt); the
behavioural evidence comes from the logs, INI files, strings and asset layout in
the same directory. Numeric values are machine-specific samples from the
2026-11-24 session unless stated otherwise.

Status labels:

- **Implemented** — original Rust code exists and the crate/e2e tests pass for
  the observable core of the feature.
- **Partial** — the workflow exists, but a platform, adapter, live service or
  proprietary rule set is incomplete.
- **Pending** — design only.
- **Unknown** — evidence is insufficient or the proprietary format cannot be
  reproduced.

**Snapshot:** all 15 product crates are implemented and
`cargo test --workspace` passed 603 tests at the last verification. This does
not mean proprietary result parity; see [PARITY.md](PARITY.md) for the exact
per-module status and unknowns.

## At a glance

| Feature | Primary evidence | Rebuild owner | Status |
|---|---|---|---|
| Custom Clean | `CustomClean.log`, `ASC.log` | `asc-clean` + `asc-cli` | **Implemented** (CLI/library; no GUI page) |
| Next-Gen Scan Engine | `ASC.log` 16 module slots | `asc-scan` | **Partial** (sequential engine) |
| Network Speed Monitoring | `History.txt`, `Monitor.exe` strings | `asc-monitor` | **Partial** (aggregate only) |
| Disk Temperature Monitoring | `History.txt`, `HardwareLib.dll` strings | `asc-monitor` | **Partial** (best effort) |
| Enhanced Junk File Clean | `ASC.log`, `AutoSweep.log` | `asc-clean` | **Implemented** |
| Expanded Anti-Spyware Database | `Def.dbd`, `ASC.log` | `asc-scan` + `asc-db` | **Partial parity** (original heuristics) |
| Enhanced Startup Optimization | `StartupCache.log`, `smBootTime.log`, DBs | `asc-startup` | **Implemented** |
| Upgraded Software Updater | `SoftUpdater.ini`, `AppsChecker.log`, `AppsUpdater.log` | `asc-updater` + `asc-scan` | **Partial** |
| Improved Surfing Protection | `Surfing Protection/` assets | `asc-surfing` | **Implemented component** |
| Strengthened Privacy Sweep | `ASC.log`, `BrowserCleaner.log` | `asc-privacy` | **Implemented** |
| Improved Safe Folder | shell extension, `file.db` path | unassigned | **Pending** |
| Redesigned UI | `skin/*.dll`, `ASC.log` DPI/animation | `asc-gui` | **Implemented functionally** |
| 37 languages | 37 `.lng` files, `English.lng` 4,012 lines | `asc-core` + resources | **Partial** |

## 1. Custom Clean

**Release note.** “Quickly identifies duplicate and large files to reclaim
valuable disk space effortlessly.”

**Observed behaviour**

- `CustomClean.log` records a C: scan that enumerated 122,983 files:
  - duplicate scan: 41,050 files / 2.2 GB, sent to the UI in batches of 38,766
    and 2,284;
  - large-file scan: 143 files / 16.7 GB;
  - junk scan ran separately and reported `FinalizeWait Junk=1 Dup=0 Large=0`.
- `ASC.log` records a recycle operation: `Total= 1 Queued=1 deleted=1
  recycled=1 permanent=0 bytes=4269932544 Failed=0`. The “1” is the batch being
  recycled, not the file count.
- Duplicate results are shown in `lvDetailList_Duplicate`; large files and junk
  have separate result collections.
- The scanner logs fallbacks for screen-recorder applications whose registry
  paths are missing (Bandicam, Action!, OBS, ShareX, oCam, …).

**Rebuild**

- `asc-clean/src/custom.rs`:
  - `LargeFileScanner` reports files at or above 100 MiB by default
    (`--min-large`), bounded by 500,000 files and depth 64.
  - `DuplicateScanner` buckets by size, computes a size + first/last 64 KiB
    SHA-256 prehash, and only reads the full file on a prehash collision.
  - Zero-length files, symlinks and reparse points are excluded; hard links are
    tracked so copies are not double-counted.
  - `plan()` combines large files and duplicate groups into
    `CustomCleanPlan`.
- `asc-clean/src/custom_cleaner.rs` applies a duplicate policy (keep first,
  oldest, newest or an explicit path) and large-file deletion through the same
  dry-run and backup/restore guards as junk cleaning.
- `asc-cli clean --custom [--large|--duplicates] [--min-large 100MB]
  [--keep newest] [--root DIR]` exposes the plan. Default is dry-run; `--yes`
  applies it. `--json` emits paths, hashes and reclaimable bytes.
- GUI toolbox entries describe large-file and duplicate tools; the CLI is the
  complete flow. The exact reference hash/grouping policy is not observable,
  so this is behavioural parity, not identical grouping.

**Status.** Implemented. Covered by 19 custom-clean tests plus CLI/e2e tests.

## 2. Next-Gen Scan Engine

**Release note.** “Supports multi-module sync scanning, significantly reducing
overall scan time.”

**Observed behaviour**

- `ASC.log` starts a scan at 01:30:30 and finishes at 01:31:54 (about 84 s).
  It schedules 16 module slots and starts them asynchronously:
  `wmPrivacySweep`, `wmJunkFilesClean`, `wmShortcutFix`, `wmRegistryFix`,
  `wmSystemOptimization`, `wmInternetBoost`, `wmRegistryDefrag`,
  `wmDiskDefrag`, `wmSystemSecurity`, `wmInternetSecurity`,
  `wmHardwareHealth`, `wmSoftwareHealth`, `wmMalwareRemoval`, `wmReinforce`,
  `wmVulnerabilityFix`, `wmDiskCheck`.
- Module completions are out of order and seven modules produce findings:
  Junk 2,154, Privacy 10,649, Shortcut 9, Registry 1,442, InternetBoost 3,
  SoftwareHealth 1, Malware 1. `ANALYSIS.md` calls those seven “the modules in a
  standard scan”; the engine still scheduled 16.
- The fix phase runs seven modules and finishes in about 36 s.

**Rebuild**

- `asc-scan::ScanEngine` registers modules, filters with `ScanContext::wants`,
  runs each module, records duration and isolates errors in
  `ScanResult::error`. `ScanSummary::counts()` produces the
  Clean/Optimize/Security split described in ANALYSIS, with the known
  `wmDiskCheck` category mismatch called out in PARITY.
- All 22 `ModuleId`s are registered by the CLI and GUI. The default scan uses
  the observed 16-module set; the four tool surfaces are opt-in.
- **Limitation:** `scan_all()` is currently a deterministic sequential loop.
  The progress callback exists, but there is no worker pool, cancellation or
  progress fan-in yet. The 84-second concurrent shape is therefore not
  reproduced.

**Status.** Partial. The orchestration contract and all modules exist; the
concurrent scheduling is the next architectural step.

## 3. Network Speed Monitoring

**Release note.** “Tracks real-time upload/download speeds to instantly pinpoint
bandwidth-heavy background tasks.”

**Observed behaviour**

- `Monitor.exe` contains `[TNetworkSpeedMonitor]`, `M_ProcessesNetSpeed`,
  `Processes with high network utilization`, `Network`, `IgnoreNetwork` and
  `Load`, indicating a per-process network view.
- `Display.log` posts `A13` refresh messages to `Monitor`, implying a separate
  monitor process updated by the service/UI.
- No runtime per-process sample was captured. Refresh interval, units and
  attribution rules are inferred.

**Rebuild**

- `asc-monitor::Monitor::sample()` refreshes sysinfo networks and computes
  receive/transmit bytes per second from counter deltas and elapsed time.
- `MonitorSample` stores `net_rx_bps`, `net_tx_bps`, totals and a bounded
  history; `export_json`/`history_json` expose it to the CLI and GUI.
- The GUI dashboard shows the latest rate and history; the service health job
  records the sample without storing packet contents.
- **Limitation:** attribution is aggregate across interfaces. There is no
  per-process top list, ETW/IP Helper provider or process-to-connection map.

**Status.** Partial. Aggregate monitoring works and is tested; per-process
bandwidth attribution is not implemented.

## 4. Disk Temperature Monitoring

**Release note.** “Displays live temperature insights to prevent overheating,
protecting your disk health.”

**Observed behaviour**

- `History.txt` is the only direct statement that v20 shows disk temperature.
- `HardwareLib.dll` contains CPU/GPU/mainboard temperature APIs and vendor SDK
  wrappers (`HTLIB_GetCPUTemperature`, `HTLIB_GetGPUTemperature`,
  `HTLIB_GetMBDTemperature`, AMD/NVIDIA paths).
- `MonitorDisk.exe` exists as a disk monitor helper, but sampled logs/strings do
  not expose a SMART temperature field or a runtime value.

**Rebuild**

- `asc-monitor` refreshes sysinfo components and selects labels containing disk
  keywords. The highest valid sensor is stored as `disk_temp_c`; if no sensor is
  present the field is `None`, not a fabricated value.
- `health_score()` penalizes temperatures above 40 °C (up to a bounded weight)
  and exposes the value to the dashboard/tray.
- **Limitation:** no ATA SMART attribute 194/190 parsing, NVMe log-page parsing
  or vendor sensor SDK. Unsupported systems show “not available”.

**Status.** Partial. Best-effort sensor support with explicit unavailability.

## 5. Enhanced Junk File Clean

**Release note.** “Removes residual files from more applications, including
Microsoft Store apps, to maximize free space.”

**Observed behaviour**

- `ASC.log` 2026-11-24: `wmJunkFilesClean` scanned 2,154 problems /
  1,221,013,399 bytes in 43,360 ms; fixed 2,154 / 701,234,784 bytes in 36,219 ms.
- `AutoSweep.log` records the background defaults:
  `AutoCleanTime=3, AutoCleanNum=150, AutoCleanSize=524288000` and the
  `/SvcAutoClean` switch. It checks system memory before starting.
- `ASC.log` contains `[Junkfile]False(Clear(701234784) >=
  Config(3221225472)`, i.e. a 3 GB configuration threshold in that run.
- `ASC.exe` strings and the contract identify Windows temp, user temp, browser
  caches, Windows Update cache, thumbnails, crash dumps, logs, recycle bin,
  Microsoft Store cache, delivery optimization, prefetch, font cache, recent
  documents, memory dumps, old installers and application-specific caches.

**Rebuild**

- `asc-clean/src/rules.rs` defines junk categories from data, with built-in
  rules plus an optional `resources/rules/junk.json` (or `ASC_RULES_DIR`) pack.
  Pack paths are variable-expanded, bounded and validated; an invalid pack is
  not merged into the built-in table.
- `JunkScanner` walks only configured roots, excludes the install/reference
  directories, applies `Ignore.ini` and reports files/directories with
  size/risk/category metadata. Limits cover age, depth, file count and size.
- `Cleaner` deletes through `DeleteGuard`, backs up to
  `Backup/<timestamp-id>/manifest.json` + `mirror/`, or moves to the simulated
  recycle bin; restore validates paths.
- `asc-service` AutoSweep uses the same scanner/cleaner with the observed
  thresholds and no automatic fix unless the service policy allows it.
- Microsoft Store residuals are covered by package-cache rules; deleting package
  state, settings or user documents is excluded.

**Status.** Implemented. 58 clean tests cover scanning, ignore IDs, caps,
dry-run, backup/restore, traversal/symlink refusal and the install exclusion.

## 6. Expanded Anti-Spyware Database

**Release note.** “Removes more spyware threats for a rock-solid, secure
system.”

**Observed behaviour**

- `Database/Def.dbd` is 7,708,395 bytes; its first 16 bytes match the encrypted
  `.dbd` prefix. The payload is opaque.
- `ASC.log`: `wmMalwareRemoval` found 1 problem in 66,610 ms and fixed it in
  47 ms.
- `ASC.exe` strings include “Anti-Spyware”, “Malware Scan”, “Malware Scan
  Ignore”, “Fixing spyware threats”, `M_MalwareScanner`, and IObit Malware
  Fighter references.
- `DetectionEx.ini` is a UTF-16LE detection configuration for security products
  (Avast, AVG, Avira, Bitdefender, Kaspersky, Microsoft, Symantec, Trend,
  ESET, McAfee, Lavasoft, VIPRE, …); it is not a malware signature file.
- No readable signature records or scan decisions are available.

**Rebuild**

- `asc-scan/src/malware.rs` implements original heuristics:
  - suspicious files in temp/startup locations (`autorun.inf`, screen-saver
    executables, rerouted `svchost.exe`/`rundll32.exe`, script hosts);
  - hosts-file/DNS hijack indicators against protected domains;
  - suspicious browser-extension manifests.
- Findings carry evidence, risk and a fix action. Selected files/directories are
  removed through the module fix with dry-run support; no sample is executed.
  File deletion does not yet use the `asc-clean` backup mirror; hosts edits do
  make a `hosts.bak` copy when backup is enabled.
- The rule pack is original (`resources/rules/malware_heuristics.json`) and
  versioned separately from IObit’s opaque `Def.dbd`.
- The module scans and fixes through the common pipeline; `wmMalwareRemoval` is
  registered in the standard 16-module set.

**Status.** Partial parity. The module is implemented and tested, but exact
detection counts cannot match without IObit’s encrypted signatures; no such
claim is made.

## 7. Enhanced Startup Optimization

**Release note.** “Manages a wider range of startup items to accelerate PC
boot-up and overall runtime speed.”

**Observed behaviour**

- `StartupCache.log` records `TMainCtl.GetStartupData` steps 1–8; the UI reads a
  startup cache rather than rescanning every time.
- `smBootTime.log` records boot-time collection; `ASCService.log` starts
  `smBootTime.exe`.
- Bundled data: `startupWhite.db` 32,768 B, `startupBlack.db` 9,216 B,
  `startupService.db` 33,922 B, `startupSignature.db` 2,048 B,
  `StartupDRate.db` 880,640 B, `StartupInfoBlack.db` 184 B,
  `defaultProgramTzm.db` 1,271 B.
- `startupInfo.log` submits startup information with `ADays=7,
  days_between=7`; `FirstInstall=24-11-2026 01:29:16`. This is telemetry, not a
  feature the rebuild sends.
- `StartupOptimize` is not one of the 16 standard scan slots; it has its own
  data path.

**Rebuild**

- `asc-startup` enumerates Run/RunOnce/RunServices, Startup folders,
  `Winlogon\Userinit`/`Shell`, scheduled tasks, auto-start services and
  `StartupApproved` state via a Windows backend or a JSON simulation.
- `StartupDatabase` reads the bundled whitelist/blacklist/service/signature
  data and produces Safe/Unknown/Risky/Blacklisted assessments.
- `StartupManager` disables/enables entries with a backup manifest and explicit
  dry-run support; restore returns the previous state.
- `BootReport` parses `smBootTime.log` and exposes latest/average timings; no
  weekly telemetry submission is performed.
- Impact is estimated from signatures and local boot history; the proprietary
  `StartupDRate.db` model is not reproduced.

**Status.** Implemented. 40 startup tests cover inventory, recommendations,
backup/toggle, task parsing and boot logs.

## 8. Upgraded Software Updater

**Release note.** “Supports updating more popular third-party software and
Microsoft Store apps.”

**Observed behaviour**

- `Update/SoftUpdater.ini` has 89 sections and lists third-party apps (Chrome,
  Firefox, VLC, WinRAR, 7-Zip, Notepad++, Zoom, Discord, …) with enable flags.
- `Update/WindowsAppsUpdater.ini` has 24 sections (a `[Main]` gate plus 23
  app-category lists) and package identifiers for Microsoft Store apps.
- `AppsChecker.log`: 136 installed Store packages, 16 matched in the database;
  package IDs such as `Clipchamp.Clipchamp_...`,
  `Microsoft.WindowsCalculator_...`, `NVIDIACorp.NVIDIAControlPanel_...`;
  runtime about 66 s.
- `AppsUpdater.log`: downloads `.appx`, `.msix` and `.msixbundle` files to a
  temp directory and invokes `Add-AppxPackage`; one observed failure was
  `0x80073D02` (resources in use). This confirms a Store update flow, not a safe
  consent/rollback design.
- `Update/Update.ini` has `[Version] Main=20.0.1.256`, a `[FreeServer]` URL,
  `[FreeUpdate]` MD5/size/info and silent patch parameters.
- `AutoUpdate.log` checks `https://update.iobit.com/infofiles/asc20/update.upt`
  and mentions a 720-minute interval.
- `Update/Toolbox.ini` has 41 tool entries (43 sections including catalogue
  metadata) with `RunFile`, `MD5`, `SIZE`, `InstallCheck`, OS/language/country
  gates.

**Rebuild**

- `asc-updater` parses `Update.ini`, `Toolbox.ini`, `SoftUpdater.ini`,
  `appver-ac.ini` and `LastCheck.ini` (Delphi `TDateTime`) with the UTF-16LE INI
  reader.
- Version comparison is component-wise; update checks never trust filenames.
- Downloads stream to `<name>.part`, honour resume ranges, enforce a size cap,
  verify MD5 against the manifest and promote atomically. Networking is opt-in;
  tests use a fixture `Fetcher`, and plain HTTP support is an explicit feature.
- `install_command()` only builds argv; nothing is executed automatically.
  Observed `/verysilent` parameters are treated as metadata, not consent.
- `asc-scan::SoftwareUpdater` and `DriverUpdater` are inventory adapters:
  they read `installed-apps.json`/`drivers.json` (or equivalents) and compare
  versions. They do not query live Store/vendor services or deploy packages.
- Store update replacement/rollback and `Add-AppxPackage` are not implemented.

**Status.** Partial. Metadata, versioning, download verification, staging,
catalog tests and inventory adapters work; live Store/installer deployment does
not.

## 9. Improved Surfing Protection

**Release note.** “Blocks more annoying ads and malicious sites for safer,
clutter-free web browsing.”

**Observed behaviour**

- `Surfing Protection/Adblock/db/easylist.txt` is 2,592,105 bytes;
  `ch_easylist.txt` 753,470 bytes; `exceptionrules.txt` 371,305 bytes;
  `WhiteList.txt` 578 bytes; settings/prefs in `settings.ini` and
  `prefs.json`.
- `NativeMsg.json` declares `com.ascplugin.protect` with
  `SPNativeMessage.exe` and Chrome origins; `NativeMsg_Edge.json` is the Edge
  variant; Firefox uses `FF_SPNativeMessage.exe` and
  `ascsurfingprotectionnew@iobit.com`.
- `Database/ASCPhishList.db` is 2,180,110 bytes;
  `ASCSpecialUrl.db`/`SPSpecialUrl.db` are 87,939 bytes each.
- `BrowerProtect/` contains injected scripts, a local error page and images.
- `BrowserCleaner.log` records `AntiPopDisabled`; no block events were captured.

**Rebuild**

- `asc-surfing::AdblockEngine` parses an EasyList/Adblock Plus subset: domain
  anchors, path substrings, exception rules, third-party flags, whitelist and
  cosmetic filters, with bounded rule counts and statistics.
- `UrlClassifier` combines adblock, domain constraints and phish/special-URL
  data; the observed phish lists are UTF-8 CSV XOR-obfuscated with `0x27`, and
  the parser handles both that and SQLite variants.
- Native messaging uses 4-byte little-endian length + UTF-8 JSON, validates
  browser origins/extensions and serves decisions over any `Read`/`Write` pair.
- Manifests can be generated/validated for Chromium and Firefox. Browser
  extensions and injected scripts from `reference/` are **not** redistributed;
  deploying a browser extension is an external step.
- No HTTPS interception, proxy or traffic modification.

**Status.** Implemented component. 35 Surfing tests plus e2e classifier/native
messaging tests pass. Browser-extension packaging is outside this repository.

## 10. Strengthened Privacy Sweep

**Release note.** “Removes more privacy traces to protect your privacy better.”

**Observed behaviour**

- `ASC.log`: `wmPrivacySweep` scanned 10,649 problems / 1,322,639,777 bytes in
  21,812 ms; fixed in 21,672 ms.
- `BrowserCleaner.log` identifies Chrome (`2_GC - Internet Cache`) and Edge
  (`16_Edge - Internet Cache`) scans with working-set accounting.
- `PrivacyShield.log` builds a company list for browser/profile attribution;
  `Prishield.ini` is written under
  `C:\ProgramData\IObit\Advanced SystemCare`.
- Contract targets include Chrome/Edge/Brave/Firefox/Opera/Vivaldi profiles
  (History, Cookies, Login Data, Web Data, Sessions, Cache, Code Cache,
  GPUCache, Local Storage, IndexedDB), recent docs, Run MRU, typed URLs,
  clipboard, DNS cache, jump lists and thumbnail/font caches.

**Rebuild**

- `asc-privacy` detects Chromium-family and Firefox profiles from
  `%LOCALAPPDATA%`/`%APPDATA%` and Linux equivalents; duplicate roots are
  de-duplicated and system/guest profiles skipped.
- `PrivacyScanner` creates trace items for cache/code cache/GPU cache, history,
  downloads, cookies, sessions, site data, recent documents, Run MRU, typed
  URLs, jump lists, thumbnails, clipboard/DNS report entries and passwords when
  explicitly enabled.
- SQLite databases are copied/snapshotted and cleaned with targeted `DELETE`
  statements; bookmarks are preserved unless explicitly selected. Passwords are
  reported but refused for cleaning without a separate policy.
- `PrivacyCleaner` honours `--dry-run`, selection, ignore lists and backup;
  secure deletion is an optional overwrite pass (off by default).
- Real profiles outside a simulated root are marked report-only; simulated
  Windows/Linux roots can be cleaned in tests. No packet capture or browser
  credential decryption.

**Status.** Implemented. 52 privacy tests cover profiles, traces, SQLite
cleanup, secure delete, policy gates and report-only behaviour.

## 11. Improved Safe Folder

**Release note.** “Effortlessly locks down your sensitive or private files
against unauthorized access.”

**Observed behaviour**

- `ASCSafeFolderShlExt.dll` is installed; strings identify
  `ASCSafeFolderShlExt`, `Safe Folder` and the metadata path
  `\IObit\Advanced SystemCare\Safe Folder\file.db`.
- No Safe Folder log, database sample or password/encryption details were found
  in the analysis corpus. The shell extension implies Explorer integration.
- The container format and cryptography are unknown.

**Rebuild plan (not implemented)**

- A new, clearly labelled vault rather than a format clone:
  - metadata in an application-owned SQLite/JSON file;
  - per-file authenticated encryption with a password-derived key
    (Argon2id/scrypt), random nonces and a recovery key;
  - atomic writes/journaling for move/restore;
  - Windows Explorer context menu behind a feature flag;
  - Linux simulation under `ASC_ROOT`;
  - explicit confirmation and backup before moving files.
- Do not open IObit’s `file.db`; do not claim format compatibility.
- Threat model: protection at rest against another local user/offline access,
  not against malware running as the same user while unlocked.

**Status.** Pending/Unknown. No vault code or crypto dependency exists in the
workspace yet. This is the largest unimplemented History.txt feature.

## 12. Redesigned UI

**Release note.** “Delivers intuitive interactions and modern aesthetics for a
seamless experience.”

**Observed behaviour**

- `skin/classic.dll` 9,882,721 bytes, `skin/readable.dll` 8,100,063 bytes,
  `skin/public.dll` 76,185 bytes; Qt resource containers, not VCL DFMs.
- `ASC.log` records DPI detection (`LOGPIXELSY: 96`, `GetSystemDPI: 120`),
  1536×864 screen, startup animation, delayed tab loading, jump-list creation
  and scan/fix animation state.
- `Display.log` posts health refresh messages to `ASCTray`, `Monitor` and
  `ASC`; the dashboard health ring is shared state.
- `English.lng` has 4,012 lines with `[ASC_Form_ASC]`, `[ASC_frmMenu]`,
  `[ASC_Form_Setting]`, `[M_*]` captions and `[ProtectSetting_frmProtect]`.

**Rebuild**

- `asc-gui` uses eframe/egui with original drawn assets. Pages: Dashboard,
  Speed Up, Action Center, Scan, Results, Fix, Protect, Toolbox, Settings,
  About, Register, Rescue Center. Quick Settings is an overlay (Ctrl+Q).
- Dashboard shows health, big Scan action and module tiles; Results has Clean/
  Optimize/Security tabs; Fix shows per-item status; Settings edits language,
  notifications and protection toggles.
- Headless mode runs a scripted 23-step flow used by tests and CI; no display
  server is required for the state machine.
- UI actions call the shared backend/scan pipeline; it does not mutate files
  directly.
- Accessibility and high-DPI scaling are functional goals, but the VCL tree,
  fonts, animations and skin assets are not reproduced.

**Status.** Implemented functionally. 44 GUI tests cover pages, selections,
fix progress, settings, register/rescue and toolbox actions. Pixel parity is
explicitly out of scope.

## 13. 37 localized languages

**Release note.** “Supports 37 localized languages worldwide.”

**Observed behaviour**

- `Language/` contains 37 `.lng` files, including English, Arabic, Bulgarian,
  Chinese (Simplified/Traditional), Croatian, Czech, Danish, Dutch, Finnish,
  Flemish, French, Georgian, German, Greek, Hebrew, Hungarian, Indonesian,
  Italian, Japanese, Korean, Malay, Norwegian, Polish, Portuguese (BR/PT),
  Romanian, Russian, Serbian (Cyrillic/Latin), Slovak, Slovenian, Spanish,
  Swedish, Turkish, Ukrainian and Vietnamese.
- `Toolbox_Language/` also has 37 files.
- `English.lng` is UTF-16LE, 4,012 lines, with sections and keys such as
  `[ASC_Form_ASC]`, `Button_Select_Malware.Caption=Spyware Removal`,
  `Button_Select_RegFix.Caption=Registry Clean` and
  `Button_Select_JunkFile.Caption=Junk File Clean`.
- `Lang.dat` is 15 bytes; selected language is stored in `Main.ini`
  (`[Main] Language=...`).

**Rebuild**

- `asc-core::l10n::Localizer` loads `Language/<Name>.lng` plus `English.lng`,
  indexes section-qualified and plain keys, falls back to English, then returns
  the key itself. `available_languages()` lists `.lng` files.
- The generated `resources/Language/English.lng` contains original UI strings
  for the rebuild; `ASC_INSTALL_DIR` can point at a user-owned licensed language
  pack.
- IObit `.lng` assets are not redistributed. Without a licensed pack the UI is
  English.
- RTL layout, CJK font fallback and pseudo-localization tests are future work.

**Status.** Partial. The 37-language loader is implemented; a 37-language
translation bundle and RTL/CJK UI verification are not delivered.

## Supporting observed behaviour

| Behaviour | Observed evidence | Rebuild state |
|---|---|---|
| AutoCare / auto-sweep | `AutoCare.log` (`/autorun`, `/AdvanceScan`, health timers), `AutoSweep.log` (`/SvcAutoClean`, 3/150/500 MB), `ASCService.log` timers | Service jobs implemented; AutoSweep can fix under policy, AutoCare scan-only |
| Health level | `Display.log` `By_Service`/`By_ASC`, `PostMessage A13`; `HealthLevel.ini` | `asc-monitor` reader/writer; service health job |
| Boot/startup telemetry | `startupInfo.log` weekly (`ADays=7`), `smBootTime.log` | Local snapshot/parse only; no telemetry submission |
| Licence state | `License.log` (`LAT EXP`, `SET Reg Sta`), `Edition` model | Local edition state; no activation bypass or cloud licence service |
| Update check | `AutoUpdate.log` 720-minute cadence, `update.iobit.com` URL | Local manifest/fixture; live networking opt-in |
| Product promotion | `Pub/*` download lists in `Update.ini`, `Toolbox.ini` offers | Not reproduced; no promotional downloads |
| Store/security inventories | `AppsChecker.log`, `SecurityHoleScanNew.log` | Read-only inventory/probe; no automatic deployment |

## What “parity” means here

1. **Metadata parity** — same INI keys, paths, module IDs and file layout.
2. **Flow parity** — scan → select → fix → backup → report behaves the same.
3. **Result parity** — the same findings/counts on the same machine.
4. **Visual parity** — pixel/layout identity.

AegisCare targets levels 1 and 2 across the workspace, and level 3 only for
deterministic, documented rules (file existence, sizes, version comparisons).
It does not claim level 3 for proprietary malware/registry rules or level 4 at
all. See [PARITY.md](PARITY.md#unknowns) for the evidence limits.
