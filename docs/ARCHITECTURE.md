# Architecture

This document describes the implemented architecture of AegisCare and the parts
that remain deliberate approximations. It follows the contracts in
[docs/CONTRACTS.md](CONTRACTS.md) and the observed installation in
[docs/ANALYSIS.md](ANALYSIS.md). The code in `crates/` is authoritative when the
two disagree.

> **Snapshot.** All 15 product crates contain implementations; the CLI, GUI,
> service, tray and `ASCService` binaries exist. The last verified
> `cargo test --workspace` run passed 566 tests. Parity is behavioural, not
> byte-for-byte; remaining gaps are listed in
> [PARITY.md](PARITY.md#known-gaps).

## 1. Design constraints

1. **Behavioural parity, not binary parity.** The reference is a Delphi/VCL
   application with packed `.dbd` databases, Qt resource skins and signed
   Windows binaries. AegisCare reimplements observable workflows with original
   Rust code. It does not copy decompiled source, resources or keys.
2. **One safety model everywhere.** GUI, CLI, service and tray use the same
   `ScanContext`/`FixContext` gates, the same dry-run semantics and the same
   backup policy.
3. **Testable without Windows.** Platform access is abstracted. Linux builds
   operate against a simulated root, a JSON registry and a simulated startup
   store, so destructive operations can be exercised in tests without touching
   the host.
4. **Fail closed.** Ambiguous paths, missing privileges, unavailable sensors
   and unknown `.dbd` payloads are reported rather than guessed.
5. **No silent installs, no remote execution and no network listener.** Updates
   may be downloaded and verified, but never executed. The service IPC endpoint
   is local only.

## 2. Process model

The shipped product is a family of executables around a Windows service. The
rebuild keeps the same logical roles and exposes real binaries:

| AegisCare binary/library | Original counterpart | Role | State |
|---|---|---|---|
| `asc-gui` | `ASC.exe` | Dashboard, Speed Up, Action Center, Scan, Results, Fix, Protect, Toolbox, Settings, About/Register/Rescue Center; Quick Settings overlay | Implemented; 23-step headless mode |
| `ASCService` (`asc-service`) | `ASCService.exe` | Scheduler, maintenance jobs, health history and IPC server | Implemented; Windows service and Linux foreground |
| `ASCTray` (`asc-tray`) | `ASCTray.exe` | Tray icon/menu, notifications, open UI, health refresh | Implemented; native Windows and headless |
| `asc` (`asc-cli`) | helper EXEs and main actions | Scriptable scan/clean/optimize/registry/privacy/startup/monitor/service/tray/update/surfing/report/doctor | Implemented |
| `asc-monitor` | `Monitor.exe`, `MonitorDisk.exe` | CPU/RAM/disk/network samples, health level, history | Implemented library |
| `asc-updater` | `AutoUpdate.exe`, `ASCDownload.exe`, `ASCUpgrade.exe` | Update manifests, version compare, resumable verified download, staging | Implemented; network opt-in |
| `xtask` | — | Resource staging, parity report, packaging, checks, benchmarks | Implemented |
| `asc-e2e` | — | Cross-crate integration tests and coverage matrix | Implemented tests |

Observed service details represented in the rebuild:

- Service name `AdvancedSystemCareService20`; config under the data directory;
  log `ASCService.log`; health history `ASCServiceLog/history.ini`.
- Jobs corresponding to `Timer_AutoSweepTimer`, `Timer_CheckUpdateTimer`,
  `Timer_IdleAutoCareTimer`, `Timer_DisplayTimer`, `Timer_MonitorDiskTimer`,
  `Timer_AppsChecker`, plus weekly `startupInfo`.
- Maintenance jobs are implemented in `asc-service::maintenance`: bounded
  AutoSweep, AutoCare scan, AutoRamClean, health sample, startupInfo snapshot.
- Health levels are written to
  `%USERPROFILE%\AppData\LocalLow\IObit\Advanced SystemCare\HealthLevel.ini`
  with `By_Service`/`By_ASC`/`By_Tray`, matching `Display.log`.
- The service is the single writer for scheduled health history; the GUI/tray
  read the level and broadcast via IPC.

The rebuild does not spawn `AutoCare.exe`, `AutoSweep.exe` or `AutoRamClean.exe`
as separate processes. The scheduler runs the equivalent jobs in-process. That
is a deliberate design choice, not a process-level identity claim.

```text
                 +----------------------+
                 |       asc-gui        |
                 |  dashboard / scan    |
                 +----------+-----------+
                            | IPC (local)
        +-------------------+-------------------+
        |                                       |
+-------v--------+                    +---------v---------+
|  ASCService    |                    |       asc         |
| scheduler +    |                    | scan/fix/tools    |
| IPC server     |                    | shared AppContext |
+---+--------+---+                    +---------+---------+
    |        |                                  |
    |        +--> scan/fix/clean pipeline <------+
    |                    |
    |                    +--> asc-db (history, ignore, seed data)
    |
    +--> asc-monitor --> HealthLevel.ini / history.ini
    +--> asc-updater --> Update/*.ini, staging
    +--> asc-tray (UI helper)
```

### IPC

`asc-core::ipc` provides the transport-neutral frame codec; `asc-service::ipc`
implements the local transports:

- Windows: named pipe `\\.\pipe\AdvancedSystemCare20` (via `winpipe` /
  `windows-service`).
- Non-Windows: Unix domain socket `asc-rs-ipc.sock` under the simulated temp
  directory.
- Wire format: 4-byte little-endian JSON length + UTF-8 `IpcMessage`;
  `PROTOCOL_VERSION = 1`.
- Commands mirror observed state changes: `ScanStart`, `ScanItems`, `ScanEnd`,
  `FixStart`, `FixProgress`, `FixEnd`, `DataState`, `HealthChanged`,
  `ShowMain`, `HideMain`, `AutoClean`, `Exit`, `Ping`/`Pong`.
- `FrameDecoder` handles partial reads and batches; service tests cover
  ping/pong, partial frames and exit.

The original uses Delphi message-only windows / window messages (`ASCIPCWindowClass`,
`PostMessage A13`). AegisCare does **not** reproduce that window protocol. The
rebuild guarantees the same logical commands and a local-only trust boundary;
cross-version IPC compatibility is out of scope.

## 3. Crate graph

```text
asc-core  (model, paths, config, INI, l10n, logging, IPC framing)
  |
  +-- asc-db        SQLite schema v1, seed data, .dbd inspection
  +-- asc-clean     junk/custom clean, recycle bin, backup manifests
  +-- asc-registry  registry backend, scan/fix/defrag, .reg backup
  +-- asc-privacy   browser/system traces, SQLite cleanup, secure delete
  +-- asc-startup   inventory, recommendations, reversible toggles
  +-- asc-optimize  RAM, internet, disk, system optimization
  +-- asc-monitor   metrics, health, service history
  +-- asc-surfing   adblock/URL/phish and native-messaging host
  +-- asc-updater   manifests, version compare, verified download/staging
  |
  +-- asc-scan      ScanEngine + security/health/shortcut/hardware/tool modules
  |     (generic engine; composition roots register the filesystem/registry/
  |      privacy/startup/optimize scanners)
  |
  +-- asc-service   scheduler, maintenance jobs, IPC host
  |     uses: asc-scan, asc-clean, asc-monitor, asc-optimize
  |
  +-- asc-tray      native/headless tray and IPC client
  +-- asc-gui       eframe/egui application (scan/clean/registry/startup/
  |                 optimize/privacy wiring)
  +-- asc-cli       `asc` composition root (all feature crates)
  +-- asc-e2e       integration tests (not shipped)
  +-- xtask         staging, parity, packaging, checks
```

Rules:

- `asc-core` does not depend on a feature crate or UI.
- `asc-db` is the only crate that opens SQLite directly.
- Feature crates expose `ScanModule`/fix helpers; they do not know about the
  GUI, tray or service.
- `asc-scan` owns orchestration and the security/health adapters.
- `asc-cli`, `asc-gui`, `asc-service` and `asc-tray` are composition roots.

### Module ownership (implemented)

| Module group | Crate/file |
|---|---|
| `JunkFilesClean`, Custom Clean, backup/restore | `asc-clean` (`scanner.rs`, `custom.rs`, `cleaner.rs`) |
| `RegistryFix`, `RegistryDefrag` | `asc-registry` (`scanner.rs`, `defrag.rs`) |
| `PrivacySweep` | `asc-privacy` (`scanner.rs`) |
| `ShortcutFix`, `HardwareHealth`, `DriverUpdater`, `SoftwareUpdater` | `asc-scan` (`shortcuts.rs`, `hardware.rs`, `driver_updater.rs`, `software_updater.rs`) |
| `StartupOptimize` | `asc-startup` (`scanner.rs`, `manager.rs`) |
| `InternetBoost`, `SystemOptimization`, `DiskDefrag`, `DiskCheck`, `RamClean` | `asc-optimize` (`internet.rs`, `system.rs`, `disk.rs`, `ram.rs`) |
| `MalwareRemoval`, `SoftwareHealth`, `VulnerabilityFix`, `SystemSecurity`, `InternetSecurity`, `Reinforce` | `asc-scan` (`malware.rs`, `software_health.rs`, `security.rs`) |
| `BrowserClean`, `PluginClean` | `asc-scan::Remapped` over `asc-privacy`’s discovery engine |

All 22 `ModuleId`s are registered by the CLI and GUI. `BrowserClean` and
`PluginClean` are adapters sharing privacy discovery; `DriverUpdater` and
`SoftwareUpdater` read portable inventories by default rather than live vendor
services. These are marked partial in [PARITY.md](PARITY.md).

## 4. Data flow

### 4.1 Scan: paths → context → results

1. **Resolve paths.** `AppPaths::discover()` selects the Windows profile layout
   or the Linux simulation root. `ASC_INSTALL_DIR` may point at the generated
   `resources/` tree; `ASC_ROOT` contains the simulated profile.
2. **Load configuration.** `AppConfig::load()` reads `Main.ini` and
   `Ignore.ini`; `Edition::detect()` reads `ASC_EDITION` or `License.ini`.
3. **Build a context.** `ScanContext::new()` fills drives, selected modules,
   `dry_run`, `deep` and a progress callback. `wants()` filters modules;
   `report()` emits `(module, current, total, message)`.
4. **Run modules.** `asc-scan::ScanEngine::scan_all()` iterates the registered
   modules, checks `ctx.wants(id)`, records a `ScanResult`, isolates errors in
   `ScanResult::error`, and accumulates a `ScanSummary`. **This is currently
   sequential**; the observed 16-slot asynchronous engine is not reproduced.
5. **Stable identity.** Each `ProblemItem` receives an ID derived from module,
   title and lower-cased path; ignore lists and backups key off that ID.
6. **Present and persist.** The CLI prints human or JSON output; the GUI feeds
   its state machine; `asc-db` stores history, ignores, whitelist and monitor
   samples. Logs use UTF-16LE with the observed timestamp format.

The observed `ASC.log` (2026-11-24) shows 16 module slots, overlapping starts
and out-of-order completion, with seven modules producing findings. The rebuild
registers all 16 default modules and produces the same categories, but runs
them in a deterministic sequence. Parallel scheduling is listed as a known
gap, not claimed parity.

### 4.2 Results → fix

1. **Select.** The caller supplies item IDs or accepts all. `FixContext` carries
   `dry_run`, `backup`, `backup_dir`, `selected`, config and edition.
2. **Gate.** Ignore lists, edition locks (`Edition::can_fix`), `fixable` and
   `FixAction::Noop` are evaluated before mutation. System security fixes that
   change settings require `ASC_ALLOW_SYSTEM_FIXES=1`.
3. **Preflight.** `asc-clean::DeleteGuard` canonicalises targets and rejects
   paths outside the allowed roots, inside the install/reference trees, or
   reached through symlinks/reparse points. Registry/backup operations use the
   same allowlist approach.
4. **Back up.** With backup enabled, `Cleaner` creates
   `<backup_dir>/<timestamp-id>/manifest.json` and mirrors files/directories
   under `mirror/`; registry export writes `.reg` files. If a backup fails, the
   item is skipped and the failure is recorded; the cleaner does not delete
   that item.
5. **Apply.** `FixAction` variants (`DeleteFile`, `DeleteDirectory`,
   `EmptyRecycleBin`, registry delete/set, startup disable/enable, service
   stop/disable, shortcut repair, command, custom, noop) are dispatched by the
   owning crate. Dry runs report sizes/actions without writes or process
   launches.
6. **Verify and record.** `FixResult` carries fixed/failed counts, bytes freed,
   backup ID, fixed IDs, errors and duration. History goes to `asc.db`; the log
   writer records module start/end and totals.

Backups are restorable with `Cleaner::restore()`; manifests are validated and
tampered paths are rejected. Registry backups have their own `.reg` restore
path, and startup changes store the previous enabled state.

### 4.3 Custom clean flow

`asc-clean::custom` provides two read-only scanners:

- `LargeFileScanner` — files at or above a configurable threshold (default
  100 MiB), with depth/file caps.
- `DuplicateScanner` — size buckets, content hashing, hardlink/symlink
  awareness, zero-length exclusion.

`plan()` combines them. `asc-cli clean --custom` shows the plan by default;
with `--yes` it applies `DuplicatePolicy` (keep first/oldest/newest/explicit
path) and deletes large files through the same dry-run/backup guards. GUI
toolbox entries expose the same concept, but the full dedicated screen is not
claimed as complete.

### 4.4 Service maintenance flow

`asc-service::scheduler` owns timing. `maintenance.rs` wires jobs to engines:

- AutoSweep: bounded `JunkScanner` + `Cleaner`, honouring the observed
  `AutoCleanTime=3`, `AutoCleanNum=150`, `AutoCleanSize=524288000` defaults.
- AutoCare: scan-only pipeline (no automatic fix without consent).
- AutoRamClean: `RamCleaner` with the safe-process list and simulated metrics
  where the platform cannot trim.
- Health: `Monitor` sample, `HealthLevel.ini`, `ASCServiceLog/history.ini`.
- StartupInfo: local-only weekly snapshot; no telemetry submission.
- Update check: manifest/version check; no silent installer execution.

The scheduler persists state atomically, catches up missed intervals once,
applies bounded jitter and isolates job panics/errors.

### 4.5 Update flow

1. Parse `Update/Update.ini` (`[Version] Main`, `[FreeServer]`,
   `[FreeUpdate]`) or `Toolbox.ini`/`SoftUpdater.ini`/`appver-ac.ini`.
2. Compare versions component-wise.
3. Download with resume, size cap, timeouts and a `.part` file. Networking is
   opt-in; tests use a `Fetcher` fixture.
4. Verify the declared MD5 (the observed manifest carries MD5; a SHA-256 field
   is a future extension) and promote the file atomically into the staging
   area.
5. Never execute an installer. `install_command()` only constructs argv for an
   explicit caller action.

### 4.6 Surfing Protection flow

`asc-surfing` loads original/EasyList-derived rules, matches host/URL patterns,
classifies phish/special URLs and serves decisions over native messaging
(4-byte little-endian length + UTF-8 JSON). Browser extensions are not bundled;
the native host and classifier are testable over any `Read`/`Write` pair.

### 4.7 Monitor and health

`Monitor::sample()` refreshes sysinfo CPU/memory/disks/networks/components,
computes per-second rates from deltas and reads optional disk-temperature
sensors whose labels look like disks. `health_score()` combines CPU, memory,
temperature and disk I/O; `HealthWriter` persists the observed INI shape and
`ServiceHistory` persists the `[date]` / `time=size` history. Per-process
network attribution is not implemented.

## 5. Platform abstraction

| Concern | Windows implementation | Non-Windows simulation |
|---|---|---|
| Paths | `%ProgramFiles(x86)%`, `%APPDATA%`, `%LocalLow%`, `%SystemRoot%`, drive letters | `ASC_ROOT` tree; `C:` maps to `/` |
| Registry | `advapi32` through `asc-registry::windows_reg` (WOW64 views) | `SimRegistry` JSON under `ASC_ROOT/registry.json` |
| Startup | Registry/Startup folders/services/Winlogon/schtasks (`winops`) | JSON startup store; same item schema |
| Services | `windows-service` SCM host, named pipe | Foreground scheduler + Unix socket |
| Tray | `tray-icon`/Win32 tray (`tray/src/win.rs`) | Headless event loop (`ASC_TRAY_SCRIPT`) |
| Elevation | Token/elevation check; UAC relaunch intended for privileged fixes | `geteuid()` hint; `ASC_FORCE_ELEVATED` |
| File identity | Reparse/junction checks, long paths | `canonicalize`, symlink checks, simulated roots |
| Disk/SMART | `GetDiskFreeSpaceExW`, `DeviceIoControl` paths where implemented | `sysinfo`/`statvfs`; unsupported reported |
| Network | Aggregate interface counters | `/proc/net`-style sysinfo; aggregate only |
| Hardware temps | sysinfo/components and optional sensors | `/sys/class/hwmon`/thermal where readable |
| UI | eframe/egui with original assets | Same, plus headless state machine |
| Shortcuts | `.lnk`/`.url` path parsing (no COM execution) | Same parser over simulated roots |

Rules:

- Platform code is `cfg`-gated behind small traits; scanners share logic.
- Simulation values are marked simulated; no synthetic temperature is presented
  as a real sensor.
- No kernel drivers. Filter drivers, boot-time defrag and real-time registry/
  file filtering from the reference are not installed; operations needing them
  are reported unsupported.
- Windows code is present for registry, startup, service, tray, paths and some
  optimization settings. Selected crates pass `cargo check
  --target x86_64-pc-windows-gnu`; a full native Windows runtime test is not in
  the verified matrix.

## 6. Storage formats

| Format | Location | Behaviour | State |
|---|---|---|---|
| INI | `Main.ini`, `Ignore.ini`, `AscService.ini`, `Update/*.ini`, `Config/*.ini` | UTF-16LE BOM/CRLF; parser accepts UTF-8/UTF-16BE/BOM-less UTF-16; writer defaults UTF-16LE | Implemented |
| Language | `Language/*.lng`, `Toolbox_Language/*.lng` | UTF-16LE INI; English fallback; key lookup | Implemented loader, English resources only |
| Logs | `ASC.log`, `ASCService.log`, per-tool logs | UTF-16LE BOM, CRLF, `YYYY-MM-DD HH:MM:SS.mmm  message`; one `.old.log` rotation | Implemented |
| SQLite | data dir `asc.db` | Schema v1: artifacts, scan/fix history, ignored IDs, whitelist, settings, backup manifests, monitor samples, startup cache; `PRAGMA user_version=1` | Implemented |
| Seed data | `reference/asc/Database/*.db` | Read-only SQLite/text/INI ingestion; copied into application-owned DB; never writes reference | Implemented |
| Opaque `.dbd` | `Database/*.dbd` | Fixed-prefix verification, zlib detection, plaintext sniffing, `DbdPayload::Opaque` | Implemented inspector; no decryption |
| Rules | `resources/rules/*.json`, `ASC_RULES_DIR` | Original junk/registry/privacy/startup/malware/toolbox packs; validated and bounded | Implemented |
| Scan cache | `ScanData/cache.dat`, `dev.dat`, `config.ini` | Treated as opaque; `config.ini` LastScan | Read where useful, no format clone |
| Backups | `Backup/<timestamp-id>/manifest.json` + `mirror/`; registry `.reg` | SHA-256 recorded, tamper checks, newest-first listing | Implemented |
| Safe Folder | `Safe Folder/file.db` | Proprietary; not opened | Unknown/pending |
| IPC | local socket/named pipe | 4-byte LE length + JSON, protocol v1 | Implemented |

### `.dbd` details and limits

The encrypted family starts with the 16-byte prefix
`00 08 DC 33 45 AB 51 29 5F 6C 14 79 12 D7 0F 4B` (`Def.dbd`, `Reg.dbd`,
`Opt.dbd`, `PriTemp.dbd`, `Cus.dbd`, …). After that the payload is
high-entropy. `asc-db::dbd` verifies the prefix, reports lengths, detects a
zlib stream (`SysSpeed.dbd` starts `78 9C`) and returns `DbdPayload::Opaque` for
unknown data. The extension is mixed: `HomepageWhite.dbd` and `ignore.dbd` are
plain-text lists. AegisCare never decrypts IObit databases and does not claim
their rule contents; its rule packs are original work with the same observable
categories.

### SQLite schema

`asc-db` owns the single writable connection. Schema v1 creates:

- `artifacts` — path/kind/SHA-256/size inventory;
- `scan_history` — timestamps, deep flag, totals, per-category counts,
  serialized results;
- `fix_history` — module, fixed/failed, bytes, backup ID, duration, items,
  errors;
- `ignored_ids`, `whitelist`, `settings`;
- `backup_manifest` — ID, kind, root, counts, manifest JSON;
- `monitor_samples` — CPU/memory/disk/network/health payloads;
- `startup_cache` — MD5/name/publisher/recommendation/rate payloads.

Indexes cover history timestamps, whitelist kind/key and startup MD5/name.
Migrations are versioned; `reference/` seeds are read-only.

## 7. Security and safety model

**Mutation boundaries**

- Destructive actions are limited to junk roots, selected application data,
  the simulation root, the recycle bin and explicitly selected registry keys.
- `DeleteGuard` refuses the installation directory, `reference/`, system
  backup areas, paths outside the configured roots and symlink/reparse escapes.
  Custom clean applies the same guard to duplicate/large plans.
- Registry deletes require allowlisted roots; startup changes store the previous
  state; security-setting fixes require explicit consent.
- Hard links and symlinks are treated as aliases; de-duplication avoids
  double-counting and never follows a link out of a root.

**Dry run and backups**

- `--dry-run` always wins over `--yes`; a scan never mutates. Fixes default to
  dry-run unless `--yes` is passed.
- `backup_before_fix` defaults to true. The cleaner writes a manifest and
  mirror before deletion; an item whose backup fails is skipped. Restore
  validates relative paths and rejects tampered manifests.
- Registry `.reg` exports and startup backups provide rollback. Permanent
  delete is explicit; the default recycle path is used otherwise.

**Privileges and service**

- Scanning runs as the current user; privileged fixes are intended to elevate
  via UAC. The service runs as SYSTEM only for scheduled maintenance.
- IPC is local-only (Unix socket/named pipe); no TCP listener. The service
  handles a bounded command set and stops on `Exit`.
- No kernel drivers are installed. Operations that require one are reported
  unsupported.

**Data protection**

- Privacy traces exclude bookmarks/passwords unless explicit opt-ins
  (`ASC_PRIVACY_BOOKMARKS`, sensitive category selection) are used. Live
  browser profiles are discovered but marked report-only outside a simulated
  root; `ASC_PRIVACY_REAL_BROWSERS=0` disables live discovery.
- Secure deletion is off by default and documented as unverifiable on SSDs/CoW
  filesystems.
- Logs avoid file contents and credentials; verbose mode is opt-in.
- Downloads enforce size caps and verify the manifest MD5. The built-in
  `HttpFetcher` is plain HTTP and deliberately rejects `https://`; callers that
  need TLS inject their own `Fetcher`. Installers are never executed
  automatically.
- Edition gates prevent premium fixes in Free mode; `ASC_EDITION` is a test
  switch, not an activation bypass.

## 8. Observability and failure handling

- Each component writes its own UTF-16LE log; `ASC_LOG_STDERR` mirrors lines.
- Module errors are isolated in `ScanResult.error`; a scan completes even when
  one module fails. Fix errors are recorded per item.
- The service writes scheduler state atomically, catches up one missed interval,
  applies bounded jitter and records history in the observed format.
- CLI supports human tables and `--json`; GUI supports a 23-step scripted
  headless state machine used by tests.
- `xtask doctor` reports paths, edition, language and module availability;
  `xtask parity` emits a module/crate report; `xtask bench` provides synthetic
  scans without proprietary data.

## 9. Remaining architecture gaps

1. **Scan concurrency.** `ScanEngine::scan_all` is sequential. The observed
   16-slot async engine requires a worker pool, deterministic result ordering,
   cancellation and progress fan-in.
2. **Per-process network attribution.** The monitor reports aggregate interface
   rates only; the reference strings indicate a per-process top list.
3. **Disk SMART depth.** Temperature/health is best-effort via sysinfo; ATA/NVMe
   SMART parsing and vendor-specific sensors are not implemented.
4. **Safe Folder.** No vault format, KDF or encryption implementation exists.
5. **Live Store/installer updates.** The updater and software-updater modules
   read inventories and metadata; they do not deploy packages.
6. **Full Windows runtime coverage.** `cfg(windows)` code exists, but SCM
   installation, native tray and elevated fixes are not in the Linux test matrix.
7. **Proprietary parity.** `.dbd` rules, exact malware signatures, health score
   constants, VCL/Qt pixels and code signing are not reproducible from the
   available evidence.

See [PARITY.md](PARITY.md) for per-module evidence and explicit unknowns, and
[FEATURES.md](FEATURES.md) for the feature-level rebuild approach.
