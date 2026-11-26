# AegisCare build contracts

This file is the coordination contract for parallel implementation. Do not
change public signatures in `asc-core` without updating this file.

## Workspace layout

| Crate | Owner scope | Responsibility |
|---|---|---|
| `asc-core` | lead | model, paths, INI, l10n, logging, edition, IPC framing |
| `asc-db` | swarm 1 | SQLite store + bundled seed data + `.dbd` container reader |
| `asc-clean` | swarm 1 | junk-file scanner/cleaner, recycle bin, backup/restore manifests |
| `asc-registry` | swarm 2 | registry access abstraction, registry scan/fix/defrag, `.reg` backup |
| `asc-privacy` | swarm 2 | browser traces, cookies/history/session sweep, secure deletion |
| `asc-startup` | swarm 3 | Run keys, Startup folders, services, scheduled tasks, enable/disable |
| `asc-optimize` | swarm 3 | RAM clean, internet boost, disk defrag/check, system optimization |
| `asc-scan` | swarm 4 | `ScanEngine`, module registry, malware/software-health/vulnerability modules |
| `asc-monitor` | swarm 4 | CPU/RAM/disk/network metrics + health level |
| `asc-service` | swarm 5 | Windows service host, scheduler, named-pipe IPC server |
| `asc-tray` | swarm 5 | tray icon/menu/notifications (Windows) + headless mock |
| `asc-updater` | swarm 6 | `Update/*.ini` parser, version compare, download + MD5 verify |
| `asc-surfing` | swarm 6 | adblock list parser/matcher, native-messaging host, phish DB |
| `asc-gui` | swarm 7 | eframe/egui UI: Dashboard, Scan, Clean, Optimize, Protect, Toolbox, Settings |
| `asc-cli` | swarm 8 | `asc` binary with subcommands mirroring the shipped EXEs |
| `xtask` | swarm 8 | resource staging, packaging, parity report |

## Core types (stable)

```rust
ModuleId::{JunkFilesClean, RegistryFix, RegistryDefrag, MalwareRemoval,
           PrivacySweep, ShortcutFix, SoftwareHealth, InternetBoost,
           SystemOptimization, DiskDefrag, DiskCheck, HardwareHealth,
           VulnerabilityFix, SystemSecurity, InternetSecurity, Reinforce,
           StartupOptimize, DriverUpdater, SoftwareUpdater, RamClean,
           BrowserClean, PluginClean}
```

- `ModuleId::key()` → original `wm...` identifier.
- `ScanContext` carries `AppPaths`, `AppConfig`, `Edition`, `dry_run`, `deep`,
  `drives`, `modules`, optional progress callback.
- `ScanModule` trait: `id()`, `scan(&ScanContext) -> Result<ScanResult>`,
  optional `fix(&[ProblemItem], &FixContext) -> Result<FixResult>`.
- `ProblemItem` fields: `id`, `module`, `title`, `description`, `path`, `size`,
  `risk`, `fixable`, `action`, `metadata`.
- `FixAction` variants drive `asc-clean`: `DeleteFile`, `DeleteDirectory`,
  `EmptyRecycleBin`, `DeleteRegistryKey`, `DeleteRegistryValue`,
  `SetRegistryValue`, `DisableStartupItem`, `EnableStartupItem`,
  `StopService`, `DisableService`, `RepairShortcut`, `RunCommand`, `Custom`,
  `Noop`.
- `FixContext` has `backup`, `backup_dir`, `dry_run`, `selected`.
- `ScanResult::push` assigns stable ids; `finish` computes totals.

## Crate APIs

### asc-db
```rust
pub struct Db { /* pool/connection */ }
impl Db {
    pub fn open(paths: &AppPaths) -> Result<Db>;
    pub fn open_memory() -> Result<Db>;
    pub fn migrate(&self) -> Result<()>;
    pub fn seed_from_resources(&self, paths: &AppPaths) -> Result<SeedReport>;
    pub fn is_ignored(&self, id: &str) -> Result<bool>;
    pub fn ignore(&self, id: &str) -> Result<()>;
    pub fn record_scan(&self, summary: &ScanSummary) -> Result<i64>;
    pub fn record_fix(&self, result: &FixResult) -> Result<()>;
    pub fn history(&self, limit: usize) -> Result<Vec<HistoryEntry>>;
    pub fn lookup_whitelist(&self, kind: WhitelistKind, key: &str) -> Result<bool>;
}
```
Bundled text databases are in `reference/asc/Database/`:
`startupWhite.db`, `startupBlack.db`, `startupService.db`, `startupSignature.db`,
`startupBlack.db`, `defaultProgramTzm.db`, `HomepageWhite.dbd`,
`HomepageWhiteExe.dbd`, `ignore.dbd`, `InBoxDriverFeature/*.ini`.
Use `rusqlite` with `bundled`. Never modify `reference/`.

`.dbd` files start with a fixed 16-byte prefix `0008dc3345ab51295f6c147912d70f4b`
then high-entropy data (proprietary encrypted/compressed container). Implement
`DbdFile::inspect` that verifies the prefix, reports length, and optionally
passes payload through zlib when the `SysSpeed.dbd` header (`78 9c`) is seen.
Do not pretend to decrypt unknown payloads; return `DbdPayload::Opaque`.

### asc-clean
```rust
pub struct JunkScanner;
impl JunkScanner { pub fn new(paths: AppPaths, cfg: AppConfig) -> Self; }
impl ScanModule for JunkScanner { ... } // ModuleId::JunkFilesClean
pub struct Cleaner;
impl Cleaner {
   pub fn clean(items: &[ProblemItem], ctx: &FixContext) -> Result<FixResult>;
   pub fn restore(backup_dir: &Path, backup_id: &str) -> Result<RestoreReport>;
   pub fn list_backups(backup_dir: &Path) -> Result<Vec<BackupManifest>>;
}
```
Junk categories observed in `ASC.log` and strings: Windows temp, user temp,
browser caches, Windows Update cache, thumbnails, crash dumps, log files,
recycle bin, Microsoft Store cache, delivery optimization, prefetch, font cache,
recent documents, memory dumps, old installers, `%LOCALAPPDATA%\Temp`,
`C:\Windows\SoftwareDistribution\Download`, `C:\$Recycle.Bin`.
Respect `ignore` lists and never delete inside the installation directory.

### asc-registry
```rust
pub trait RegistryBackend { ... }
pub struct RegistryScanner;
impl ScanModule for RegistryScanner { ... } // RegistryFix
pub struct RegistryDefrag;
impl ScanModule for RegistryDefrag { ... } // RegistryDefrag
```
On Windows use `windows` crate `Win32_System_Registry`; on non-Windows use an
in-memory/file-backed simulation so tests run. Findings: invalid file
associations, missing shared DLLs, invalid startup entries, invalid paths,
obsolete software keys, invalid installer references, COM/ActiveX CLSID
orphans, MUI cache, app paths, help files. `fix` writes a `.reg` backup first.

### asc-privacy
```rust
pub struct PrivacyScanner;
impl ScanModule for PrivacyScanner { ... } // PrivacySweep
pub struct BrowserTrace { ... }
```
Targets: Chrome/Edge/Brave/Firefox/Opera/Vivaldi profiles (History, Cookies,
Login Data, Web Data, Sessions, Cache, Code Cache, GPUCache, Local Storage,
IndexedDB), Windows recent docs, Run MRU, typed URLs, clipboard, DNS cache,
jump lists, thumbnail cache, font cache. Detect profile paths from
`%LOCALAPPDATA%`/`%APPDATA%`. Never touch bookmarks or passwords by default.

### asc-startup
```rust
pub struct StartupScanner;
impl ScanModule for StartupScanner { ... } // StartupOptimize
pub struct StartupItem { pub name, pub command, pub location, pub enabled, pub publisher, pub impact }
```
Sources: `HKCU/HKLM ...\Run`, `RunOnce`, `RunServices`, Startup folders,
`Winlogon\Userinit/Shell`, scheduled tasks (`schtasks`), auto services,
`StartupApproved`. Use `startupWhite/Black/Service/Signature` from `asc-db`
for recommendations.

### asc-optimize
```rust
pub struct RamCleaner;      // ModuleId::RamClean
pub struct InternetBoost;   // ModuleId::InternetBoost
pub struct DiskDefrag;      // ModuleId::DiskDefrag
pub struct DiskCheck;       // ModuleId::DiskCheck
pub struct SystemOptimizer; // ModuleId::SystemOptimization
```
RAM clean reports working-set/standby trimming; on non-Windows report simulated
metrics. Internet boost applies TCP autotuning/MTU suggestions with a backup of
old values. Disk defrag uses `defrag`/`Optimize-Volume` on Windows; Linux build
only reports fragmentation estimates. All fixes are dry-run safe.

### asc-scan
```rust
pub struct ScanEngine { ... }
impl ScanEngine {
    pub fn new(ctx: ScanContext) -> Self;
    pub fn register(&mut self, module: Box<dyn ScanModule>);
    pub fn default_modules(ctx: &ScanContext) -> Vec<Box<dyn ScanModule>>;
    pub fn scan_all(&mut self) -> ScanSummary;
    pub fn fix(&mut self, items: &[ProblemItem], ctx: &FixContext) -> Vec<FixResult>;
}
pub struct MalwareScanner;      // MalwareRemoval
pub struct SoftwareHealth;      // SoftwareHealth
pub struct VulnerabilityScanner; // VulnerabilityFix
pub struct SystemSecurity;      // SystemSecurity
pub struct InternetSecurity;    // InternetSecurity
pub struct Reinforce;           // Reinforce
```
Malware: signature/heuristic scan of startup locations, browser extensions,
hosts file, HOSTS/DNS, known malware paths, suspicious scheduled tasks,
unsigned services. Software health: outdated apps from `Update/SoftUpdater.ini`
and `appver-ac.ini`. Vulnerability: missing Windows updates via COM/WUA on
Windows, otherwise `ScanData` simulation. Security modules: Defender status,
firewall, UAC, SMBv1, RDP, autorun, DNS hijack.

### asc-monitor
```rust
pub struct Monitor { ... }
impl Monitor {
    pub fn sample(&mut self) -> MonitorSample; // cpu, mem, disk, net, temp
    pub fn health_level(&self, sample: &MonitorSample) -> u8; // 0..100
    pub fn history(&self, limit: usize) -> Vec<MonitorSample>;
}
```
HealthLevel.ini path is `%USERPROFILE%\AppData\LocalLow\IObit\Advanced SystemCare\HealthLevel.ini`.

### asc-service
```rust
pub struct ServiceConfig { pub name, pub display_name, pub auto_clean: bool }
pub fn run_service(cfg: ServiceConfig) -> Result<()>;
pub struct Scheduler; // AutoCare, AutoSweep, AutoRamClean, startupInfo weekly
pub struct IpcServer; // named pipe; Unix socket on non-Windows
```
Windows service uses `windows-service`; non-Windows `run_service` runs the
scheduler loop in the foreground. Add `--install`, `--uninstall`, `--console`.

### asc-tray
```rust
pub fn run_tray(options: TrayOptions) -> Result<()>;
```
Windows: `tray-icon` + `Shell_NotifyIcon` fallback, menu items Scan, Clean,
Optimize, Toolbox, Settings, Exit. Non-Windows: headless event loop with the
same menu actions printed, so CLI tests can exercise it.

### asc-updater
```rust
pub struct UpdateManifest { pub version, pub url, pub md5, pub size, pub info }
pub fn read_update_manifest(paths: &AppPaths) -> Result<UpdateManifest>;
pub fn check_for_update(paths: &AppPaths, current: &str) -> Result<UpdateCheck>;
pub fn compare_versions(a: &str, b: &str) -> Ordering;
```
Parse `Update/Update.ini` sections `[Version] Main`, `[FreeServer]`,
`[FreeUpdate] DisplayName/AppName/MD5/Size/Info`, `[FreeUpdatePmt]`. Download
to `Update/` with resume, verify MD5, never auto-execute.

### asc-surfing
```rust
pub struct AdblockEngine; // parse EasyList subset in reference/.../Adblock/db
impl AdblockEngine { pub fn load(dir: &Path) -> Result<Self>; pub fn should_block(&self, url: &str, host: &str) -> bool; }
pub fn run_native_messaging_host(reader: impl Read, writer: impl Write) -> Result<()>;
```
Native messaging framing: 4-byte little-endian length + UTF-8 JSON. Handle
`NativeMsg.json`/`NativeMsg_Edge.json` manifests. Phish list: `ASCPhishList.db`,
`ASCSpecialUrl.db`, `SPSpecialUrl.db` (SQLite/opaque).

### asc-gui
```rust
pub fn run(options: GuiOptions) -> eframe::Result<()>;
```
Screens: Dashboard (health ring, big Scan button, module tiles), Scan progress,
Results (Clean/Optimize/Security tabs), Fix progress, Protect, Toolbox,
Settings, About, Register, Rescue Center. Assets from `skin/*.dll` are Qt
resource containers; fall back to drawn shapes/embedded PNGs. Use `asc-scan`.

### asc-cli
```
asc scan [--deep] [--modules ...] [--json]
asc clean [--dry-run] [--backup]
asc optimize [--ram|--internet|--disk]
asc registry scan|fix|defrag
asc privacy scan|clean
asc startup list|disable <name>
asc monitor [--json]
asc service install|uninstall|run|console
asc tray
asc update check|download
asc surfing test <url>
asc report
```
Mirror switches observed in `ASC.exe`: `/SvcAutoClean`, `/auto`, `/autorun`,
`/autoidle`, `/asc_care`, `/actioncenter`, `/asc_scan_threat_stats`.

## Non-negotiable rules

1. Original Rust only; do not copy decompiled proprietary source or assets.
2. `reference/asc` is read-only evidence. Never write there.
3. No destructive operation outside the user's temp/cache or a simulated root.
4. Every scan/fix must honour `dry_run`, `backup`, ignore lists and edition gates.
5. Add unit tests; `cargo test -p <crate>` must pass.
6. Keep public API additive; if a change is needed, update this file first.
