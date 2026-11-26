# Changelog

All notable changes to **AegisCare** are documented in this file.

## [1.0.0] - 2026-11-26

### Added
- **Unified Application Core (`asc-app`)**: Single 22-module composition root shared across GUI, CLI, Service, and integration tests, with `SafetyPolicy` path exclusions and unified `RescueManager` restoring file bundles, quarantine vaults, `.reg`, startup `.json`, and `hosts.bak`.
- **Full System Process Smart Manager (`asc-process`)**: 7-class smart classifier (`CriticalSystem`, `ServerDaemon`, `UserApplication`, `BackgroundIdle`, `ResourceAnomaly`, `ZombieOrOrphan`, `Suspicious`), parent-child process tree, Linux `/proc` + socket-inode port mapping, hard-protected OS/server denylists, safe stop/kill/suspend/resume/priority actions, Turbo candidates, and runaway-CPU/OOM watchdog policy.
- **Encrypted Safe Folder & Quarantine Vault (`asc-vault`)**: Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD + PBKDF2-HMAC-SHA256 (100k iterations, verified against RFC 8439 vectors, zeroized secrets).
- **Modern Prism-Inspired Looking-Glass GUI (`asc-gui`)**:
  - Smooth runtime **Dark**, **Light**, and **System** themes (`~220ms` crossfade).
  - Floating rounded sidebar with live count badges, embedded `SYSTEM LOAD` sparkline widget, single-row `48px` toolbar, bottom status bar, and `Ctrl+K` Command Palette.
  - 12 modular pages: Dashboard (Health Ring + 4-column Quick-Care Bento Grid + compact Prism Table toggle), Scan, Results, Clean (with interactive Custom Clean large/duplicate finder), Process Manager, System Monitor (live spline charts + per-core grid), Speed Up, Protect, Updates, Rescue Center, Settings, and About.
- **Cross-Platform Tray (`asc-tray`)**: Expanded menu with `Clean RAM`, `Process Manager`, `Turbo Mode`, `Smart Scan`, and stale-PID lock recovery across Windows, Linux, and macOS.
- **Expanded Cleaners, Optimizers, Monitor, Updaters & Security**:
  - 21 `JunkCategory` variants and 38 bundled rules covering developer caches (`cargo`, `npm`, `pip`, `gradle`, `go`, Xcode), package caches, shader caches, `journald` vacuum, Docker/Podman analysis, inode pressure checks, macOS `tmutil`, and Windows DISM/WER.
  - Cross-platform/server-safe RAM cleanup, real mounted volume enumeration, strict SSD TRIM-only / HDD defrag, `smartctl`/`nvme` SMART JSON parsers, Linux `sysctl` TCP/BBR tuning with rollback, DNS latency benchmark, and reversible `TurboProfile`.
  - Native OS/App/Library/Driver update providers (`winget`, `choco`, `scoop`, `apt`, `dnf`, `pacman`, `zypper`, `flatpak`, `snap`, `brew`, `mas`, `softwareupdate`, `pip`, `npm`, `cargo`, `rustup`, `go`, `pnputil`, `fwupdmgr`, `dkms`) with SHA-256 + HMAC-SHA256 manifest verification.
  - Native Linux/macOS security posture checks, EICAR/IOC SHA-256 & persistence audits, macOS/Flatpak/Snap browser discovery, running-browser PID lock detection, and 12-rule `BrowserExtensionScanner`.
  - SQLite v2 WAL schema (`audit_log`, `quarantine_records`, `policy_runs`, extended `monitor_samples`).
