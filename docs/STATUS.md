# Status

> **AegisCare 1.0.0** — Open-source, zero-bloat system care suite for Windows, Linux, and macOS built in Rust.

Measured on **2026-11-26** (Linux x86_64, `cargo run -p xtask -- check` passing **696 / 696** tests across **62 test suites** and **20 workspace crates**).

## Snapshot

| Item | Value |
|---|---|
| Product version | `1.0.0` |
| Workspace crates | **20** (`18` product crates + `asc-e2e` + `xtask`) |
| Binaries | `aegis` (CLI), `asc-gui` (`aegis-gui`), `AegisService`, `AegisTray` |
| `ModuleId` variants | 22 (16 default + 6 specialized/opt-in) |
| Unified composition root | `crates/asc-app` (`AegisApp`, `SafetyPolicy`, `RescueManager`) |
| Tests passing | **696 / 696** (0 failed, 0 ignored) |
| `asc-gui` headless smoke | **15 / 15** steps across all 12 pages (Dark + Light modes) |
| Windows target checks | Cross-check clean on non-SQLite crates (`asc-privacy --no-default-features`, `asc-tray --features windows-tray`); SQLite-backed crates require MinGW C compiler |
| Windows / macOS runtime exercised | Pending CI / real-host smoke run (implemented & statically checked) |

## Crate Matrix

| Crate | Responsibility |
|---|---|
| `asc-core` | Core `ModuleId` / `ScanModule` traits, `AppPaths`, `AppConfig`, `ProductProfile`, `is_path_excluded`, IPC framing & `default_ipc_socket` |
| `asc-app` | Single 22-module composition root, `SafetyPolicy`, unified `RescueManager` (files, quarantine, `.reg`, startup `.json`, `hosts.bak`) |
| `asc-db` | SQLite WAL schema v2 (`scan_history`, `fix_history`, `audit_log`, `quarantine_records`, `policy_runs`, `monitor_samples`) |
| `asc-clean` | 21 `JunkCategory` variants, 38 rules (OS, dev, package, container, `journald`, inode checks), `DeleteGuard`, Custom Clean |
| `asc-process` | Full Process Smart Manager (7-class classifier, tree builder, Linux `/proc` + ports, denylists, safe control, watchdog) |
| `asc-vault` | Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD + PBKDF2-HMAC-SHA256 `SafeFolderVault` & `QuarantineVault` |
| `asc-optimize` | Cross-platform RAM clean, real volume/SMART/TRIM-only disk, `sysctl` BBR/DNS benchmark, reversible `TurboProfile` |
| `asc-monitor` | Per-core CPU, swap, load avg, thermals, per-disk/NIC telemetry, top-8 processes & alerts |
| `asc-updater` | Native OS/App/Library/Driver update providers (`winget`, `apt`, `dnf`, `brew`, `pip`, `npm`, `cargo`, `fwupdmgr`, `pnputil`) + SHA-256/HMAC-SHA256 |
| `asc-scan` | Concurrent/cancellable `ScanEngine`, cached `SystemProbe`, `malware_heuristics.json`, IOC/persistence & Linux/macOS posture |
| `asc-privacy` | Win/macOS/Linux/Flatpak/Snap browser discovery, PID lock check, SQLite trace cleanup, 12-rule `BrowserExtensionScanner` |
| `asc-startup` | Windows 64/32-bit `StartupApproved` & tasks/services, Linux `.desktop`/systemd/crontab, macOS LaunchAgents |
| `asc-registry` | Windows `advapi32` / simulated JSON registry scan, `.reg` backup & slack estimator |
| `asc-surfing` | Adblock matcher, phishing DB & native-messaging host |
| `asc-service` | Background scheduler & `SO_PEERCRED`-authenticated local IPC (`AegisService`) |
| `asc-tray` | Cross-platform tray icon & menu (`AegisTray`) |
| `asc-gui` | Prism-inspired Dark/Light/System `eframe`/`egui` shell (12 pages, `Ctrl+K` palette) |
| `asc-cli` | `aegis` CLI (`--json`, `--dry-run` default) |
| `asc-e2e` | Cross-crate & `production_wiring.rs` E2E tests |
| `xtask` | `stage-resources`, `check`, `package`, `doctor`, `parity`, `bench-scan` |

## Remaining Roadmap
1. **Live Windows & macOS runtime verification** via GitHub Actions runners (`windows-latest` / `macos-latest`) and real hardware.
2. **Phase 3 — MCP Server (`asc-mcp`) & CLI Expansion**: Expose `process`, `vault`, `updates`, and `mcp serve` (`stdio` + Streamable HTTP) for AI-agent system optimization.
3. **Phase 4 — Standalone B2B Server Agent (`aegis-agent`)**: Headless server daemon with Policy-as-Code, Prometheus `/metrics`, OpenTelemetry, and SIEM JSONL audit logs.
