# Architecture & Crates

AegisCare is organized as a **20-crate Rust workspace** with strict module boundaries and a single composition root (`asc-app`).

---

## Workspace Crates

| Crate | Responsibility |
|---|---|
| `asc-core` | Core `ModuleId` (22 variants), `ScanModule` traits, `AppPaths`, `AppConfig`, `ProductProfile`, `is_path_excluded`, IPC codec |
| `asc-app` | Single 22-module composition root (`AegisApp`), `SafetyPolicy`, unified `RescueManager` |
| `asc-db` | SQLite WAL schema v2 (`scan_history`, `fix_history`, `audit_log`, `quarantine_records`, `policy_runs`, `monitor_samples`) |
| `asc-clean` | 21 `JunkCategory` variants, 38 rules, `DeleteGuard`, `LargeFileScanner`, two-stage SHA-256 `DuplicateScanner` |
| `asc-process` | 7-class smart process manager, parent/child tree builder, `/proc` & socket port inspection, denylists, watchdog |
| `asc-vault` | Pure-Rust ChaCha20-Poly1305 AEAD + PBKDF2-HMAC-SHA256 `SafeFolderVault` & `QuarantineVault` |
| `asc-optimize` | RAM clean, real volume/SMART/TRIM-only disk tools, `sysctl` BBR, DNS benchmark, reversible `TurboProfile` |
| `asc-scan` | Concurrent & cancellable `ScanEngine`, cached `SystemProbe`, `malware_heuristics.json`, IOC/persistence & OS posture |
| `asc-monitor` | Per-core CPU, swap, load avg, thermals, per-disk/NIC telemetry, Top-8 processes & threshold alerts |
| `asc-updater` | Native OS/App/Library/Driver update providers + SHA-256 & HMAC-SHA256 manifest verification |
| `asc-privacy` | Cross-platform browser profile discovery (incl. Flatpak/Snap/macOS), PID lock checks, 12-rule `BrowserExtensionScanner` |
| `asc-startup` | Windows 64/32-bit `StartupApproved` & tasks/services, Linux `.desktop`/systemd/crontab, macOS LaunchAgents/Daemons |
| `asc-registry` | Windows `advapi32` / JSON-fixture simulated registry scanner, `.reg` exporter & slack estimator |
| `asc-surfing` | Adblock rule matcher, phishing domain list & browser native-messaging host |
| `asc-service` | `AegisService` background maintenance scheduler & `SO_PEERCRED`-authenticated local IPC |
| `asc-tray` | `AegisTray` cross-platform tray icon, status & quick actions |
| `asc-gui` | Prism-inspired Dark/Light/System `eframe`/`egui` desktop app (12 pages, `Ctrl+K` palette) |
| `asc-cli` | `aegis` CLI (`--json`, `--dry-run` default) |
| `asc-e2e` | Cross-crate & `production_wiring.rs` integration suite |
| `xtask` | Build/release helper (`stage-resources`, `check`, `package`, `doctor`, `parity`, `bench-scan`) |

---

## SQLite Storage (`asc-db` v2)

User state is stored locally in `asc.db` using SQLite WAL mode with six core tables:
- `scan_history` & `fix_history` — per-scan/fix summaries and byte savings
- `audit_log` — append-only action trace
- `quarantine_records` — quarantined items and restore pointers
- `policy_runs` — scheduled / policy execution logs
- `monitor_samples` — rolling system telemetry samples

---

## Local Service & IPC (`asc-service`)
`AegisService` runs background maintenance loops and exposes local IPC authenticated via `SO_PEERCRED` on Unix domain sockets (or named pipe IPC on Windows) so unprivileged remote/network peers cannot drive service actions.
