<div align="center">

<img src="resources/branding/aegis-128.png" width="96" alt="AegisCare Logo" />

# AegisCare

**The Open-Source, Zero-Bloat System Optimizer, Cleaner & Smart Process Manager in Rust**

*Clean · Optimize · Protect — Native Desktop GUI & CLI for Windows, Linux, and macOS*

[![CI](https://github.com/vivekjaiswal-ai/aegiscare/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekjaiswal-ai/aegiscare/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vivekjaiswal-ai/aegiscare?style=flat-square&color=0EA5E9&label=Release)](https://github.com/vivekjaiswal-ai/aegiscare/releases)
[![Stars](https://img.shields.io/github/stars/vivekjaiswal-ai/aegiscare?style=flat-square&color=FBBF24&label=Stars)](https://github.com/vivekjaiswal-ai/aegiscare/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.82-F97316?style=flat-square)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/Platforms-Windows_|_Linux_|_macOS-0EA5E9?style=flat-square)](#cross-platform-support)
[![Tests](https://img.shields.io/badge/Tests-710_Passing-22C55E?style=flat-square)](#verification--tests)

**No license keys · No telemetry · No ads · No scareware · Dry-run by default · Instant Rescue Center undo**

[Download Releases](https://github.com/vivekjaiswal-ai/aegiscare/releases) · [Wiki](https://github.com/vivekjaiswal-ai/aegiscare/wiki) · [Quick Start](#quick-start) · [Comparison](#comparison-with-existing-system-utilities) · [Contributing](CONTRIBUTING.md)

</div>

---

## GUI Screenshots & Visual Features

Built with pure-Rust `eframe` / `egui` — no Electron, no webview memory overhead, zero external icon font failures (custom vector `Painter` icons), `Ctrl+K` Command Palette, GPU backdrop that pauses when unfocused, and smooth `~220ms` Dark / Light theme crossfades.

<div align="center">
  <img src="docs/screenshots/aegiscare-demo.gif" width="900" alt="AegisCare 16-Second Interactive Tour" /><br/>
  <sub><b>Interactive Walkthrough (15.7s)</b> — <code>Ctrl+K</code> Command Palette, Live 16-Module Smart Scan, Results, Process Smart Manager, System Monitor, Speed Up, Protect &amp; Dark ↔ Light Crossfade</sub>
</div>

<br/>

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/dashboard-dark.png" alt="AegisCare Dashboard Dark Mode" /><br/>
      <sub><b>Dashboard (Dark Looking-Glass)</b> — Health ring, live CPU/RAM/Disk/Network KPIs & 16 diagnostic modules</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/dashboard-light.png" alt="AegisCare Dashboard Light Mode" /><br/>
      <sub><b>Dashboard (Light Alabaster)</b> — Crisp Dark / Light / System Auto dual-theme engine</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/process-manager.png" alt="AegisCare Process Smart Manager" /><br/>
      <sub><b>Process Smart Manager</b> — 7-class smart classification, protected OS PID lockouts & safe actions</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/system-monitor.png" alt="AegisCare Live System Monitor" /><br/>
      <sub><b>System Monitor</b> — Real-time spline telemetry charts, swap/load sensors & per-core CPU bars</sub>
    </td>
  </tr>
</table>

<details>
<summary><b>All 12 Built-In GUI Pages</b> (click to expand)</summary>

1. **Dashboard** — Health ring, Clean / Optimize / Security filter, 4 live KPI cards, 16-module Bento grid & table toggle
2. **Scan** — Concurrent & cancellable 16-module scanner with live findings counters
3. **Results** — Clean / Optimize / Security tabs, ignore rules, confirmation diff modal & batch fix
4. **Clean** — 21 junk/dev/server categories + Custom Clean (large files & two-stage SHA-256 duplicate finder)
5. **Process Manager** — 7-class tree & flat table, socket port / binary path inspection & critical OS denylists
6. **System Monitor** — Live splines, per-core CPU grid, thermals, SMART disk health, per-NIC stats & Top-N
7. **Speed Up** — RAM working-set trim, Startup Manager, SSD TRIM / HDD defrag, `sysctl` BBR & reversible Turbo profiles
8. **Protect** — Spyware heuristics, Quarantine Vault, Encrypted Safe Folder (`ChaCha20-Poly1305`), Surfing Protection & OS posture
9. **Updates** — OS/Apps, Libraries/Toolchains & Drivers/Firmware audit with dry-run plan
10. **Rescue Center** — Unified restore for file backups, quarantine, `.reg` exports, startup `.json` & `hosts.bak`
11. **Settings** — Dark / Light / System mode, path exclusions, AutoClean intervals & backup policy
12. **About** — Adaptive vector logo, MIT license & 20-crate workspace inventory

</details>

---

## Why AegisCare?

Traditional PC cleaners and system utilities are often closed-source, bloated with ads/upsells, Windows-only, and push aggressive "critical registry error" warnings without safe undo. **AegisCare** is an original, MIT-licensed, pure-Rust system care suite built around **safety, transparency, and native speed**.

### Comparison with Existing System Utilities

| Feature / Capability | AegisCare (Rust) | IObit Advanced SystemCare | CCleaner | BleachBit |
|---|---|---|---|---|
| **Open Source License** | Yes (MIT) | No (Proprietary) | No (Proprietary) | Yes (GPLv3) |
| **Zero Ads, Telemetry & Paywalls** | Yes — All features unlocked | Upsells & PRO gates | Telemetry & PRO gates | Yes |
| **Cross-Platform Support** | Windows, Linux & macOS (Linux verified; Win/macOS via CI) | Windows only | Windows & macOS | Linux & Windows (emerging macOS / FreeBSD) |
| **UI Design** | Dark + Light Looking-Glass (`egui`) | Legacy desktop skin | Heavy desktop UI | Native GTK (dark mode) & experimental TUI |
| **Dry-Run & Backup / Restore** | CLI `--dry-run` default; Rescue Center for files, quarantine, `.reg`, startup, hosts & sysctl | Partial Rescue Center | Registry `.reg` prompt | Preview mode; no restore vault |
| **File Shredding & Free-Space Wiping** | File overwrite (no free-space/swap wipe) | File shredder | Drive wiper | File shredding + free-disk-space & swap wiping |
| **Full Process Smart Manager** | Built-in (7-class tree, denylist, watchdog) | Separate / limited | No | No |
| **Encrypted Safe Folder & Quarantine** | Built-in (ChaCha20-Poly1305 + PBKDF2-HMAC-SHA256) | Paid / separate | No | Shredding only |
| **Developer & Package Caches** | `cargo`, `npm`, `pip`, `gradle`, `go`, Docker, `journald`, `apt`/`brew` | Windows apps only | Limited | Built-in CleanerML (`journald`, `apt`, `dnf`, `node_modules`) + winapp2 |
| **OS / Library / Driver Update Audit** | `winget`, `apt`, `dnf`, `brew`, `pip`, `npm`, `cargo`, `fwupdmgr`, `pnputil` | Proprietary Updater PRO | Software Updater PRO | No |
| **CLI + Automation Friendly** | `aegis` CLI with `--json` & `--dry-run` | GUI only | Limited CLI | Full CLI (`bleachbit_cli`) |

---

## What It Does

### 1. Deep System & Developer Cleaning (`asc-clean`)
- **21 Cleanup Categories & 38 Bundled Rules**: OS temp files, browser caches, thumbnails, crash dumps, shader caches (DirectX/NVIDIA/AMD), rotated logs, `systemd-journald` vacuum, core dumps, `apt`/`dnf`/`pacman`/`zypper`/`apk` caches, Docker/Podman/containerd analysis, macOS `~/Library/Caches` & `tmutil` snapshots, and inode exhaustion alerts.
- **Developer Toolchain Caches**: Safely reclaim gigabytes from `cargo`, `npm`/`pnpm`/`yarn`, `pip`/`uv`, `gradle`/`maven`, `go`, `__pycache__`, and Xcode `DerivedData`.
- **Custom Clean**: Interactive large-file scanner and two-stage SHA-256 exact duplicate file finder with configurable keep policies (`first`, `oldest`, `newest`, or explicit path) and working exclusions.

### 2. Full System Process Smart Manager (`asc-process`)
- **Tree & Flat Process Views**: Real-time PID/PPID hierarchy, CPU %, RSS/virtual memory, disk read/write bytes, executable paths, and Linux `/proc` open listening ports.
- **7-Class Smart Classification**: Automatically distinguishes `CriticalSystem`, `ServerDaemon`, `UserApplication`, `BackgroundIdle`, `ResourceAnomaly`, `ZombieOrOrphan`, and `Suspicious` processes (e.g., deleted executables or encoded shell arguments).
- **Safe Controls & Denylists**: Hard-blocks terminating critical OS/server PIDs (`systemd`, `sshd`, `csrss.exe`, `lsass.exe`, `kernel_task`, `launchd`, databases). Supports dry-run previews, graceful terminate / force kill, suspend / resume, OS priority levels, reversible Turbo candidates, and a runaway-CPU/OOM watchdog planner.

### 3. Cross-Platform Performance & Resource Optimization (`asc-optimize`, `asc-startup`)
- **RAM Working-Set Clean**: Trims safe process working sets with Windows, Linux, macOS, and server-safe protection lists.
- **Disk Defrag, TRIM & SMART Health**: Real mounted volume enumeration across all OSes, **strict SSD/NVMe TRIM-only enforcement** (never defrags flash drives), `defrag`/`e4defrag` support on HDDs, and `smartctl` / `nvme` SMART telemetry (wear %, temperature, power-on hours, predictive failure).
- **Network & DNS Boost**: Cross-platform DNS flush (`ipconfig /flushdns`, `resolvectl`, `dscacheutil` + `mDNSResponder`), DNS resolver latency benchmark, and Linux `sysctl` Desktop/Server TCP profiles (BBR, `tcp_fastopen`, `somaxconn`) with atomic JSON rollback.
- **Startup Manager**: Windows Run/RunOnce/Tasks/Services (proper 64/32-bit `StartupApproved`), Linux `.desktop` autostart & systemd user units + crontab audit, and macOS `LaunchAgents`/`LaunchDaemons`.
- **Reversible Turbo Mode**: Concrete `DesktopGaming`, `LowLatency`, and `EnterpriseServer` profiles with one-click restore.

### 4. Security, Privacy, Safe Folder & Updates (`asc-scan`, `asc-vault`, `asc-privacy`, `asc-updater`)
- **Spyware & Security Posture**: Heuristic scanner (`resources/rules/malware_heuristics.json`), double-extension detection, SHA-256 IOC matching (including EICAR), hosts-file hijack cleanup, persistence audit (`/etc/ld.so.preload`, crontabs, shell RC, autostart), and native Windows/Linux/macOS firewall/hardening posture checks.
- **Encrypted Safe Folder & Quarantine Vault (`asc-vault`)**: Pure-Rust RFC 8439 **ChaCha20-Poly1305** AEAD + **PBKDF2-HMAC-SHA256** (100,000 iterations) with recovery key and tamper detection.
- **Privacy & Browser Extension Auditor**: Discovers Chrome, Chromium, Edge, Brave, Opera, Vivaldi, Arc, Firefox, and Safari profiles (including macOS & Linux Flatpak/Snap), detects running browser PID locks before SQLite cleanup, and scores browser extension permissions across 12 red-flag rules.
- **System, Software, Library & Driver Updaters**: Read-only audit by default with dry-run command previews across `winget`, `choco`, `scoop`, `apt`, `dnf`, `pacman`, `zypper`, `flatpak`, `snap`, `brew`, `mas`, `softwareupdate`, `pip`, `npm`, `cargo`, `rustup`, `go`, `pnputil`, `fwupdmgr`, and `dkms` — plus SHA-256 & HMAC-SHA256 manifest verification.

### 5. Modern Dark + Light Desktop GUI, System Monitor & Rescue Center (`asc-gui`, `asc-monitor`, `asc-tray`)
- **Prism-Inspired Looking-Glass UI**: Calm matte obsidian **Dark** mode, crisp alabaster **Light** mode, and **System Auto** mode with smooth `~220ms` crossfade, floating rounded sidebar, `Ctrl+K` Command Palette, spline telemetry charts, and 12 dedicated pages.
- **Rescue Center**: Unified backup & restore hub covering deleted file bundles, malware quarantine, Windows `.reg` exports, startup `.json` states, and `hosts.bak`.

---

## Cross-Platform Support

| Platform | Capabilities |
|---|---|
| **Windows 10/11 (x64)** | Native registry scan/backup, 64/32-bit `StartupApproved`, Windows Defender/Firewall/UAC posture, `EmptyWorkingSet`, `defrag`/`Optimize-Volume`, `ipconfig /flushdns`, `winget`/`choco`/`scoop`/`pnputil`, Windows SCM service & native tray |
| **Linux (x86_64/ARM64)** | `~/.cache`, `/tmp`, Trash, dev/pkg caches, `journalctl` vacuum, Docker/Podman & inode checks, `/proc` process + socket-port inspection, `.desktop`/systemd startup, `sysctl` BBR & `fstrim`, `ufw`/`nft`/AppArmor/SELinux/SSH audit, `apt`/`dnf`/`pacman`/`flatpak`/`fwupdmgr`, XDG/systemd service & tray |
| **macOS (Universal)** | `~/Library/Caches`, `~/Library/Logs`, Xcode/Homebrew/`tmutil`, `LaunchAgents`/`LaunchDaemons`, Chrome/Edge/Brave/Arc/Firefox/Safari profiles, `dscacheutil` + `mDNSResponder`, `spctl`/SIP/FileVault posture, `brew`/`mas`/`softwareupdate`, native tray |

> **Honest Note**: Linux x86_64 is continuously tested and visually verified. Windows and macOS native builds and tests run via [GitHub Actions CI](.github/workflows/ci.yml) (`windows-latest`, `macos-latest`), while non-SQLite Windows targets are cross-checked on Linux.

---

## Quick Start

### Download Pre-Built Releases

> **Release Status**: Pre-built cross-platform binary releases (`v1.0.1`) are pending green Windows/macOS GitHub Actions CI. Check [**GitHub Releases**](https://github.com/vivekjaiswal-ai/aegiscare/releases) for published assets or [build from source](#build-from-source) below.

| Platform | Standalone Native Binaries | Portable Package | Native Installer / Bundle |
|---|---|---|---|
| **Windows 10/11 (x64)** | `aegis-gui-win64.exe`, `aegis-cli-win64.exe` | `aegis-care-<ver>-win64.zip` | `aegis-care-<ver>-win64-setup.exe` |
| **Linux (x86_64)** | `aegis-gui-linux-x86_64`, `aegis-cli-linux-x86_64` | `aegis-care-<ver>-linux-x86_64.AppImage` | `aegis-care-<ver>-linux-x86_64.tar.gz` |
| **macOS (Universal)** | `aegis-gui-macos-universal`, `aegis-cli-macos-universal` | `aegis-care-<ver>-macos-universal.zip` | `aegis-care-<ver>-macos-universal.dmg` |

Verify downloaded release archives anytime with `sha256sum -c SHA256SUMS`.

### Build from Source

#### Prerequisites
- **Rust 1.82+** (`rustup update stable`)
- **Linux GUI build libraries**: `libx11-dev libxcb1-dev libxkbcommon-dev libwayland-dev libxrandr-dev libxi-dev libxcursor-dev`

#### Build & Run

```bash
# Clone & build all binaries in release mode
git clone https://github.com/vivekjaiswal-ai/aegiscare.git
cd aegiscare
cargo build --release --workspace

# Launch the Desktop GUI (Dark / Light / System mode + Ctrl+K Command Palette)
cargo run --release -p asc-gui

# Or use the CLI (all mutating commands default to --dry-run)
./target/release/aegis --help
./target/release/aegis scan --dry-run
./target/release/aegis clean --dry-run
./target/release/aegis clean --custom --root ~/Downloads --dry-run
./target/release/aegis doctor
```

### Safe Sandbox / Fixture Testing (Zero Host Changes)

```bash
ASC_ROOT=$PWD/fixtures/windows-root \
ASC_INSTALL_DIR=$PWD/fixtures/windows-root/install \
  ./target/release/aegis scan --dry-run --json
```

---

## Architecture (20 Workspace Crates)

| Crate | Role |
|---|---|
| [`asc-app`](crates/asc-app) | Unified 22-module composition root, `SafetyPolicy` exclusions, unified `RescueManager` |
| [`asc-gui`](crates/asc-gui) | Prism-inspired Dark/Light `eframe`/`egui` desktop app (12 pages, `Ctrl+K` palette) |
| [`asc-cli`](crates/asc-cli) | `aegis` command-line interface (`--json`, `--dry-run` default) |
| [`asc-process`](crates/asc-process) | Full System Process Smart Manager, tree builder, denylists & watchdog |
| [`asc-vault`](crates/asc-vault) | Pure-Rust ChaCha20-Poly1305 + PBKDF2 Safe Folder & Quarantine Vault |
| [`asc-clean`](crates/asc-clean) | 21-category junk/dev/server cleaner, `DeleteGuard`, Custom Clean |
| [`asc-optimize`](crates/asc-optimize) | RAM clean, SSD TRIM / HDD defrag, SMART/NVMe, `sysctl` BBR, DNS benchmark, Turbo |
| [`asc-scan`](crates/asc-scan) | Concurrent `ScanEngine`, malware heuristics, IOC/persistence & OS security posture |
| [`asc-monitor`](crates/asc-monitor) | Per-core CPU, swap, load, thermals, per-disk/NIC stats, Top-N & alerts |
| [`asc-updater`](crates/asc-updater) | Native OS/library/driver providers, SHA-256 + HMAC-SHA256 verification |
| [`asc-privacy`](crates/asc-privacy) | Cross-platform browser trace sweep, PID lock detection, 12-rule extension auditor |
| [`asc-startup`](crates/asc-startup) | Windows Run/Tasks/Services, Linux `.desktop`/systemd/cron, macOS LaunchAgents |
| [`asc-registry`](crates/asc-registry) | Windows `advapi32` / JSON simulated registry scan, `.reg` backup & slack estimator |
| [`asc-surfing`](crates/asc-surfing) | Adblock filter parser, phishing list & native-messaging host |
| [`asc-db`](crates/asc-db) | SQLite WAL schema v2 (history, audit log, quarantine, policies, monitor telemetry) |
| [`asc-service`](crates/asc-service) | `AegisService` background scheduler & `SO_PEERCRED`-authenticated local IPC |
| [`asc-tray`](crates/asc-tray) | `AegisTray` cross-platform companion menu & notifications |
| [`asc-core`](crates/asc-core) | Shared traits, `ModuleId` (22), `AppPaths`, `AppConfig`, `ProductProfile`, IPC codec |
| [`asc-e2e`](crates/asc-e2e) | Cross-crate & production-wiring integration tests |
| [`xtask`](xtask) | Resource staging, formatting/test gate, packaging, doctor, benchmarks |

---

## Verification & Tests

```bash
# Formatting check + full 20-crate test suite (710 tests)
cargo run -p xtask -- check

# Strict lints across all workspace targets
cargo clippy --workspace --all-targets -- -D warnings

# Deterministic 12-page headless GUI verification
cargo run -p asc-gui -- --headless
```

---

## Roadmap & Contributing

- [x] **Phase 0**: Unified `asc-app` core, concurrent/cancellable `ScanEngine`, unified `RescueManager`, `SO_PEERCRED` IPC
- [x] **Phase 1**: Process Smart Manager (`asc-process`), Encrypted Vault (`asc-vault`), Dev/Server Cleaners, SMART/BBR/Turbo Optimizers, Native Updaters, SQLite v2 Audit Log
- [x] **Phase 2**: Modern Dark + Light Looking-Glass GUI Remake (`asc-gui`) & Cross-Platform Tray
- [ ] **Phase 3**: **MCP (Model Context Protocol) Server (`asc-mcp`)** so AI agents (Claude Desktop, Cursor, Windsurf, VS Code) can safely inspect & optimize systems with dry-run & GUI approval gates + complete CLI subcommands
- [ ] **Phase 4**: **Standalone B2B Server Agent (`aegis-agent`)** with Prometheus `/metrics`, OpenTelemetry, SIEM JSONL audit logs, and Policy-as-Code maintenance windows

Contributions are hugely welcome! Check [CONTRIBUTING.md](CONTRIBUTING.md) and look for [`good first issue`](.github/ISSUE_TEMPLATE/new_cleaner_rule.yml) rule packs and provider adapters.

---

## License & Notice

- **License**: [MIT](LICENSE) for all original AegisCare source code and bundled resources.
- **Security**: See [SECURITY.md](SECURITY.md) for responsible disclosure.
- **Notice**: See [NOTICE](NOTICE). "IObit" and "Advanced SystemCare" are trademarks of IObit referenced solely to describe clean-room feature inspiration; AegisCare is independent and contains no proprietary IObit code, icons, language packs, or databases.

---

## Star History

If **AegisCare** saves you disk space, speeds up your workflow, or inspires your Rust projects, please consider giving it a **Star** on GitHub!

<a href="https://www.star-history.com/#vivekjaiswal-ai/aegiscare&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=vivekjaiswal-ai/aegiscare&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=vivekjaiswal-ai/aegiscare&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=vivekjaiswal-ai/aegiscare&type=Date" />
 </picture>
</a>
