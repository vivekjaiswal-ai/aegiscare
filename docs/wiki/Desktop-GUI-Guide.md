# Desktop GUI Guide (`aegis-gui` / `asc-gui`)

AegisCare's desktop interface is built with `eframe` / `egui` using a **Prism-Inspired Looking-Glass** visual system with zero external icon fonts (all UI icons are rendered with vector `Painter` geometry).

---

## Themes & Navigation

- **Theme Modes**: Switch anytime between **Dark** (matte obsidian `#0D1014` with subtle teal ambient glow), **Light** (alabaster `#F6F8FB`), and **System Auto** with a smooth `~220ms` crossfade.
- **Collapsible Floating Sidebar**: Expands (`228px`) or collapses (`64px` icon rail), includes live finding count badges and a real-time `SYSTEM LOAD` sparkline widget.
- **Command Palette (`Ctrl+K`)**: Jump immediately to any page, trigger a Smart Scan, toggle theme, or invoke quick-care tools from the keyboard.
- **Idle Efficiency**: The GPU mesh backdrop pauses automatically when the window is unfocused.

---

## All 12 Pages

| Page | Description |
|---|---|
| **Dashboard** | Animated Health Ring, Clean / Optimize / Security segmented filter, 4 equal-height KPI cards, Quick-Care Bento Grid + compact Table view toggle, Recent Activity |
| **Scan** | Concurrent 16-module scanner with cancellation, segmented progress bar, and live per-module findings |
| **Results** | Clean / Optimize / Security tabs, item selection, ignore rules, confirmation diff modal, and batch fix |
| **Clean** | 21 junk/developer/server categories + Custom Clean (folder picker, size thresholds, large files & two-stage SHA-256 duplicate finder) |
| **Process Manager** | 7-class smart process tree & flat table, socket port / binary path / disk I/O inspection, safe stop/kill/suspend/priority controls |
| **System Monitor** | Live spline charts, per-core CPU grid, swap/load/thermals, mounted volumes & SMART health, per-NIC RX/TX telemetry, Top-N processes |
| **Speed Up** | Cross-platform RAM working-set clean, Startup Manager, SSD TRIM / HDD defrag, `sysctl` BBR & DNS latency benchmark, reversible Turbo profiles |
| **Protect** | Spyware heuristics, Quarantine Vault, Encrypted Safe Folder Vault (`asc-vault`), Surfing Protection tester, native OS firewall/hardening posture |
| **Updates** | OS/Apps, Libraries/Toolchains, and Drivers/Firmware audit with dry-run plan & consent-gated execution |
| **Rescue Center** | Unified restore hub for deleted file bundles, malware quarantine, Windows `.reg` exports, startup `.json` states, and `hosts.bak` |
| **Settings** | Dark / Light / System mode, path exclusions, AutoClean intervals, backup retention, language selection |
| **About** | Animated vector logo, MIT license info, and 20-crate component inventory |

---

## Launching & Headless Verification

```bash
# Normal desktop launch
cargo run --release -p asc-gui

# Open directly to a specific page via CLI
aegis gui --page protect

# Deterministic 12-page headless verification (works in CI without a display server)
cargo run -p asc-gui -- --headless
```
