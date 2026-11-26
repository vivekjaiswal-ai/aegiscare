# AegisCare UI Contract (v3 — Prism-Inspired Looking-Glass)

## Product
- **Name**: AegisCare (`1.0.0`)
- **Tagline**: Clean · Optimize · Protect
- **Principles**: Open-source MIT, offline-first by default, zero telemetry/ads/paywalls, dry-run confirmations, and unified Rescue Center backups.

## Pages (12)

| Page | Purpose |
|---|---|
| Dashboard | Health ring, Clean/Optimize/Security segmented filter, 4 equal-height KPI cards, 4-column Quick-Care Bento Grid + compact Table toggle, Recent Activity |
| Scan | Concurrent 16-module scanner with cancellation, segmented progress, and live findings count |
| Results | Clean / Optimize / Security tabs, selection, ignore rules, confirmation diff modal, batch fix |
| Clean | 21 junk/dev/server categories + Custom Clean (folder picker, thresholds, large & SHA-256 duplicates) |
| Process Manager | 7-class smart process tree & flat table, port/path/resource inspection, safe stop/kill/suspend/priority |
| System Monitor | Live spline charts, per-core CPU grid, swap/load/thermals, mounted volumes/SMART, per-NIC RX/TX, Top-N |
| Speed Up | Cross-platform RAM clean, Startup Manager, SSD TRIM / HDD defrag, `sysctl` BBR & DNS benchmark, reversible Turbo profiles |
| Protect | Spyware heuristics, Quarantine Vault, Encrypted Safe Folder Vault (`asc-vault`), Surfing Protection, OS posture |
| Updates | OS/Apps, Libraries/Toolchains, Drivers/Firmware audit with dry-run plan & consent-gated apply |
| Rescue Center | Unified restore for file bundles, quarantine, `.reg`, startup `.json`, and `hosts.bak` |
| Settings | Dark / Light / System mode, exclusions, AutoClean minutes, backup policy, language |
| About | Adaptive animated logo, MIT license, 20-crate component list |

## Visual System
- **Dual-Theme Engine (`ThemeMode::Dark | Light | System`)** with smooth `~220ms` eased crossfade (`ThemeState::lerp`):
  - **Dark**: Matte obsidian canvas (`#0D1014` → `#101318`) with subtle top-left teal ambient glow, `#13171D` floating sidebar & cards, `#32C5E9` solid cyan primary CTA, crisp `1px` borders.
  - **Light**: Cool alabaster canvas (`#F6F8FB` → `#F1F5F9`), `#FFFFFF` floating sidebar & cards, `#E2E8F0` borders, `#0EA5E9` primary CTA, `#0F172A` / `#64748B` typography.
- **Shell**: Floating rounded sidebar (`228px` / `64px` icon rail) with live count badges + `SYSTEM LOAD` sparkline widget + footer (`Protected`, Moon/Sun, Settings, About); `48px` top toolbar (`+ Smart Scan`, hairline quick-actions, `Search tools... [Ctrl K]`, theme toggle, window controls); `30px` bottom status bar.
- **Icons & Motion**: Zero missing Unicode tofu glyphs (pure vector `Painter` icons), GPU `egui::Mesh` backdrop (pauses unfocused for ~0% idle CPU), spring-eased Health Orb, shimmer progress bars, and `Ctrl+K` Command Palette.
