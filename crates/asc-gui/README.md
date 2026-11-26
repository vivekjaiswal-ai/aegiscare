# asc-gui

Prism-inspired `eframe`/`egui` desktop front-end for **AegisCare** with smooth runtime **Dark**, **Light**, and **System** modes.

## Run

```sh
cargo run -p asc-gui                      # desktop window
cargo run -p asc-gui -- --page process    # open Process Smart Manager
cargo run -p asc-gui -- --page monitor    # open System Monitor
cargo run -p asc-gui -- --headless        # deterministic 12-page headless check (no display)
```

## Architecture

- **`theme/`** (`palette.rs`, `aurora.rs`, `glass.rs`, `motion.rs`, `icons.rs`, `charts.rs`): Smooth ~220ms dual-theme palette interpolation, zero-allocation GPU `egui::Mesh` backdrop, vector icon suite, breathing Health Orb, shimmer progress bars, and Catmull-Rom spline charts.
- **`pages/`** (12 modular screens):
  - **Dashboard** (Health Ring, 4-card KPI strip, 4-column Quick-Care Bento Grid + compact Prism Table toggle, Recent Activity)
  - **Scan** & **Results** (concurrent 16-module scanner, filters, confirmation diff modal)
  - **Clean** (21 junk/dev/server categories + Custom Clean large & duplicate file finder)
  - **Process Manager** (7-class smart tree/flat view, denylists, stop/kill/suspend/priority)
  - **System Monitor** (live CPU/RAM/disk/net charts, per-core grid, thermals, SMART/NICs)
  - **Speed Up** (RAM clean, cross-platform startup manager, TRIM/defrag, BBR/DNS benchmark, Turbo profiles)
  - **Protect** (spyware heuristics, Quarantine Vault, Safe Folder Vault, Surfing Protection, OS posture)
  - **Updates** (OS/Apps, Libraries, Drivers & Firmware dry-run/apply)
  - **Rescue Center** (unified restore across files, quarantine, `.reg`, startup `.json`, `hosts.bak`)
  - **Settings** & **About**
- **Global UX**: `Ctrl+K` Command Palette, collapsible sidebar (`228px` / `64px`), top-bar theme switcher, bottom status bar, and dismissible toast notifications.
- **`backend.rs`**: Delegates to `asc_app::AegisApp` (`EngineBackend`), falling back to `MockBackend` when needed.

## Tests

```sh
cargo test -p asc-gui
cargo clippy -p asc-gui --no-deps --all-targets -- -D warnings
```
