# Contributing to AegisCare

Thank you for helping make **AegisCare** the safest, fastest open-source system care suite for **Windows, Linux, and macOS**!

---

## Ways to Contribute

You do not need to know the entire 20-crate workspace to make a high-impact contribution:

| Difficulty | Area | Where to Look |
|---|---|---|
| **Good First Issue** | Add junk/cache rules (IDEs, apps, dev tools, Linux/macOS caches) | [resources/rules/junk.json](resources/rules/junk.json) |
| **Good First Issue** | Add browser/trace rules or macOS/Flatpak/Snap profile paths | [resources/rules/privacy.json](resources/rules/privacy.json), [crates/asc-privacy](crates/asc-privacy) |
| **Good First Issue** | Add startup classification entries | [resources/rules/startup_known.json](resources/rules/startup_known.json) |
| **Intermediate** | Add native package/library/driver update providers | [crates/asc-updater/src/providers.rs](crates/asc-updater/src/providers.rs) |
| **Intermediate** | Improve Linux/macOS/Windows optimizer profiles & SMART parsers | [crates/asc-optimize](crates/asc-optimize) |
| **Intermediate** | Enhance Prism-inspired Dark/Light UI pages & vector icons | [crates/asc-gui/src/pages](crates/asc-gui/src/pages) |
| **Advanced** | Process Smart Manager classifiers & OS enrichment | [crates/asc-process](crates/asc-process) |
| **Advanced** | MCP AI-agent server (`asc-mcp`) & B2B Server Agent (Roadmap) | See `README.md` Roadmap |

---

## Development Setup

### Prerequisites
- **Rust stable 1.82+** (`rustfmt` and `clippy` components installed)
- **Linux**: `libx11-dev libxcb1-dev libxkbcommon-dev libwayland-dev libxrandr-dev libxi-dev libxcursor-dev`
- **Windows**: Visual Studio Build Tools (C++ workload)
- **macOS**: Xcode Command Line Tools

### Quick Commands

```bash
# Run formatting check + full 20-crate test suite
cargo run -p xtask -- check

# Run clippy with warnings denied across all targets
cargo clippy --workspace --all-targets -- -D warnings

# Run the desktop GUI
cargo run -p asc-gui

# Run the deterministic 12-page headless GUI check (no display server required)
cargo run -p asc-gui -- --headless

# Run the CLI safely against the isolated fixture tree
ASC_ROOT=$PWD/fixtures/windows-root \
ASC_INSTALL_DIR=$PWD/fixtures/windows-root/install \
  cargo run -p asc-cli -- scan --dry-run --json
```

---

## Safety & Code Standards

AegisCare touches user files, system configuration, and running processes. Every PR must preserve these invariants:

1. **Dry-run by default**: All mutating CLI commands and destructive operations must support `dry_run` and never delete files unexpectedly.
2. **Rescue Center backups**: File cleanups, registry edits, startup toggles, sysctl changes, and malware removals must create a recoverable backup unless the caller explicitly disables backups.
3. **Never touch protected system roots or critical PIDs**: Respect `DeleteGuard`, `is_path_excluded`, and `asc-process` critical OS denylists.
4. **No telemetry, ads, paywalls, or upsells**: AegisCare is 100% offline-first; network checks (such as package updates) must be explicit opt-in.
5. **Original assets only**: Never include proprietary third-party binaries, databases, icons, or language files.
6. **Tests & formatting**: Every PR must pass `cargo run -p xtask -- check` and `cargo clippy --no-deps --all-targets -- -D warnings` on touched crates, with unit tests for new rules, parsers, or UI state transitions.

---

## Pull Request Process

1. Fork the repository and create a topic branch (`feat/...`, `fix/...`, `rules/...`, `docs/...`).
2. Keep PRs focused on one feature, rule pack, or bug fix.
3. Include screenshots or headless output for any `asc-gui` visual changes (both Dark and Light modes).
4. Fill out the PR template checklist and open your Pull Request!
