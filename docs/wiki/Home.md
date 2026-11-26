# Welcome to the AegisCare Wiki

**AegisCare 1.0.0** is an open-source, MIT-licensed, pure-Rust system optimizer, deep cleaner, privacy auditor, and smart process manager for **Windows, Linux, and macOS**.

> **Clean · Optimize · Protect** — No license keys · No telemetry · No ads · No scareware · Dry-run by default · Instant Rescue Center undo

---

## Navigation

| Page | What You'll Find |
|---|---|
| [Installation and Quick Start](Installation-and-Quick-Start) | Pre-built native binaries, portable packages, installers, checksums, and source builds |
| [Desktop GUI Guide](Desktop-GUI-Guide) | Dark / Light / System Looking-Glass UI, `Ctrl+K` Command Palette, and all 12 pages |
| [CLI Reference](CLI-Reference) | Full `aegis` CLI commands, `--dry-run`, `--yes`, `--json`, and fixture sandbox testing |
| [Safety and Rescue Center](Safety-and-Rescue-Center) | Backup/restore architecture, `DeleteGuard`, process denylists, and `asc-vault` encryption |
| [Cross-Platform Support](Cross-Platform-Support) | Feature coverage across Windows 10/11, Linux (x86_64/ARM64), and macOS (Universal) |
| [Architecture and Crates](Architecture-and-Crates) | 20-crate Rust workspace, SQLite WAL v2 schema, and `AegisService` IPC |
| [Contributing and Rules](Contributing-and-Rules) | Adding JSON cleanup/privacy rules, provider adapters, and PR verification gates |

---

## Why AegisCare?

- **100% Open Source & Offline-First**: Zero ads, zero PRO paywalls, zero background phoning home.
- **Built for Developers & Power Users**: Cleans `cargo`, `npm`, `pnpm`, `yarn`, `pip`, `uv`, `gradle`, `maven`, `go`, Docker/Podman, `systemd-journald`, and OS/browser caches.
- **Full Process Smart Manager**: 7-class live process tree with Linux `/proc` socket-port visibility, hard OS/server PID denylists, suspend/resume, and runaway-CPU watchdog planning.
- **Encrypted Safe Folder & Quarantine**: Pure-Rust ChaCha20-Poly1305 AEAD + PBKDF2-HMAC-SHA256 vault.
- **Safety First**: Mutating CLI commands default to `--dry-run`; GUI and CLI changes write recoverable backups to the unified **Rescue Center**.
