# Security Policy

AegisCare performs privileged-adjacent operations (file cleanup, process management, registry/sysctl tuning, update auditing, and AES/ChaCha20 file encryption). We take security reports seriously.

## Security Guarantees

- **Zero Telemetry & Offline-First**: AegisCare does not phone home, collect analytics, or fetch remote scripts/binaries automatically.
- **Dry-Run Default & Backups**: Mutating operations default to `dry_run` where applicable and stage recoverable backups in the Rescue Center (`asc-app::RescueManager`).
- **Symlink & Root Escape Protection**: `asc-clean` (`DeleteGuard`) and `asc-scan` verify paths via `symlink_metadata`, reject symlinks/reparse points, and block critical OS roots.
- **Authenticated Encryption (`asc-vault`)**: Safe Folder and Quarantine storage use pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD with PBKDF2-HMAC-SHA256 (100,000 iterations) and key zeroization.
- **Local Authenticated IPC**: `AegisService` listens only on local named pipes / Unix domain sockets (`$XDG_RUNTIME_DIR/aegiscare/ipc.sock`) and validates peer UID (`SO_PEERCRED`) on Unix before mutating/exit commands.
- **Signed/Hashed Updates (`asc-updater`)**: Rejects plain-HTTP downgrade by default and supports SHA-256 + HMAC-SHA256 verification without auto-executing installers.

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` / `main` | Yes |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please use **GitHub Private Vulnerability Reporting** (`Security` tab -> `Report a vulnerability` -> `New draft security advisory`) with:

1. Affected crate(s), OS, and version/commit.
2. Clear reproduction steps or a minimal proof of concept.
3. Potential impact (e.g., symlink traversal, privilege escalation, vault bypass, IPC bypass).

We aim to acknowledge reports within **48 hours** and provide a fix timeline before coordinated disclosure.
