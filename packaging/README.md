# AegisCare packaging

AegisCare 1.0.0 ships one product identity across three platforms:

| Platform | Package | Install location | User data |
|---|---|---|---|
| Windows x64 | `aegis-care-1.0.0-win64-setup.exe` / `.msi` / `.zip` | `%ProgramFiles%\AegisCare` | `%APPDATA%\AegisCare` |
| macOS 11+ | `AegisCare.app` / `aegis-care-1.0.0-macos-universal.zip` | `/Applications/AegisCare.app` | `~/Library/Application Support/AegisCare` |
| Linux x86_64 | AppDir / `.tar.gz` / optional `.AppImage` | `/opt/aegiscare` | `~/.config/aegiscare` |

Product binaries are always installed with the same four names:

| Binary | Built from crate | Role |
|---|---|---|
| `aegis` | `asc-cli` (`aegis`, fallback `asc`) | command line |
| `aegis-gui` | `asc-gui` | desktop GUI |
| `AegisService` | `asc-service` (`AegisService`, fallback `ASCService`) | background scheduler and local IPC |
| `AegisTray` | `asc-tray` (`AegisTray`, fallback `ASCTray`) | tray icon and notifications |

The crate package names remain `asc-*` for compatibility. The packaging scripts
prefer the current product-named bin targets and fall back to the older
`asc`/`ASCService`/`ASCTray` names, so a checkout mid-rename still packages
correctly.

## Layout

```text
packaging/
  windows/   Inno Setup 6, WiX v4, app.manifest, build.ps1
  macos/     Info.plist template, launch agent, bundle notes
  linux/     .desktop, systemd --user unit, AppRun, AppStream metadata
```

Scripts live in `scripts/`:

| Script | Purpose |
|---|---|
| `scripts/build-linux.sh` | host build, install tree, AppDir, tarball, optional AppImage |
| `scripts/build-macos.sh` | universal `AegisCare.app`, optional codesign/notarize |
| `packaging/windows/build.ps1` | Windows payload, zip, Inno Setup, optional WiX MSI |
| `scripts/build-windows-gnu.sh` | Linux-to-Windows MinGW smoke build (not a release) |
| `scripts/install-linux.sh` | install a staged Linux tree to `/opt/aegiscare` |

No script needs a licence key, activation server, account or secret. Signing
and notarization are optional placeholders and are skipped when the relevant
environment variables are unset.

## Brand assets

Installers, desktop entries and bundles read icons from `resources/branding/`:

- `aegis.ico` — Windows installer, shortcuts, uninstall entry
- `aegis.icns` — macOS bundle icon
- `aegis-16.png` … `aegis-512.png` — Linux hicolor icons (512 and 256 are
  normally sufficient; smaller sizes are used when present)

Packaging never draws or recolours the logo. If an icon is absent the build
prints a warning and uses the executable icon (Windows) or no custom icon
(other platforms). Release builds should include the complete brand set.
