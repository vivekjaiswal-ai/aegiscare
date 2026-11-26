# Windows packaging

AegisCare 1.0.0 for Windows x64 (Windows 10 1809 or later, Windows 11).

| Item | Value |
|---|---|
| Package | `aegis-care-1.0.0` |
| Install directory | `%ProgramFiles%\AegisCare` |
| User data | `%APPDATA%\AegisCare` (never installed or deleted) |
| Local data | `%LOCALAPPDATA%\AegisCare` (never installed or deleted) |
| Service | `AegisCareService` (`AegisService.exe`) |
| AppId | `{D18D87B6-7A5E-4B61-B97C-5F3BBF5C856A}` |
| UpgradeCode | `68050FF6-45B0-420B-BEA5-FE7AACF2CDA3` |

No licence, activation, trial, account, upsell or network requirement exists in
the installer or the application.

## Files

| File | Role |
|---|---|
| `aegis-care.iss` | Primary Inno Setup 6 script. Installs to `%ProgramFiles%\AegisCare`, creates shortcuts, registers `AegisCareService`, optional tray auto-start and preserves user data. |
| `aegis-care.wxs` | WiX v4 MSI definition. Includes a generated payload fragment, registers the service, App Paths, shortcuts and optional auto-start. |
| `harvest-payload.ps1` | Generates deterministic WiX components from the staged payload. |
| `build.ps1` | Canonical release build: tests, MSVC build, resource staging, manifest embedding, optional Authenticode signing, zip, Inno Setup and optional WiX MSI. |
| `app.manifest` | Shared PerMonitorV2, `asInvoker`, UTF-8 manifest. Embedded by `build.ps1` when `mt.exe` is present. |
| `aegis.ico` | Compatibility copy kept beside the installer script. The canonical icon is `resources/branding/aegis.ico`; edit only the canonical file. |

## Payload layout

`build.ps1` maps Cargo targets to product names:

```text
dist/payload/
  aegis.exe              <- asc-cli / aegis (fallback asc)
  aegis-gui.exe          <- asc-gui
  AegisService.exe       <- asc-service / AegisService (fallback ASCService)
  AegisTray.exe          <- asc-tray / AegisTray (fallback ASCTray)
  README.txt
  RESOURCE-MANIFEST.json
  RESOURCE-MANIFEST.sha256
  docs/
    WINDOWS.md  BUILD.md  RELEASE.md  PACKAGING.md  LICENSE  NOTICE
  branding/
    aegis.ico  aegis-*.png
  Language/ Config/ Update/ Database/ rules/ skin/
  Surfing Protection/...
```

The mapping is read from `cargo metadata`; only the destination names are fixed.
If a crate's bin target changes, `build.ps1` follows it automatically. The CLI is
still exposed as `aegis` and the GUI as `aegis-gui`.

## Build

Prerequisites on Windows x64:

- Rust stable with `x86_64-pc-windows-msvc`
  (`rustup target add x86_64-pc-windows-msvc`);
- Visual Studio Build Tools with the C++ workload, from a Developer PowerShell;
- Inno Setup 6 for the setup EXE;
- Windows SDK for `mt.exe` and optional `signtool.exe`;
- WiX v4 (`wix.exe`) only for `-BuildWix`.

```powershell
# Release payload + Inno installer
.\packaging\windows\build.ps1 -Configuration Release

# Development payload without an installer
.\packaging\windows\build.ps1 -SkipInstaller

# Portable zip only
.\packaging\windows\build.ps1 -SkipInstaller -SkipTests

# Optional MSI
.\packaging\windows\build.ps1 -BuildWix

# Optional Authenticode signing
$env:AEGIS_CERT = 'C:\secrets\aegis-signing.pfx'
$env:AEGIS_CERT_PASSWORD = '...'
$env:AEGIS_TIMESTAMP_URL = 'http://timestamp.digicert.com'
.\packaging\windows\build.ps1 -RequireSigning
```

Outputs:

```text
dist/aegis-care-1.0.0/                       package tree
dist/aegis-care-1.0.0-win64.zip              portable archive
dist/aegis-care-1.0.0-win64-setup.exe        Inno Setup installer
dist/aegis-care-1.0.0-win64.msi              optional WiX MSI
dist/BUILD-INFO.json
dist/SHA256SUMS
dist/sbom/cargo-metadata.json
dist/sbom/cargo-tree.txt
```

`AEGIS_CERT` may be a PFX path or a 40-hex certificate-store thumbprint. Signing
is skipped when it is unset; CI does not require secrets. `build.ps1` never
installs a toolchain, Visual Studio, Inno Setup, WiX or SDK components.

## Install, upgrade and uninstall

Administrator rights are required.

```powershell
# Silent install
.\aegis-care-1.0.0-win64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART

# Service status
sc.exe query AegisCareService

# Uninstall (Settings > Apps or the uninstaller)
& "$env:ProgramFiles\AegisCare\unins000.exe" /VERYSILENT
```

The installer:

- installs to `%ProgramFiles%\AegisCare`;
- creates Start Menu and optional Desktop/Quick Launch shortcuts;
- writes `HKLM\Software\AegisCare` metadata and App Paths entries for
  `aegis-gui.exe` and `aegis.exe`;
- optionally writes `HKCU\...\Run\AegisCare` for `AegisTray.exe /autorun`;
- registers `AegisCareService` with `sc.exe` and starts it when requested;
- writes an uninstall entry and removes its own files and service on uninstall;
- **never** deletes `%APPDATA%\AegisCare`, `%LOCALAPPDATA%\AegisCare`,
  `%USERPROFILE%\Documents\AegisCare` or `{app}\resources\local`.

There is no IObit key, service, directory or path anywhere in the installers.
The uninstaller only removes what setup installed.

## Service lifecycle

```powershell
sc.exe query AegisCareService
sc.exe qc    AegisCareService
sc.exe start AegisCareService
sc.exe stop  AegisCareService
sc.exe delete AegisCareService
```

Start type can be changed with `sc.exe config AegisCareService start= auto|demand|disabled`.
The service binary also accepts:

```powershell
& "$env:ProgramFiles\AegisCare\AegisService.exe" --install
& "$env:ProgramFiles\AegisCare\AegisService.exe" --uninstall
& "$env:ProgramFiles\AegisCare\AegisService.exe" --console
```

`AegisService.exe` runs as `LocalSystem` by default so machine-wide maintenance
can be scheduled. The GUI and tray run as the interactive user (`asInvoker`);
do not mark them `requireAdministrator`.

## Signing

Release builds should be signed and timestamped. The installer and MSI accept
the standard `signtool` flow described in `docs/RELEASE.md`. Optional Inno
uninstaller signing placeholders are at the top of `aegis-care.iss`.

Never commit a PFX, password, token or private key. Release CI publishes
unsigned artifacts unless a distributor supplies their own signing identity.

## Verification

```powershell
Get-FileHash -Algorithm SHA256 .\dist\aegis-care-1.0.0-win64.zip
Get-Content .\dist\SHA256SUMS
Get-AuthenticodeSignature .\dist\aegis-care-1.0.0-win64-setup.exe
```

## Common failures

| Message | Action |
|---|---|
| `Rust target ... is not installed` | Run the printed `rustup target add ...` command. |
| `link.exe` / `cargo build failed` | Open a Visual Studio Developer PowerShell or install the C++ build tools. |
| `Inno Setup 6 ISCC.exe was not found` | Install Inno Setup or pass `-SkipInstaller`. |
| `resources/branding/aegis.ico is missing` | Add the brand assets or pass `-AllowMissingBranding` for development. |
| `signtool.exe was not found` | Install the Windows SDK or unset `AEGIS_CERT`. |
| `Clean-room gate failed` | Remove the matching file; the package must contain only AegisCare assets. |
| `Manifest resource is missing/hash mismatch` | Re-run `cargo run -p xtask -- stage-resources`; do not edit `resources/manifest.json`. |
| `Missing executable targets` | Build all four core crates or use `-AllowMissingBins` for development only. |
