# AegisCare on Windows

Windows 10 1809 or later and Windows 11, x64.

| Item | Value |
|---|---|
| Product | AegisCare 1.0.0 |
| Package | `aegis-care-1.0.0` |
| Install directory | `%ProgramFiles%\AegisCare` |
| User data | `%APPDATA%\AegisCare` |
| Local cache | `%LOCALAPPDATA%\AegisCare` |
| Service | `AegisCareService` (`AegisService.exe`) |
| AppId | `{D18D87B6-7A5E-4B61-B97C-5F3BBF5C856A}` |
| Installer | Inno Setup 6 or WiX v4 MSI |

There is no licence key, activation, trial, PRO edition, advertising or online
account. All features are available offline and the installers contain only
AegisCare binaries and AegisCare-authored resources.

## Binaries

| Installed name | Cargo package / bin | Role |
|---|---|---|
| `aegis-gui.exe` | `asc-gui` | desktop application |
| `aegis.exe` | `asc-cli` / `aegis` (alias `asc`) | command line |
| `AegisService.exe` | `asc-service` / `AegisService` (alias `ASCService`) | scheduler, maintenance and local IPC |
| `AegisTray.exe` | `asc-tray` / `AegisTray` (alias `ASCTray`) | optional tray icon and notifications |

`packaging/windows/build.ps1` reads `cargo metadata` and maps the current bin
targets to these names. No crate rename is required while the engine keeps its
`asc-*` compatibility names.

## Build

Prerequisites:

- Rust stable with the MSVC target
  (`rustup target add x86_64-pc-windows-msvc`);
- Visual Studio Build Tools with the C++ workload, from a Developer PowerShell;
- Inno Setup 6 for the setup EXE;
- Windows SDK for manifest embedding and optional signing;
- WiX v4 only for the MSI.

```powershell
# payload, zip and Inno Setup installer
.\packaging\windows\build.ps1 -Configuration Release

# payload and zip only
.\packaging\windows\build.ps1 -SkipInstaller

# optional WiX MSI
.\packaging\windows\build.ps1 -BuildWix

# development payload without brand-icon enforcement
.\packaging\windows\build.ps1 -SkipInstaller -AllowMissingBranding
```

Outputs:

```text
dist/aegis-care-1.0.0\                       package tree
dist/aegis-care-1.0.0-win64.zip              portable archive
dist/aegis-care-1.0.0-win64-setup.exe        Inno Setup installer
dist/aegis-care-1.0.0-win64.msi              optional WiX MSI
dist/BUILD-INFO.json
dist/SHA256SUMS
dist/sbom/
```

The script also runs `cargo test --workspace --locked` unless `-SkipTests` is
passed, stages original resources through `xtask`, verifies every manifest
SHA-256, embeds `packaging/windows/app.manifest` with `mt.exe` when available
and writes an SBOM inventory. It never installs a toolchain, IDE or installer
builder.

## Install

Administrator rights are required.

```powershell
.\aegis-care-1.0.0-win64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

The installer:

- installs to `%ProgramFiles%\AegisCare`;
- creates Start Menu, optional Desktop and optional Quick Launch shortcuts;
- writes `HKLM\Software\AegisCare` metadata and `App Paths` entries for
  `aegis-gui.exe` and `aegis.exe`;
- optionally writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AegisCare`
  = `"<install>\AegisTray.exe" /autorun`;
- registers and starts `AegisCareService` when the service task is selected;
- creates an uninstall entry, and removes only its own files and service.

There is no IObit registry key, service name, install directory or data path in
the installer, uninstaller or application package.

### Uninstall and user data

```powershell
& "$env:ProgramFiles\AegisCare\unins000.exe" /VERYSILENT
# or Settings > Apps > AegisCare > Uninstall
```

Uninstall stops and deletes `AegisCareService`, closes tray/GUI/CLI processes and
removes installed program files. It preserves:

- `%APPDATA%\AegisCare` — settings, exclusions, logs, rescue backups;
- `%LOCALAPPDATA%\AegisCare` — caches and crash reports;
- `%USERPROFILE%\Documents\AegisCare` — user rescue exports;
- `{app}\resources\local` — optional user overrides.

These paths are never in `[UninstallDelete]` or in an MSI `RemoveFile` list.
Deleting them is the user's decision.

## Service

```powershell
sc.exe query AegisCareService
sc.exe qc    AegisCareService
sc.exe start AegisCareService
sc.exe stop  AegisCareService
sc.exe delete AegisCareService
```

Change start type:

```powershell
sc.exe config AegisCareService start= auto      # boot
sc.exe config AegisCareService start= demand    # on demand
sc.exe config AegisCareService start= disabled
```

The service binary exposes the same controls:

```powershell
& "$env:ProgramFiles\AegisCare\AegisService.exe" --install
& "$env:ProgramFiles\AegisCare\AegisService.exe" --uninstall
& "$env:ProgramFiles\AegisCare\AegisService.exe" --console
& "$env:ProgramFiles\AegisCare\AegisService.exe" --once
```

`--console` runs the scheduler and IPC loop in the foreground for debugging;
`--once` evaluates one maintenance tick and exits. Use `--install`/`--uninstall`
from an elevated prompt.

The installer registers the service as `LocalSystem` so machine-wide scheduled
care can run while no user is signed in. The GUI and tray remain per-user
processes and never run elevated.

## Elevation

`app.manifest` requests `asInvoker` for all four executables. Do not change it to
`requireAdministrator`: per-user settings, tray integration and drag/drop break
when the GUI runs with an administrator token.

- setup and MSI run elevated;
- the service is started by the Service Control Manager;
- machine-wide fixes are delegated to the service;
- an explicitly elevated helper may be started with `ShellExecuteEx` and
  `lpVerb = "runas"` after user consent.

User settings are written under `%APPDATA%`; machine state is written only by
the installer or the service.

## Signing

Authenticode signing is recommended for public releases. Unsigned builds trigger
SmartScreen and may be quarantined by antivirus products.

```powershell
$env:AEGIS_CERT = 'C:\secrets\aegis-signing.pfx'
$env:AEGIS_CERT_PASSWORD = '...'
$env:AEGIS_TIMESTAMP_URL = 'http://timestamp.digicert.com'
.\packaging\windows\build.ps1 -RequireSigning
```

`AEGIS_CERT` may be a PFX path or a 40-hex certificate-store thumbprint.
`build.ps1` signs the payload executables, then the installer/MSI, verifies each
with `signtool verify /pa /v` and timestamps with RFC 3161. Inno's embedded
uninstaller signing placeholders are in `packaging/windows/aegis-care.iss`.

CI does not require secrets; unsigned artifacts are built when `AEGIS_CERT` is
unset. Never commit a PFX, password, token or private key.

## Resources and overrides

`build.ps1` reads `resources/manifest.json`, verifies each SHA-256 and copies
only listed files into the payload. The installed layout puts resources at the
install root (`Language`, `Config`, `Update`, `Database`, `rules`, `skin`,
`Surfing Protection`).

Runtime overrides:

```powershell
$env:AEGIS_INSTALL_DIR = "$env:ProgramFiles\AegisCare"
$env:ASC_ROOT = "$env:TEMP\aegis-profile"
& "$env:ProgramFiles\AegisCare\aegis.exe" scan --json
```

Use a separate `ASC_ROOT` for tests so scan caches and backups do not touch a
real profile. `resources/local` is optional user-owned data and is never
packaged.

## Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| `Rust target ... is not installed` | Missing MSVC target | Run the printed `rustup target add x86_64-pc-windows-msvc`. |
| `link.exe not found` / LNK1104 | Not in a Developer PowerShell | Open “x64 Native Tools Command Prompt” or install VS Build Tools C++. |
| `Inno Setup 6 ISCC.exe was not found` | Inno missing | Install Inno Setup 6 or pass `-SkipInstaller`. |
| `aegis.ico is missing` | Brand assets absent | Add `resources/branding/aegis.ico`; development builds may pass `-AllowMissingBranding`. |
| `signtool.exe was not found` | Windows SDK missing | Install the SDK signing tools or unset `AEGIS_CERT`. |
| Service create fails `5` | Not elevated | Run setup or `sc.exe` from an administrator prompt. |
| Service create fails `1073` | Service already exists | Stop and delete `AegisCareService`, then retry. |
| Service start fails `1053` | Binary did not report running in time | Run `AegisService.exe --console`, inspect logs and dependencies. |
| Files cannot be replaced | Tray/GUI/CLI/service running | Close them; setup stops the service and offers retry/reboot. |
| Missing language strings | Resource root is wrong | Set `AEGIS_INSTALL_DIR` to `%ProgramFiles%\AegisCare` or reinstall. |
| `Manifest resource is missing/hash mismatch` | Staged resources are stale | Run `cargo run -p xtask -- stage-resources` and rebuild. |
| SmartScreen blocks setup | Unsigned build | Sign and timestamp the installer; do not tell users to disable SmartScreen. |

## Security notes

- The service binary directory should be writable only by Administrators and
  SYSTEM.
- Do not add broad Defender exclusions; use narrow test-only exclusions.
- Named-pipe IPC does not normally create firewall prompts.
- The application does not download or execute language packs, skins, models or
  rules at runtime.
- No security control (UAC, Defender, firewall, SMB signing) is disabled as an
  “optimization”.
