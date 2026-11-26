# Building AegisCare

AegisCare 1.0.0 is an offline system-care application for Windows, Linux and
macOS. Clean, optimize and protect — with no licence key, activation, trial,
account, telemetry or bundled advertising.

| Item | Value |
|---|---|
| Product | AegisCare |
| Version | `1.0.0` |
| Tag | `v1.0.0` |
| Package | `aegis-care-1.0.0` |
| Binaries | `aegis`, `aegis-gui`, `AegisService`, `AegisTray` |
| Tagline | Clean · Optimize · Protect |

The workspace contains the `asc-*` engine crates for compatibility. Packaging
maps their bin targets to the product names above, so the internal crate names
do not appear in an installed application.

## Quick start

```sh
cargo test --workspace --locked
scripts/package.sh                 # host package: build-linux or build-macos
```

Windows:

```powershell
.\packaging\windows\build.ps1 -Configuration Release
```

## Prerequisites

The workspace targets Rust **1.82 or newer** (edition 2021); the locked
dependency graph may require a newer stable compiler. Record `rustc --version`
in release notes.

### Linux

```sh
rustup toolchain install stable
rustup component add rustfmt clippy
sudo apt install build-essential pkg-config \
  libx11-dev libxcb1-dev libxkbcommon-dev libwayland-dev \
  libxrandr-dev libxi-dev libxcursor-dev
```

### Windows

- Rust stable `x86_64-pc-windows-msvc`;
- Visual Studio Build Tools with “Desktop development with C++”, run from a
  Developer PowerShell;
- Inno Setup 6 for the setup EXE;
- Windows SDK for `mt.exe` and optional `signtool.exe`;
- WiX v4 only for the optional MSI.

### macOS

- Xcode Command Line Tools (`lipo`, `sips`, `iconutil`, `codesign`, `ditto`);
- both Rust targets for a universal build:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
```

Build scripts never install toolchains, SDKs or system packages. If something
is missing they print the exact command and stop.

## Development builds

```sh
cargo build --workspace
cargo test --workspace
cargo run -p xtask -- check          # fmt + tests
cargo run -p xtask -- check --clippy # fmt + clippy + tests
cargo run -p xtask -- doctor
```

The CLI exposes `aegis` as its primary bin target (with an `asc` compatibility
alias):

```sh
cargo run -p asc-cli -- scan --json
AEGIS_INSTALL_DIR=./resources ./target/debug/aegis scan --json
```

## Resource staging and brand assets

Resources are generated from original AegisCare content:

```sh
cargo run -p xtask -- stage-resources
scripts/stage-resources.sh --check
```

`resources/manifest.json` records the size and SHA-256 of every staged file.
Packaging copies only manifest-listed files, verifies each hash and excludes
`resources/local/`.

Branding lives in `resources/branding/`. The generated files are listed in
`resources/manifest.json`; installers and bundles additionally read the
canonical ICO/ICNS directly at build time:

| File | Use |
|---|---|
| `aegis.ico` | Windows installer, shortcuts, uninstall entry |
| `aegis.icns` | macOS bundle (generated from the 1024 px PNG when absent) |
| `aegis-16.png` … `aegis-512.png` | Linux hicolor icons, window icon |
| `aegis-1024.png` | master artwork and macOS icon generation |
| `manifest.json` | brand source/size/hash metadata |

The logo is drawn in-app with egui shapes; the PNG/ICO/ICNS files are for the
window icon, installers, desktop entries and bundles. Do not recolour or redraw
them in packaging scripts.

## Runtime paths and offline model

The application is local-first. It does not contact a licence server, activation
service, account API, advertising feed or telemetry endpoint. No model or rule
data is downloaded at runtime; everything needed is in the package.

| Item | Windows | macOS | Linux |
|---|---|---|---|
| Install | `%ProgramFiles%\AegisCare` | `/Applications/AegisCare.app` | `/opt/aegiscare` |
| Config/user data | `%APPDATA%\AegisCare` | `~/Library/Application Support/AegisCare` | `~/.config/aegiscare` |
| Local cache | `%LOCALAPPDATA%\AegisCare` | `~/Library/Caches/AegisCare` | `~/.cache/aegiscare` |
| CLI | `aegis.exe` | `Contents/MacOS/aegis` | `aegis` (`~/.local/bin/aegis`) |

Useful development overrides:

| Variable | Meaning |
|---|---|
| `AEGIS_INSTALL_DIR` | Resource/install root (`ASC_INSTALL_DIR` is accepted as an alias). A relative value is resolved against the current directory. |
| `ASC_ROOT` | Isolated writable data root for tests on non-Windows hosts. |

Example isolated run:

```sh
AEGIS_INSTALL_DIR=./resources ASC_ROOT="$PWD/target/aegis-root" \
  ./target/debug/asc scan --json
```

Packaged builds resolve resources from their install root. On Linux the AppRun
script sets `AEGIS_INSTALL_DIR` to the AppDir resource directory; on macOS the
resources are under `Contents/Resources`. The GUI creates the user data
directory on first run. Uninstallers never delete it.

## Linux package

```sh
scripts/build-linux.sh
scripts/build-linux.sh --skip-tests --no-appimage
```

Outputs:

```text
dist/aegis-care-1.0.0-linux-x86_64/          tree for /opt/aegiscare
dist/aegis-care-1.0.0-linux-x86_64.tar.gz
dist/AegisCare.AppDir/                       AppImage-style staging
dist/aegis-care-1.0.0-linux-x86_64.AppImage  when appimagetool is present
```

The staged tree contains the four binaries, resources, `aegis-care.desktop`,
hicolor icons, AppStream metadata, the systemd `--user` unit and `install.sh`:

```sh
cd dist/aegis-care-1.0.0-linux-x86_64
sudo ./install.sh --staged .
# or without sudo:
./install.sh --staged . --user
```

Service:

```sh
systemctl --user daemon-reload
systemctl --user enable --now aegiscare.service
systemctl --user status aegiscare.service
```

## Windows package

```powershell
.\packaging\windows\build.ps1 -Configuration Release
.\packaging\windows\build.ps1 -SkipInstaller
.\packaging\windows\build.ps1 -BuildWix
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

The installer uses `%ProgramFiles%\AegisCare`, registers `AegisCareService` and
preserves `%APPDATA%\AegisCare` on uninstall. See `docs/WINDOWS.md`.

A Linux MinGW cross-build is available for smoke testing:

```sh
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64
scripts/build-windows-gnu.sh
```

It is unsigned, cannot run Windows tests and must not be published as the
primary Windows artifact.

## macOS package

```sh
scripts/build-macos.sh
scripts/build-macos.sh --arch arm64
scripts/build-macos.sh --dmg
```

Outputs:

```text
dist/aegis-care-1.0.0-macos-universal/AegisCare.app
dist/aegis-care-1.0.0-macos-universal.zip
dist/aegis-care-1.0.0-macos-universal.dmg     (with --dmg)
```

The bundle layout is `AegisCare.app/Contents/{MacOS,Resources}` with an
`Info.plist` from `packaging/macos/Info.plist.in`. The optional tray LaunchAgent
is `packaging/macos/io.github.aegiscare.tray.plist`.

Signing and notarization are optional placeholders:

```sh
AEGIS_SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" \
  scripts/build-macos.sh
AEGIS_NOTARY_PROFILE=aegis-notary scripts/build-macos.sh
```

No secret is required for unsigned development builds.

## CI matrix

`.github/workflows/ci.yml` runs:

| Job | What it does |
|---|---|
| Linux lint | `cargo fmt`, `cargo clippy`, shell/XML/plist validation, resource manifest check, install-identity check |
| Linux package | tests, `scripts/build-linux.sh`, AppDir + tar.gz, artifact upload |
| Windows package | tests, `packaging/windows/build.ps1`, zip + setup EXE (+ MSI when WiX is available), artifact upload |
| macOS package | tests, universal `scripts/build-macos.sh`, zip, artifact upload |

No repository secret is needed. Optional signing keys are read from environment
variables only.

## Diagnostics and troubleshooting

```sh
cargo run -p xtask -- doctor
```

**Missing Rust target** — run the printed `rustup target add …` command.

**Linux GUI link errors** — install the X11/Wayland development packages listed
above.

**Windows `link.exe` not found** — use a Visual Studio Developer PowerShell.

**Inno Setup not found** — install Inno Setup 6 or pass `-SkipInstaller`.

**macOS cross target fails** — install Xcode Command Line Tools and both Apple
Rust targets; universal builds must run on macOS.

**Icon warnings** — add `resources/branding/aegis.ico` (Windows),
`aegis-1024.png` (macOS generation) and `aegis-*.png` (Linux). Releases should
not ship without them.

**Manifest hash mismatch** — re-run `cargo run -p xtask -- stage-resources`;
never hand-edit `resources/manifest.json`.
