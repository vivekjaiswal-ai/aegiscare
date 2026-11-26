# macOS packaging

AegisCare 1.0.0 for macOS 11 or later, universal (arm64 + x86_64).

| Item | Value |
|---|---|
| Bundle | `/Applications/AegisCare.app` |
| Bundle id | `io.github.aegiscare` |
| Executable | `Contents/MacOS/aegis-gui` |
| Helpers | `Contents/MacOS/aegis`, `AegisService`, `AegisTray` |
| Resources | `Contents/Resources/` (`Language`, `Config`, `rules`, docs) |
| User data | `~/Library/Application Support/AegisCare` |
| Icon | `Contents/Resources/aegis.icns` from `resources/branding/` |
| Optional tray | `LaunchAgents/io.github.aegiscare.tray.plist` |

No licence key, activation, account, trial or network service is required.

## Bundle layout

```text
AegisCare.app/
  Contents/
    Info.plist
    PkgInfo
    MacOS/
      aegis-gui
      aegis
      AegisService
      AegisTray
      Language/ Config/ rules/ ...     resource mirror for install-root lookup
    Resources/
      aegis.icns
      Language/
      Config/
      Update/
      Database/
      rules/
      skin/
      Surfing Protection/
      RESOURCE-MANIFEST.json
      RESOURCE-MANIFEST.sha256
      branding/
      docs/
```

The binaries are built for both Apple architectures and merged with `lipo`.
The resource manifest is verified before copying, so only AegisCare-authored
resources are bundled. Resources are installed in the standard
`Contents/Resources` folder and mirrored beside `Contents/MacOS` because the
runtime resolves its install root from the executable directory.

## Build

`scripts/build-macos.sh` must run on macOS (it uses `lipo`, `sips`, `iconutil`,
`codesign`, `ditto` and `hdiutil`). Install both Rust targets first:

```sh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
scripts/build-macos.sh
```

Outputs:

```text
dist/aegis-care-1.0.0-macos-universal/AegisCare.app
dist/aegis-care-1.0.0-macos-universal.zip
dist/aegis-care-1.0.0-macos-universal.dmg     (with --dmg)
dist/BUILD-INFO.json
dist/SHA256SUMS
```

Options: `--arch universal|arm64|x64`, `--skip-tests`, `--skip-build`, `--no-zip`,
`--dmg`. The zip contains `AegisCare.app`, `LaunchAgents/` and `README.txt`. The
script generates `aegis.icns` from `resources/branding/aegis-1024.png` with
`sips`/`iconutil` when the icns file is not checked in.

## Signing and notarization placeholders

Signing is optional and skipped when no identity is configured:

```sh
AEGIS_SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" \
  scripts/build-macos.sh

AEGIS_SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" \
AEGIS_NOTARY_PROFILE="aegis-notary" \
  scripts/build-macos.sh
```

The notary profile is created once with:

```sh
xcrun notarytool store-credentials aegis-notary \
  --apple-id "you@example.com" --team-id TEAMID --password "app-specific-password"
```

The script signs every helper binary and the bundle with hardened runtime and a
timestamp, submits the zip with `notarytool --wait`, staples the ticket and
validates with `spctl`. It never stores credentials in the repository and never
requires them for an unsigned development build.

## Install

```sh
open dist/aegis-care-1.0.0-macos-universal/AegisCare.app
# or drag AegisCare.app to /Applications
```

CLI:

```sh
/Applications/AegisCare.app/Contents/MacOS/aegis scan --json
AEGIS_INSTALL_DIR=/Applications/AegisCare.app/Contents/Resources \
  /Applications/AegisCare.app/Contents/MacOS/aegis scan --json
```

## Optional tray LaunchAgent

The tray is not installed automatically. To start it at login:

```sh
mkdir -p ~/Library/LaunchAgents
cp dist/aegis-care-1.0.0-macos-universal/LaunchAgents/io.github.aegiscare.tray.plist \
  ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) \
  ~/Library/LaunchAgents/io.github.aegiscare.tray.plist
```

Remove it with `launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/io.github.aegiscare.tray.plist`.
