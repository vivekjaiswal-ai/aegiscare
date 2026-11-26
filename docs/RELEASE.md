# Releasing AegisCare

This is the release contract for AegisCare. A release is a coordinated
Windows/macOS/Linux build of the same version, with one package identity, one
set of checksums and one clean-room asset policy.

> AegisCare is free and fully offline. A release contains no licence key,
> activation server, trial state, account requirement, advertising, telemetry or
> runtime download of models/rules. Every feature is available to everyone.

## 1. Versioning

The canonical version is `[workspace.package].version` in `Cargo.toml`
(currently `1.0.0`). Packaging reads it unless `--version` is passed.

| Artifact | Value |
|---|---|
| Cargo workspace | `1.0.0` |
| Git tag | `v1.0.0` |
| Package | `aegis-care-1.0.0` |
| Inno `AppVersion` | `1.0.0` |
| Inno `VersionInfoVersion` | `1.0.0.0` |
| WiX `Package/@Version` | `1.0.0` |
| macOS `CFBundleShortVersionString` | `1.0.0` |

Rules:

- installer/MSI versions must be numeric (`x.y.z` or `x.y.z.w`), with no
  `-beta`, `+build` or date suffix;
- bump `Cargo.toml`, update `Cargo.lock`, commit, tag `v<version>`, then build;
- the release workflow rejects a tag that does not match `Cargo.toml`;
- never rebuild or replace a published version with different contents.

## 2. Artifacts

A complete release has:

```text
aegis-care-<ver>-win64-setup.exe        Inno Setup installer
aegis-care-<ver>-win64.zip              Windows portable payload
aegis-care-<ver>-win64.msi              optional WiX MSI
aegis-care-<ver>-win64-gnu.zip          optional MinGW smoke build
aegis-care-<ver>-macos-universal.zip    AegisCare.app (arm64 + x86_64)
aegis-care-<ver>-macos-universal.dmg    optional macOS disk image
aegis-care-<ver>-linux-x86_64.tar.gz    /opt/aegiscare install tree
aegis-care-<ver>-linux-x86_64.AppImage  optional AppImage
SHA256SUMS                              checksums for every asset
BUILD-INFO-*.json                       per-platform build metadata
BUILD.md, WINDOWS.md, RELEASE.md        shipped documentation
sbom/cargo-metadata.json                dependency inventory
sbom/cargo-tree.txt                     resolved dependency tree
```

The Windows MinGW artifact is a smoke build: unsigned, not Windows-tested and
never the primary Windows download. The macOS artifact must contain both
architectures (`lipo -info AegisCare.app/Contents/MacOS/aegis-gui`).

## 3. Pre-release checklist

Version and source:

- [ ] `Cargo.toml` version is final and committed; `Cargo.lock` is current.
- [ ] `cargo build --workspace --locked` succeeds.
- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes.
- [ ] `cargo test --workspace --locked` passes on Linux, Windows and macOS.
- [ ] `scripts/stage-resources.sh --check` passes.
- [ ] No `resources/local/` content or build output is committed.
- [ ] `resources/branding/aegis.ico` and the PNG set are present; macOS can
      generate `aegis.icns` from `aegis-1024.png`.

Channel checks:

- [ ] No licence, activation, trial, PRO badge, promo feed, account or
      subscription code path exists in the packaged application.
- [ ] No network access is required for first run, scanning or fixing.
- [ ] No model, rules, language pack or update is downloaded at runtime.
- [ ] All four product binaries exist with the expected names:
      `aegis`, `aegis-gui`, `AegisService`, `AegisTray`.

Windows:

- [ ] Setup installs to `%ProgramFiles%\AegisCare`.
- [ ] Shortcuts, App Paths and `HKLM\Software\AegisCare` are correct.
- [ ] `AegisCareService` registers, starts, stops and is removed on uninstall.
- [ ] Uninstall preserves `%APPDATA%\AegisCare`, `%LOCALAPPDATA%\AegisCare` and
      `{app}\resources\local`.
- [ ] No third-party installer key, service, directory or data path appears in
      the setup EXE, MSI or installed registry.

macOS:

- [ ] `AegisCare.app` launches from `/Applications`.
- [ ] `Info.plist` has `io.github.aegiscare`, version `1.0.0`, executable
      `aegis-gui` and icon `aegis.icns`.
- [ ] Helpers (`aegis`, `AegisService`, `AegisTray`) run and are universal.
- [ ] User data is written under `~/Library/Application Support/AegisCare`.
- [ ] Optional LaunchAgent starts only the tray and can be removed cleanly.
- [ ] Codesign/notarization/staple verify if distributing a signed build.

Linux:

- [ ] Tar tree installs to `/opt/aegiscare` and links `~/.local/bin/aegis`.
- [ ] Desktop entry, hicolor icons and AppStream metadata validate.
- [ ] `systemctl --user enable --now aegiscare.service` starts the service.
- [ ] AppDir/AppImage sets `AEGIS_INSTALL_DIR` and launches the GUI.
- [ ] User data is written under `~/.config/aegiscare` and survives reinstall.

General:

- [ ] `SHA256SUMS` verifies.
- [ ] `BUILD-INFO-*.json` records the commit, toolchain and signing state.
- [ ] SBOM/third-party notices are present.
- [ ] Draft release notes include install, verify and uninstall instructions.

## 4. Clean-room and brand policy

AegisCare is an independent open-source product. The following are release
blockers:

- any third-party product binary, installer, language catalogue, skin, icon,
  database, adblock list or decompiled source in `resources/` or an artifact;
- any vendor registry key, service name, install directory, data path or
  download endpoint in the installers or application;
- copied trade dress, logos or marketing copy;
- a package that requires a licence, activation or online account.

Allowed content is AegisCare-authored material or third-party material with a
redistribution-compatible licence recorded in `NOTICE` (and any generated
licence report shipped with the release).
`scripts/stage-resources.sh` and the Windows builder run a hash gate against the
read-only evidence tree and fail on an exact match. The only supported fix is
to remove the file, not to override the gate.

## 5. Build commands

```sh
# Linux
cargo test --workspace --locked
scripts/build-linux.sh --skip-tests --no-appimage

# macOS (on macOS, both targets installed)
cargo test --workspace --locked
scripts/build-macos.sh --skip-tests

# Windows (Developer PowerShell)
cargo test --workspace --locked
.\packaging\windows\build.ps1 -Configuration Release -SkipTests
```

CI runs the same commands on `ubuntu-latest`, `windows-latest` and
`macos-latest`. It requires no repository secrets.

## 6. Checksums

Generate and verify:

```sh
sha256sum -c SHA256SUMS
```

Windows:

```powershell
Get-Content .\SHA256SUMS | ForEach-Object {
  $hash, $file = $_ -split '  ', 2
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash.ToLower()
  if ($actual -ne $hash) { throw "checksum mismatch: $file" }
}
```

Verify the resource manifest inside a payload:

```sh
sha256sum -c RESOURCE-MANIFEST.sha256
```

Checksums prove integrity, not authorship. Publish signing identity and
verification commands when a distributor signs a build.

## 7. SBOM and third-party licences

The builders record Cargo's resolved package inventory and dependency tree under
`dist/sbom/`. This is an inventory, not a legal review. Recommended additions:

- CycloneDX via `cargo cyclonedx` (if installed);
- a licence report via `cargo about` or `cargo deny`;
- the project `LICENSE`, `NOTICE` and third-party notices in the payload.

Do not claim the Cargo inventory is a complete SBOM; state the tool, version and
scope used.

## 8. Signing and notarization

Signing is optional and must never be required to build or test. Artifacts are
unsigned when the signing environment is unset.

Windows:

```powershell
$env:AEGIS_CERT = 'C:\secrets\aegis-signing.pfx'
$env:AEGIS_CERT_PASSWORD = '...'
$env:AEGIS_TIMESTAMP_URL = 'http://timestamp.digicert.com'
.\packaging\windows\build.ps1 -RequireSigning
signtool verify /pa /v .\dist\aegis-care-1.0.0-win64-setup.exe
```

macOS:

```sh
AEGIS_SIGN_IDENTITY="Developer ID Application: Example (TEAMID)" \
AEGIS_NOTARY_PROFILE=aegis-notary \
  scripts/build-macos.sh
```

The macOS script signs each helper and the bundle with hardened runtime and a
timestamp, submits with `notarytool --wait`, staples the ticket and validates
with `spctl`. Linux artifacts are unsigned unless a distributor adds a
repository/signature layer.

Never commit a certificate, password, token or notary credential. Never sign an
artifact built from a different commit.

## 9. Publishing

`.github/workflows/release.yml` is the supported release path. On a `v*.*.*`
tag it:

1. verifies the tag matches `Cargo.toml`;
2. tests and packages Linux, Windows and macOS;
3. uploads per-platform artifacts;
4. merges checksums and build metadata;
5. creates a **draft** GitHub release with the artifacts and notes.

Review the draft:

- download every asset and verify checksums;
- install/uninstall on clean Windows 10/11, macOS 11+ and a current Linux
  distribution;
- confirm the service and user-data behavior on each platform;
- confirm no third-party asset is present;
- confirm `BUILD-INFO` commit and signing state;
- publish only after section 3 is complete.

If a release is wrong, do not overwrite the tag. Delete the draft or withdraw the
release, increment the version and publish again.

## 10. Post-release verification

- [ ] Download from the published URL, not the build machine.
- [ ] `sha256sum -c SHA256SUMS` passes.
- [ ] Windows setup installs and uninstalls; user data survives.
- [ ] macOS app opens from `/Applications`; signed builds pass Gatekeeper.
- [ ] Linux tar/AppImage runs and the systemd user service starts.
- [ ] The CLI reports the expected version and runs offline.
- [ ] No licence/activation prompt or network dependency is observed.
- [ ] Archive the artifacts, checksums, SBOM and build logs.

## 11. Rollback

1. Mark the draft/release as withdrawn; do not silently replace binaries.
2. If a third-party asset slipped in, remove the artifact immediately and treat
   it as a release blocker.
3. Document the root cause and add a regression check to staging or CI.
4. Increment the version and publish a fixed release with new checksums.
