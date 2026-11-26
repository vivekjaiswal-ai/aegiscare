# Linux packaging

AegisCare 1.0.0 for Linux x86_64/aarch64.

| Item | Value |
|---|---|
| Install directory | `/opt/aegiscare` |
| CLI link | `~/.local/bin/aegis` (plus `/usr/local/bin/aegis` on system installs) |
| Configuration | `~/.config/aegiscare` |
| Service | `aegiscare.service` (`systemd --user`, `ExecStart=/opt/aegiscare/AegisService --console`) |
| Desktop entry | `aegis-care.desktop` |
| AppStream id | `io.github.aegiscare` |
| Icons | hicolor `aegis` from `resources/branding/aegis-*.png` |

There is no licence key, activation, trial, account or online requirement.

## Files

| File | Role |
|---|---|
| `aegis-care.desktop` | Application launcher (`Exec=aegis-gui`, `Icon=aegis`). |
| `aegiscare.service` | systemd `--user` unit for the background service. |
| `AppRun` | AppImage entry point; sets `AEGIS_INSTALL_DIR` into the mounted AppDir. |
| `io.github.aegiscare.appdata.xml` | AppStream metadata for software centres. |

## Build

```sh
scripts/build-linux.sh                 # tests, build, tree, tar.gz, AppDir
scripts/build-linux.sh --skip-tests    # reuse CI test results
scripts/build-linux.sh --no-appimage   # skip appimagetool even if installed
```

Outputs:

```text
dist/aegis-care-1.0.0-linux-x86_64/          install tree
dist/aegis-care-1.0.0-linux-x86_64.tar.gz
dist/AegisCare.AppDir/                       AppImage-style staging tree
dist/aegis-care-1.0.0-linux-x86_64.AppImage  when appimagetool is installed
```

The AppDir is always produced. If `appimagetool` is absent the script warns and
leaves the staged tree; it never downloads or installs tooling.

## Install

```sh
# System installation (sudo needed for /opt and /usr/share)
scripts/install-linux.sh --staged dist/aegis-care-1.0.0-linux-x86_64

# Per-user installation without sudo
scripts/install-linux.sh --staged dist/aegis-care-1.0.0-linux-x86_64 --user

# Enable the user service
scripts/install-linux.sh --staged dist/aegis-care-1.0.0-linux-x86_64 --enable-service
```

The installer copies the tree to `/opt/aegiscare`, installs the desktop entry,
hicolor icons and AppStream metadata, places the systemd unit in
`/usr/lib/systemd/user` (or `~/.config/systemd/user` for `--user`), and links
`aegis`/`aegis-gui` into `~/.local/bin`. It never deletes `~/.config/aegiscare`.

The staged tree also contains its own `install.sh`, so a release tarball can be
installed without a repository checkout:

```sh
cd aegis-care-1.0.0-linux-x86_64
sudo ./install.sh --staged .
```

Manual service control:

```sh
systemctl --user daemon-reload
systemctl --user enable --now aegiscare.service
systemctl --user status aegiscare.service
systemctl --user disable --now aegiscare.service
```

## AppImage

`scripts/build-linux.sh` stages `dist/AegisCare.AppDir/` with:

```text
AegisCare.AppDir/
  AppRun
  aegis-care.desktop
  aegis.png
  usr/bin/{aegis,aegis-gui,AegisService,AegisTray}
  usr/lib/aegiscare/            resources (Language, Config, rules, ...)
  usr/share/applications/
  usr/share/icons/hicolor/
  usr/share/metainfo/
  usr/share/doc/aegiscare/
```

`AppRun` sets `AEGIS_INSTALL_DIR` to `usr/lib/aegiscare` before launching
`aegis-gui`, so the portable build does not depend on `/opt`.
