# Cross-Platform Support

AegisCare compiles and runs natively across **Windows**, **Linux**, and **macOS** without Electron, telemetry SDKs, or proprietary drivers.

---

## Capability Matrix

| Area | Windows 10/11 (x64) | Linux (x86_64 / ARM64) | macOS (Universal) |
|---|---|---|---|
| **Junk & Dev Caches** | OS temp, browser caches, shader caches, dumps, dev toolchains | `~/.cache`, `/tmp`, Trash, `journalctl` vacuum, `apt`/`dnf`/`pacman`/`zypper`/`apk`, Docker/Podman, inode alerts | `~/Library/Caches`, `~/Library/Logs`, Xcode `DerivedData`, Homebrew, `tmutil` snapshots |
| **Registry & Config** | Native `advapi32` scan, `.reg` backup, slack estimation | Safe stub/config audit | Safe stub/config audit |
| **Process Manager** | Native PID/CPU/RAM tree, denylists, working-set clean | `/proc` PID/PPID hierarchy, open listening socket ports, I/O, denylists | Native process tree, `kernel_task`/`launchd` protection |
| **Startup Manager** | Run / RunOnce / Scheduled Tasks / Services + 64/32-bit `StartupApproved` | XDG `.desktop` autostart, systemd user units, crontab audit | `LaunchAgents` & `LaunchDaemons` |
| **Disk & Network** | `EmptyWorkingSet`, `defrag`/`Optimize-Volume` (SSD TRIM-only), `ipconfig /flushdns` | `fstrim` (strict SSD TRIM-only), `e4defrag`, `smartctl`/`nvme`, `resolvectl`, reversible `sysctl` BBR profiles | `dscacheutil` + `mDNSResponder`, SMART/disk checks |
| **Security Posture** | Windows Defender, Firewall, UAC posture | `ufw`/`nftables`, AppArmor/SELinux, SSH hardening, `/etc/ld.so.preload` audit | Gatekeeper (`spctl`), SIP, FileVault posture |
| **Browser Privacy** | Chrome, Edge, Brave, Opera, Vivaldi, Firefox | Native + Flatpak/Snap Chrome, Chromium, Brave, Firefox, Vivaldi, Opera | Chrome, Edge, Brave, Arc, Firefox, Safari |
| **Package/Driver Updates** | `winget`, `choco`, `scoop`, `pnputil`, `pip`, `npm`, `cargo`, `rustup`, `go` | `apt`, `dnf`, `pacman`, `zypper`, `flatpak`, `snap`, `fwupdmgr`, `dkms`, `pip`, `npm`, `cargo`, `rustup`, `go` | `brew`, `mas`, `softwareupdate`, `pip`, `npm`, `cargo`, `rustup`, `go` |
| **Service & Tray** | Windows SCM (`AegisService.exe`) & Win32 tray (`AegisTray.exe`) | systemd / XDG service & tray | launchd agent & macOS menu bar tray |

---

## Verification Transparency

- **Linux (`x86_64`)**: Continuously verified locally and in CI (`696 / 696` tests passing, 15/15 GUI headless steps passing across Dark and Light themes).
- **Windows & macOS**: Built and tested on `windows-latest` and `macos-latest` runners via GitHub Actions CI and Release workflows, with non-SQLite Windows crates cross-checked on Linux.
