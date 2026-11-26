# Installation and Quick Start

## Option 1: Download Pre-Built Releases (Recommended)

Every tagged release on [**GitHub Releases**](https://github.com/vivekjaiswal-ai/aegiscare/releases) publishes three artifact formats for each OS:

| Platform | Standalone Native Binaries | Portable Package | Native Installer / Bundle |
|---|---|---|---|
| **Windows 10/11 (x64)** | `aegis-gui-win64.exe`, `aegis-cli-win64.exe` | `aegis-care-<ver>-win64.zip` | `aegis-care-<ver>-win64-setup.exe` |
| **Linux (x86_64)** | `aegis-gui-linux-x86_64`, `aegis-cli-linux-x86_64` | `aegis-care-<ver>-linux-x86_64.AppImage` | `aegis-care-<ver>-linux-x86_64.tar.gz` |
| **macOS (Universal)** | `aegis-gui-macos-universal`, `aegis-cli-macos-universal` | `aegis-care-<ver>-macos-universal.zip` | `aegis-care-<ver>-macos-universal.dmg` |

### Verify Downloads

```bash
sha256sum -c SHA256SUMS-*
```

### Running Portable Packages
- **Windows (`.zip`)**: Extract anywhere and run `aegis-gui.exe` or `aegis.exe`.
- **Linux (`.AppImage`)**:
  ```bash
  chmod +x aegis-care-*-linux-x86_64.AppImage
  ./aegis-care-*-linux-x86_64.AppImage
  ```
- **macOS (`.zip` / `.dmg`)**: Extract or mount `AegisCare.app` and drag to `/Applications` or run in place.

---

## Option 2: Build from Source

### Prerequisites
- **Rust 1.82+** (`rustup toolchain install stable`)
- **Linux**:
  ```bash
  sudo apt install build-essential pkg-config \
    libx11-dev libxcb1-dev libxkbcommon-dev libwayland-dev \
    libxrandr-dev libxi-dev libxcursor-dev
  ```
- **Windows**: Visual Studio Build Tools (*Desktop development with C++*) and Inno Setup 6 (for installer packaging)
- **macOS**: Xcode Command Line Tools (`aarch64-apple-darwin` and `x86_64-apple-darwin` targets for universal builds)

### Compile & Launch

```bash
git clone https://github.com/vivekjaiswal-ai/aegiscare.git
cd aegiscare

# Build release binaries
cargo build --release --workspace

# Launch the Desktop GUI
cargo run --release -p asc-gui

# Or run the CLI (dry-run by default)
./target/release/aegis doctor
./target/release/aegis scan --dry-run
```

### Safe Isolated Sandbox Testing (Zero Host Changes)

```bash
ASC_ROOT=$PWD/fixtures/windows-root \
ASC_INSTALL_DIR=$PWD/fixtures/windows-root/install \
  cargo run -p asc-cli -- scan --dry-run --json
```
