//! Release packaging: build binaries, assemble `dist/aegis-care-<version>/`, zip.
//!
//! Clean-room rule: only original bundled resources are packaged. The
//! git-ignored `resources/local/` overlay contains user-owned files for local
//! testing and is always excluded.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::manifest::{ResourceManifest, MANIFEST_NAME};
use crate::staging::{stage_resources, StageOptions};
use crate::util::{
    command_exists, ensure_dir, is_executable, remove_dir_if_present, run_inherit, set_executable,
};
use crate::version::{package_version, Version};
use crate::zip::{write_zip, ZipFile};

#[derive(Debug, Clone, Default)]
pub struct PackageOptions {
    pub target: Option<String>,
    pub version: Option<String>,
    pub dist: Option<PathBuf>,
    pub skip_build: bool,
    pub no_stage: bool,
    pub no_zip: bool,
}

#[derive(Debug, Clone)]
pub struct PackageReport {
    pub version: String,
    pub target: Option<String>,
    pub package_dir: PathBuf,
    pub zip_path: Option<PathBuf>,
    pub zip_bytes: u64,
    pub binaries: Vec<String>,
    pub resource_files: usize,
    pub resource_bytes: u64,
}

pub fn package(root: &Path, options: &PackageOptions) -> Result<PackageReport> {
    let version = package_version(root, options.version.as_deref())?;
    let target = options.target.clone();
    if let Some(target) = &target {
        validate_target_name(target)?;
    }

    if let Some(target) = &target {
        if !options.skip_build {
            ensure_target_toolchain(target)?;
        }
    }

    if !options.skip_build {
        build_release(root, target.as_deref())?;
    }

    let artifact_dir = artifact_dir(root, target.as_deref());
    if !artifact_dir.is_dir() {
        bail!(
            "build artifacts not found at {}\n\
             run `cargo build --release{}` first or omit --skip-build",
            artifact_dir.display(),
            target
                .as_deref()
                .map(|triple| format!(" --target {triple}"))
                .unwrap_or_default()
        );
    }
    let binaries: Vec<PathBuf> = collect_binaries(&artifact_dir)
        .into_iter()
        .filter(|path| {
            matches!(
                path.file_name().and_then(|n| n.to_str()),
                Some(
                    "aegis"
                        | "aegis.exe"
                        | "aegis-gui"
                        | "aegis-gui.exe"
                        | "asc-gui"
                        | "asc-gui.exe"
                        | "AegisService"
                        | "AegisService.exe"
                        | "AegisTray"
                        | "AegisTray.exe"
                )
            )
        })
        .collect();
    if binaries.is_empty() {
        bail!(
            "no workspace binaries were found in {}\n\
             `asc-cli` has no `aegis` binary target; build the workspace or \
             pass --skip-build after building one",
            artifact_dir.display()
        );
    }

    if !options.no_stage {
        let report = stage_resources(&StageOptions {
            resources: &root.join("resources"),
            from_install: None,
            dry_run: false,
        })
        .context("staging original resources before packaging")?;
        eprintln!(
            "staged {} original resource files ({} bytes)",
            report.generated, report.bytes
        );
    }

    let dist_dir = options.dist.clone().unwrap_or_else(|| root.join("dist"));
    let package_name = format!("aegis-care-{version}");
    let package_dir = dist_dir.join(&package_name);
    ensure_dir(&dist_dir)?;
    remove_dir_if_present(&package_dir)?;
    ensure_dir(&package_dir)?;

    let mut packaged_binaries = Vec::new();
    for binary in &binaries {
        let name = binary
            .file_name()
            .and_then(|name| name.to_str())
            .context("binary has a non-UTF-8 name")?;
        let packaged_name = if name == "asc-gui" || name == "asc-gui.exe" {
            if name.ends_with(".exe") {
                "aegis-gui.exe"
            } else {
                "aegis-gui"
            }
        } else {
            name
        };
        let destination = package_dir.join(packaged_name);
        fs::copy(binary, &destination).with_context(|| {
            format!(
                "copying binary {} to {}",
                binary.display(),
                destination.display()
            )
        })?;
        set_executable(&destination)?;
        packaged_binaries.push(packaged_name.to_string());
    }
    packaged_binaries.sort();
    if !packaged_binaries
        .iter()
        .any(|name| name == "asc" || name == "asc.exe")
    {
        eprintln!(
            "warning: package does not contain an `asc` binary; found: {}",
            packaged_binaries.join(", ")
        );
    }

    let resources_src = root.join("resources");
    let resources_dst = package_dir.join("resources");
    let (resource_files, resource_bytes) = if resources_src.is_dir() {
        copy_resources_from_manifest(&resources_src, &resources_dst)?
    } else {
        bail!(
            "resources directory is missing: {}\n             run `cargo run -p xtask -- stage-resources` or omit --no-stage",
            resources_src.display()
        );
    };

    let target_label = target.as_deref().unwrap_or(if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    });
    let readme = package_readme(
        &version,
        target.as_deref(),
        &packaged_binaries,
        resource_files,
        resource_bytes,
    );
    fs::write(package_dir.join("README.md"), readme).context("writing package README")?;

    let licenses = package_licenses(root);
    fs::write(package_dir.join("LICENSES.md"), licenses).context("writing LICENSES.md")?;

    let zip_path = if options.no_zip {
        None
    } else {
        let zip_name = match &target {
            Some(triple) => format!("aegis-care-{version}-{triple}.zip"),
            None => format!("aegis-care-{version}.zip"),
        };
        let zip_path = dist_dir.join(zip_name);
        let files = collect_package_files(&package_dir, &package_name)?;
        let zip_bytes = write_zip(&zip_path, &files)
            .with_context(|| format!("writing {}", zip_path.display()))?;
        eprintln!(
            "wrote {} ({} bytes, {} entries, target {target_label})",
            zip_path.display(),
            zip_bytes,
            files.len()
        );
        Some((zip_path, zip_bytes))
    };

    Ok(PackageReport {
        version: version.to_string(),
        target,
        package_dir,
        zip_path: zip_path.as_ref().map(|(path, _)| path.clone()),
        zip_bytes: zip_path.map(|(_, bytes)| bytes).unwrap_or(0),
        binaries: packaged_binaries,
        resource_files,
        resource_bytes,
    })
}

fn validate_target_name(target: &str) -> Result<()> {
    if target.is_empty()
        || target.contains('/')
        || target.contains('\\')
        || target.contains("..")
        || target.starts_with('.')
    {
        bail!("invalid target triple: {target}");
    }
    Ok(())
}

fn build_release(root: &Path, target: Option<&str>) -> Result<()> {
    let mut args = vec!["build".to_string(), "--release".to_string()];
    if let Some(target) = target {
        args.push("--target".to_string());
        args.push(target.to_string());
    }
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run_inherit("cargo", &borrowed, root).with_context(|| match target {
        Some(triple) => format!("cargo build --release --target {triple} failed"),
        None => "cargo build --release failed".to_string(),
    })
}

fn artifact_dir(root: &Path, target: Option<&str>) -> PathBuf {
    match target {
        Some(triple) => root.join("target").join(triple).join("release"),
        None => root.join("target").join("release"),
    }
}

fn ensure_target_toolchain(target: &str) -> Result<()> {
    let sysroot = crate::util::command_output("rustc", &["--print", "sysroot"])
        .context("could not query the Rust sysroot; is rustc installed?")?;
    let target_lib = Path::new(&sysroot)
        .join("lib")
        .join("rustlib")
        .join(target)
        .join("lib");
    if !target_lib.is_dir() {
        bail!(
            "Rust target `{target}` is not installed for this toolchain.\n\n\
             Install it yourself (xtask never modifies your toolchain):\n  \
             rustup target add {target}\n\n\
             Then re-run:\n  \
             cargo run -p xtask -- package --target {target}\n\n\
             {}",
            if target.contains("windows") {
                "Cross-building Windows GNU binaries also needs a mingw-w64 linker; see docs/BUILD.md."
            } else {
                "Cross-targets also need a compatible linker; see docs/BUILD.md."
            }
        );
    }

    if target == "x86_64-pc-windows-gnu" {
        ensure_windows_gnu_linker(target)?;
    } else if target == "x86_64-unknown-linux-gnu" && !cfg!(target_os = "linux") {
        ensure_linux_gnu_linker(target)?;
    }
    Ok(())
}

fn linker_env_var(target: &str) -> String {
    format!(
        "CARGO_TARGET_{}_LINKER",
        target.to_ascii_uppercase().replace(['-', '.'], "_")
    )
}

fn ensure_windows_gnu_linker(target: &str) -> Result<()> {
    let env_name = linker_env_var(target);
    if let Ok(linker) = std::env::var(&env_name) {
        if !linker.trim().is_empty() {
            return Ok(());
        }
    }
    if command_exists("x86_64-w64-mingw32-gcc") {
        return Ok(());
    }
    bail!(
        "the `{target}` target is installed, but no mingw-w64 linker was found.\n\n\
         Install the linker yourself (xtask never installs packages):\n  \
         Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64\n  \
         Fedora:        sudo dnf install mingw64-gcc\n  \
         Arch:          sudo pacman -S mingw-w64-gcc\n  \
         macOS:         brew install mingw-w64\n\n\
         Alternatively set {env_name}=<path-to-x86_64-w64-mingw32-gcc> and retry.\n\
         See docs/BUILD.md for the full cross-compile guide."
    )
}

fn ensure_linux_gnu_linker(_target: &str) -> Result<()> {
    if command_exists("x86_64-linux-gnu-gcc") || command_exists("gcc") {
        return Ok(());
    }
    bail!(
        "the Linux GNU target is installed, but no cross linker was found.\n\n\
         Install a compiler for x86_64-linux-gnu yourself (xtask never installs packages):\n  \
         Debian/Ubuntu: sudo apt install gcc-x86-64-linux-gnu\n  \
         Fedora:        sudo dnf install gcc\n\n\
         Then retry the package command. See docs/BUILD.md."
    )
}

fn collect_binaries(artifact_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(artifact_dir) else {
        return Vec::new();
    };
    let mut binaries: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let metadata = entry.metadata().ok()?;
            if !metadata.is_file() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "xtask" || name == "xtask.exe" || name.contains("build-script") {
                return None;
            }
            let extension = path
                .extension()
                .and_then(|ext| ext.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let accepted = extension.is_empty() || extension == "exe";
            if !accepted || name.starts_with("lib") {
                return None;
            }
            #[cfg(unix)]
            {
                if !is_executable(&path) {
                    return None;
                }
            }
            Some(path)
        })
        .collect();
    binaries.sort();
    binaries
}

/// Copy only the resources recorded in `manifest.json`.
///
/// This is a clean-room safeguard: unknown files (including anything a user
/// dropped into `resources/`) and the entire `resources/local/` overlay are
/// never packaged. Run `stage-resources` first; it adopts original rule packs
/// into the manifest.
fn copy_resources_from_manifest(src: &Path, dst: &Path) -> Result<(usize, u64)> {
    let manifest = ResourceManifest::load(&src.join(MANIFEST_NAME))
        .with_context(|| "resources/manifest.json is missing or invalid; run stage-resources")?;
    let issues = manifest.verify(src)?;
    if !issues.is_empty() {
        let preview = issues
            .iter()
            .take(5)
            .map(|issue| format!("{}: {}", issue.path, issue.problem))
            .collect::<Vec<_>>()
            .join("; ");
        bail!(
            "resources do not match manifest.json ({} issue(s): {preview});              run `cargo run -p xtask -- stage-resources`",
            issues.len()
        );
    }

    ensure_dir(dst)?;
    let mut files = 0usize;
    let mut bytes = 0u64;
    for entry in &manifest.files {
        let relative = Path::new(&entry.path);
        if !crate::util::is_safe_relative(relative) {
            bail!("unsafe resource path in manifest: {}", entry.path);
        }
        if relative
            .components()
            .next()
            .map(|component| component.as_os_str() == "local")
            .unwrap_or(false)
        {
            continue;
        }
        let source = src.join(relative);
        let destination = dst.join(relative);
        if let Some(parent) = destination.parent() {
            ensure_dir(parent)?;
        }
        fs::copy(&source, &destination).with_context(|| {
            format!(
                "copying resource {} to {}",
                source.display(),
                destination.display()
            )
        })?;
        files += 1;
        bytes += entry.bytes;
    }
    fs::copy(src.join(MANIFEST_NAME), dst.join(MANIFEST_NAME))
        .with_context(|| "copying resources/manifest.json")?;
    Ok((files, bytes))
}

fn collect_package_files(package_dir: &Path, prefix: &str) -> Result<Vec<ZipFile>> {
    fn walk(current: &Path, archive_prefix: &str, out: &mut Vec<ZipFile>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(current)
            .with_context(|| format!("reading {}", current.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("reading {}", current.display()))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let file_type = entry.file_type()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if file_type.is_dir() {
                let nested = format!("{archive_prefix}/{name}");
                walk(&path, &nested, out)?;
            } else if file_type.is_file() {
                out.push(ZipFile {
                    name: format!("{archive_prefix}/{name}"),
                    executable: is_executable(&path),
                    source: path,
                });
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(package_dir, prefix, &mut files)?;
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}

fn package_readme(
    version: &Version,
    target: Option<&str>,
    binaries: &[String],
    resource_files: usize,
    resource_bytes: u64,
) -> String {
    format!(
        "# AegisCare 1.0.0 — open-source system care\n\n\
         Version: `{version}`\n\
         Target: `{}`\n\
         Built: `{}`\n\n\
         ## Contents\n\n\
         - binaries: `{}`\n\
         - resources: {resource_files} original files ({resource_bytes} bytes)\n\
         - `LICENSES.md`\n\n\
         ## Run\n\n\
         ```sh\n\
         # Linux/macOS\n\
         ASC_INSTALL_DIR=./resources ./aegis scan --json\n\
         # Windows PowerShell\n\
         $env:ASC_INSTALL_DIR = \".\\resources\"; .\\asc.exe scan --json\n\
         ```\n\n\
         The binaries use `ASC_INSTALL_DIR` as the resource root and `ASC_ROOT`\n\
         as an isolated writable data root. Bundled resources are original\n\
         ASC-RS content: generated English UI strings, sample configuration,\n\
         an original small adblock rule set and documentation. No proprietary\n\
         IObit assets are distributed.\n\n\
         To use localisation/skins/lists from your own installation for local\n\
         testing, either point `ASC_INSTALL_DIR` at that installation or stage\n\
         an ignored overlay with:\n\n\
         ```sh\n\
         cargo run -p xtask -- stage-resources --from-install \"<installed copy>\"\n\
         ```\n\n\
         That overlay lives under `resources/local/` and is never packaged.\n\n\
         ## License\n\n\
         MIT. See `LICENSES.md` for third-party notices.\n",
        target.unwrap_or("host"),
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        binaries.join("`, `"),
    )
}

fn package_licenses(root: &Path) -> String {
    let mut out = String::new();
    out.push_str("# ASC-RS licenses\n\n");
    out.push_str("## Project license (MIT)\n\n");
    out.push_str(MIT_TEXT);
    out.push_str("\n\n## Third-party crates\n\n");
    out.push_str(
        "The Rust dependencies are listed below with the license expression declared in \
         their package metadata. Consult each crate's distribution for the full text.\n\n",
    );
    let dependencies = dependency_licenses(root);
    if dependencies.is_empty() {
        out.push_str(
            "Could not read `cargo metadata`; see the repository `Cargo.lock` and the \
                      upstream crate licenses.\n",
        );
    } else {
        out.push_str("| Crate | Version | License |\n|---|---|---|\n");
        for (name, version, license) in dependencies {
            out.push_str(&format!("| `{name}` | {version} | {license} |\n"));
        }
    }
    out.push_str("\n## Bundled resources\n\n");
    out.push_str(
        "Bundled resources are original ASC-RS content generated by `xtask stage-resources`. \
         No IObit `.lng`, `.dll`, `.db`, `.dbd`, skin or EasyList-derived file is included.\n",
    );
    out
}

fn dependency_licenses(root: &Path) -> Vec<(String, String, String)> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--offline"])
        .current_dir(root)
        .output();
    let Ok(output) = output else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout) else {
        return Vec::new();
    };
    let mut licenses = BTreeMap::new();
    let Some(packages) = value
        .get("packages")
        .and_then(|packages| packages.as_array())
    else {
        return Vec::new();
    };
    for package in packages {
        let name = package
            .get("name")
            .and_then(|value| value.as_str())
            .unwrap_or("<unknown>");
        let version = package
            .get("version")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let license = package
            .get("license")
            .and_then(|value| value.as_str())
            .unwrap_or("UNKNOWN");
        licenses.insert(
            format!("{name} {version}"),
            (name.to_string(), version.to_string(), license.to_string()),
        );
    }
    licenses.into_values().collect()
}

const MIT_TEXT: &str = "\
MIT License

Copyright (c) 2026 AegisCare contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_copy_uses_manifest_and_excludes_local_overlay() {
        let dir = tempfile::tempdir().expect("temp");
        let src = dir.path().join("resources");
        let dst = dir.path().join("out");
        fs::create_dir_all(src.join("Language")).expect("dirs");
        fs::create_dir_all(src.join("local/Language")).expect("dirs");
        fs::write(src.join("Language/English.lng"), b"ours").expect("write");
        fs::write(src.join("local/Language/English.lng"), b"user").expect("write");
        fs::write(src.join("unlisted.bin"), b"not packaged").expect("write");
        let mut manifest = ResourceManifest::new("test", None);
        manifest.files.push(
            crate::manifest::build_entry(
                &src,
                Path::new("Language/English.lng"),
                "builtin:test",
                "language",
                false,
            )
            .expect("entry"),
        );
        manifest.save(&src.join(MANIFEST_NAME)).expect("manifest");
        let (files, bytes) = copy_resources_from_manifest(&src, &dst).expect("copy");
        assert_eq!(files, 1, "manifest is copied but not counted as a resource");
        assert!(bytes >= 4);
        assert!(dst.join("Language/English.lng").is_file());
        assert!(dst.join(MANIFEST_NAME).is_file());
        assert!(!dst.join("local").exists());
        assert!(!dst.join("unlisted.bin").exists());
    }

    #[test]
    fn target_name_rejects_escape() {
        assert!(validate_target_name("x86_64-unknown-linux-gnu").is_ok());
        assert!(validate_target_name("../evil").is_err());
        assert!(validate_target_name("a/b").is_err());
    }
}
