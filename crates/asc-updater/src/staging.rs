use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use asc_core::AppPaths;

use crate::download::part_path;
use crate::error::{Result, UpdaterError};
use crate::ini_util::split_command_line;
use crate::manifest::UpdateManifest;

/// Writable staging directory (`<update_cache_dir>/Pub`).
///
/// In simulation mode (`!paths.is_native()`) this resolves to
/// `<install_dir>/Update/Pub`; on native installations it stays inside the
/// writable per-user update cache directory.
pub fn staging_dir(paths: &AppPaths) -> PathBuf {
    paths.update_cache_dir().join("Pub")
}

/// Copy a downloaded installer into `Update/Pub` without ever executing it.
///
/// The copy is written to `<name>.part` and renamed into place so a crash does
/// not leave a truncated installer behind. Returns the staged path.
pub fn stage_installer(paths: &AppPaths, installer: impl AsRef<Path>) -> Result<PathBuf> {
    let installer = installer.as_ref();
    let name = installer
        .file_name()
        .ok_or_else(|| UpdaterError::Staging(format!("no file name in {}", installer.display())))?;
    stage_installer_named(paths, installer, name.to_string_lossy())
}

/// Stage an installer under an explicit (single-component) file name.
pub fn stage_installer_named(
    paths: &AppPaths,
    installer: impl AsRef<Path>,
    name: impl AsRef<str>,
) -> Result<PathBuf> {
    let installer = installer.as_ref();
    let name = safe_file_name(name.as_ref())?;
    let metadata = fs::metadata(installer).map_err(|e| UpdaterError::io(installer, e))?;
    if !metadata.is_file() {
        return Err(UpdaterError::Staging(format!(
            "{} is not a regular file",
            installer.display()
        )));
    }

    let dir = staging_dir(paths);
    fs::create_dir_all(&dir).map_err(|e| UpdaterError::io(&dir, e))?;
    let dest = dir.join(&name);

    if same_file(installer, &dest) {
        return Ok(dest);
    }

    let temp = part_path(&dest);
    let _ = fs::remove_file(&temp);
    fs::copy(installer, &temp).map_err(|e| UpdaterError::io(&temp, e))?;
    if let Err(error) = fs::rename(&temp, &dest) {
        // Windows cannot rename over an existing target; remove `dest` first
        // while keeping `&temp` intact for the retry.
        if dest.exists() {
            fs::remove_file(&dest).map_err(|e| UpdaterError::io(&dest, e))?;
            if let Err(retry_error) = fs::rename(&temp, &dest) {
                let _ = fs::remove_file(&temp);
                return Err(UpdaterError::io(&dest, retry_error));
            }
        } else {
            let _ = fs::remove_file(&temp);
            return Err(UpdaterError::io(&dest, error));
        }
    }
    Ok(dest)
}

fn safe_file_name(name: &str) -> Result<OsString> {
    let name = name.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(UpdaterError::Staging(format!(
            "unsafe staging name: {name:?}"
        )));
    }
    Ok(OsString::from(name))
}

fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Which parameter set from `[FreeUpdatePmt]` to pass to the installer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InstallVariant {
    /// `Pmt` (the lightweight `/skip_wlc` path).
    Primary,
    /// `Pmt2` (the silent patch path); used by default when present.
    #[default]
    Patch,
}

/// Build installer argv without running anything.
///
/// The first element is the installer path, followed by the switches from
/// `Pmt2` (or `Pmt` when `Pmt2` is empty). Callers own process creation.
pub fn install_command(manifest: &UpdateManifest, installer: impl AsRef<Path>) -> Vec<String> {
    let variant = if manifest.pmt2.trim().is_empty() {
        InstallVariant::Primary
    } else {
        InstallVariant::Patch
    };
    install_command_for(manifest, installer, variant)
}

/// Build installer argv for a specific parameter set.
pub fn install_command_for(
    manifest: &UpdateManifest,
    installer: impl AsRef<Path>,
    variant: InstallVariant,
) -> Vec<String> {
    let mut argv = Vec::new();
    argv.push(installer.as_ref().to_string_lossy().into_owned());
    argv.extend(install_args(manifest, variant));
    argv
}

/// Switches only, without the program path.
pub fn install_args(manifest: &UpdateManifest, variant: InstallVariant) -> Vec<String> {
    let raw = match variant {
        InstallVariant::Primary => manifest.pmt.as_str(),
        InstallVariant::Patch => manifest.pmt2.as_str(),
    };
    let mut args = split_command_line(raw);
    args.retain(|arg| !arg.trim().is_empty());
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::reference_paths;

    fn demo_manifest() -> UpdateManifest {
        UpdateManifest {
            version: "20.0.1.256".into(),
            display_name: "Advanced SystemCare 20.0.1 Free".into(),
            app_name: "PatchSetup_A20".into(),
            url: "https://example.invalid/asc_patch.exe".into(),
            md5: "2C81489187733EF0BCCDF0E0FA6A87DF".into(),
            size: 123,
            info: "demo".into(),
            pmt: "/skip_wlc /NoRestart".into(),
            pmt2: "/sp- /verysilent /Patch /NoRestart".into(),
        }
    }

    #[test]
    fn stages_the_installer_in_update_pub_without_executing_it() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();
        let source = temp.path().join("downloaded_patch.exe");
        std::fs::write(&source, b"fake installer bytes").expect("write source");

        let staged = stage_installer(&paths, &source).expect("stage");
        assert_eq!(staged, staging_dir(&paths).join("downloaded_patch.exe"));
        assert_eq!(
            std::fs::read(&staged).expect("read staged"),
            b"fake installer bytes"
        );
        assert_eq!(
            std::fs::read(&source).expect("source intact"),
            b"fake installer bytes"
        );
        assert!(!part_path(&staged).exists());

        // Staging an already-staged file is a no-op, not a self-copy failure.
        let again = stage_installer(&paths, &staged).expect("restage");
        assert_eq!(again, staged);

        // Replacing an already-staged installer with new contents succeeds cleanly.
        let replacement = temp.path().join("downloaded_patch_v2.exe");
        std::fs::write(&replacement, b"updated installer bytes").expect("write v2");
        let replaced = stage_installer_named(&paths, &replacement, "downloaded_patch.exe")
            .expect("replace existing staged file");
        assert_eq!(replaced, staged);
        assert_eq!(
            std::fs::read(&replaced).expect("read replaced"),
            b"updated installer bytes"
        );
        assert!(!part_path(&replaced).exists());
    }

    #[test]
    fn rejects_path_traversal_in_staging_names() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut paths = reference_paths();
        paths.install_dir = temp.path().to_path_buf();
        let source = temp.path().join("patch.exe");
        std::fs::write(&source, b"bytes").expect("write");

        for bad in ["../evil.exe", "..\\evil.exe", "sub/evil.exe", "..", ""] {
            assert!(
                stage_installer_named(&paths, &source, bad).is_err(),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn install_command_is_argv_only() {
        let manifest = demo_manifest();
        let argv = install_command(&manifest, "/tmp/Update/Pub/patch.exe");
        assert_eq!(
            argv,
            vec![
                "/tmp/Update/Pub/patch.exe",
                "/sp-",
                "/verysilent",
                "/Patch",
                "/NoRestart"
            ]
        );

        let primary = install_command_for(
            &manifest,
            "/tmp/Update/Pub/patch.exe",
            InstallVariant::Primary,
        );
        assert_eq!(
            primary,
            vec!["/tmp/Update/Pub/patch.exe", "/skip_wlc", "/NoRestart"]
        );
        assert_eq!(
            install_args(&manifest, InstallVariant::Patch),
            vec!["/sp-", "/verysilent", "/Patch", "/NoRestart"]
        );
    }

    #[test]
    fn falls_back_to_pmt_when_pmt2_is_empty() {
        let mut manifest = demo_manifest();
        manifest.pmt2.clear();
        let argv = install_command(&manifest, "patch.exe");
        assert_eq!(argv, vec!["patch.exe", "/skip_wlc", "/NoRestart"]);
    }
}
