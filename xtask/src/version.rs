use std::fmt;
use std::path::Path;

use anyhow::{bail, Context, Result};
use asc_core::ini::Ini;

/// A dotted numeric version such as `20.0.1.256`.
///
/// The original updater compares `[Version] Main` (four components) with the
/// installed build, while the Cargo workspace carries a three-component
/// marketing version, so comparisons pad the shorter side with zeroes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Version {
    parts: Vec<u64>,
}

impl Version {
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let text = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        if text.is_empty() {
            bail!("empty version string");
        }
        let mut parts = Vec::new();
        for part in text.split('.') {
            let part = part.trim();
            if part.is_empty() {
                bail!("invalid version `{trimmed}`: empty component");
            }
            if !part.bytes().all(|byte| byte.is_ascii_digit()) {
                bail!("invalid version `{trimmed}`: component `{part}` is not numeric");
            }
            let value: u64 = part
                .parse()
                .with_context(|| format!("invalid version `{trimmed}`: component `{part}`"))?;
            parts.push(value);
        }
        if parts.is_empty() {
            bail!("invalid version `{trimmed}`");
        }
        Ok(Self { parts })
    }

    pub fn parts(&self) -> &[u64] {
        &self.parts
    }

    pub fn major(&self) -> u64 {
        self.parts.first().copied().unwrap_or(0)
    }

    /// Compare two versions by numeric components, treating missing
    /// components as zero (`20.0.1` == `20.0.1.0`).
    pub fn compare(&self, other: &Version) -> std::cmp::Ordering {
        let width = self.parts.len().max(other.parts.len());
        for index in 0..width {
            let left = self.parts.get(index).copied().unwrap_or(0);
            let right = other.parts.get(index).copied().unwrap_or(0);
            match left.cmp(&right) {
                std::cmp::Ordering::Equal => continue,
                ordering => return ordering,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, part) in self.parts.iter().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            write!(f, "{part}")?;
        }
        Ok(())
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.compare(other)
    }
}

/// Read `[Version] Main` from an `Update/Update.ini` file.
pub fn parse_update_ini(path: &Path) -> Result<Option<Version>> {
    if !path.is_file() {
        return Ok(None);
    }
    let ini = Ini::load(path).with_context(|| format!("reading {}", path.display()))?;
    match ini.get("Version", "Main") {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(Version::parse(raw)?)),
        _ => Ok(None),
    }
}

/// Read the `asc=` component from an `Update/appver-ac.ini` file.
pub fn parse_appver_ini(path: &Path) -> Result<Option<Version>> {
    if !path.is_file() {
        return Ok(None);
    }
    let ini = Ini::load(path).with_context(|| format!("reading {}", path.display()))?;
    let raw = ini
        .get("Appversion", "asc")
        .or_else(|| ini.get("AppVersion", "asc"))
        .or_else(|| ini.get("Appversion", "ASC"));
    match raw {
        Some(raw) if !raw.trim().is_empty() => Ok(Some(Version::parse(raw)?)),
        _ => Ok(None),
    }
}

/// Product version observed in the read-only reference installation.
pub fn reference_version(reference_root: &Path) -> Option<Version> {
    let update = reference_root.join("Update").join("Update.ini");
    if let Ok(Some(version)) = parse_update_ini(&update) {
        return Some(version);
    }
    let appver = reference_root.join("Update").join("appver-ac.ini");
    parse_appver_ini(&appver).ok().flatten()
}

/// Version used for a package directory.
///
/// Precedence: an explicit `--version`, the observed `Update/Update.ini`, then
/// the Cargo workspace package version. This keeps release packaging aligned
/// with the reference build while a checkout without `reference/` still works.
pub fn package_version(root: &Path, explicit: Option<&str>) -> Result<Version> {
    if let Some(value) = explicit {
        return Version::parse(value);
    }
    // AegisCare has its own version (workspace 1.0.0); the observed upstream
    // Update.ini version is reference evidence only and never brands a release.
    let _ = root;
    Version::parse(env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;
    use std::fs;

    #[test]
    fn parses_four_component_version() {
        let version = Version::parse("20.0.1.256").expect("valid version");
        assert_eq!(version.to_string(), "20.0.1.256");
        assert_eq!(version.parts(), &[20, 0, 1, 256]);
        assert_eq!(version.major(), 20);
    }

    #[test]
    fn parses_optional_v_prefix_and_whitespace() {
        let version = Version::parse("  v20.0.1  ").expect("valid version");
        assert_eq!(version.to_string(), "20.0.1");
    }

    #[test]
    fn rejects_non_numeric_versions() {
        assert!(Version::parse("20.0.beta").is_err());
        assert!(Version::parse("20..1").is_err());
        assert!(Version::parse("").is_err());
    }

    #[test]
    fn compares_with_padding() {
        let a = Version::parse("20.0.1").unwrap();
        let b = Version::parse("20.0.1.256").unwrap();
        let c = Version::parse("20.0.1.0").unwrap();
        let d = Version::parse("20.0.2").unwrap();
        assert_eq!(a.cmp(&b), Ordering::Less);
        assert_eq!(a.cmp(&c), Ordering::Equal);
        assert_eq!(b.cmp(&d), Ordering::Less);
        assert_eq!(
            Version::parse("20.0.10").unwrap().cmp(&d),
            Ordering::Greater
        );
    }

    #[test]
    fn reads_utf16_update_ini() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("Update.ini");
        let text = "[Version]\r\nMain=20.0.1.256\r\n";
        fs::write(&path, asc_core::ini::encode_utf16le(text)).expect("write");
        let version = parse_update_ini(&path).expect("parse").expect("main");
        assert_eq!(version.to_string(), "20.0.1.256");
    }

    #[test]
    fn reads_appver_ini() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("appver-ac.ini");
        let text = "[Appversion]\r\nasc=20.0.1.256\r\ndb=14.0.1.462\r\n";
        fs::write(&path, asc_core::ini::encode_utf16le(text)).expect("write");
        let version = parse_appver_ini(&path).expect("parse").expect("asc");
        assert_eq!(version.to_string(), "20.0.1.256");
    }

    #[test]
    fn reference_version_prefers_update_ini() {
        let dir = tempfile::tempdir().expect("temp dir");
        let update = dir.path().join("Update");
        fs::create_dir_all(&update).expect("dir");
        fs::write(
            update.join("Update.ini"),
            asc_core::ini::encode_utf16le("[Version]\r\nMain=20.0.1.300\r\n"),
        )
        .expect("write");
        fs::write(
            update.join("appver-ac.ini"),
            asc_core::ini::encode_utf16le("[Appversion]\r\nasc=20.0.1.256\r\n"),
        )
        .expect("write");
        assert_eq!(
            reference_version(dir.path()).expect("version").to_string(),
            "20.0.1.300"
        );
    }

    #[test]
    fn explicit_package_version_wins() {
        let version = package_version(Path::new("."), Some("21.2.3.4")).expect("version");
        assert_eq!(version.to_string(), "21.2.3.4");
    }
}
