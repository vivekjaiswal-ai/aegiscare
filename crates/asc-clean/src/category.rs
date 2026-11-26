use asc_core::Risk;
use serde::{Deserialize, Serialize};

/// Junk categories exposed by the original Junk Files Clean module.
///
/// The names are derived from the category strings observed in `ASC.exe` /
/// `ASC.log` and from the cache locations documented in `docs/ANALYSIS.md`.
/// The numeric order is the order used by the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JunkCategory {
    Temp,
    BrowserCache,
    WindowsUpdate,
    Logs,
    Dumps,
    Thumbnails,
    Prefetch,
    RecycleBin,
    StoreCache,
    DeliveryOptimization,
    Installers,
    Recent,
    FontCache,
    OldWindows,
    /// Stale backups and temporary files left in per-user configuration
    /// directories (Linux/macOS native scans).
    Leftovers,
    /// Build tool and language package caches (cargo, npm, pnpm, yarn, pip, uv,
    /// gradle, maven, go, Xcode DerivedData, `__pycache__`).
    DeveloperCache,
    /// OS package manager download caches (apt, dnf, pacman, zypper, apk, Homebrew).
    PackageManagerCache,
    /// Container runtime build/image/tmp caches (Docker, Podman, containerd).
    ContainerCache,
    /// Systemd journal archives and rotated system logs.
    SystemJournal,
    /// GPU shader caches (DirectX, NVIDIA, AMD, Mesa, Metal).
    ShaderCache,
    /// Application and system core dumps (`/var/lib/systemd/coredump`, `/cores`, etc.).
    CoreDump,
}

impl JunkCategory {
    pub const ALL: [JunkCategory; 21] = [
        Self::Temp,
        Self::BrowserCache,
        Self::WindowsUpdate,
        Self::Logs,
        Self::Dumps,
        Self::Thumbnails,
        Self::Prefetch,
        Self::RecycleBin,
        Self::StoreCache,
        Self::DeliveryOptimization,
        Self::Installers,
        Self::Recent,
        Self::FontCache,
        Self::OldWindows,
        Self::Leftovers,
        Self::DeveloperCache,
        Self::PackageManagerCache,
        Self::ContainerCache,
        Self::SystemJournal,
        Self::ShaderCache,
        Self::CoreDump,
    ];

    /// Stable identifier used in metadata, manifests and ignore lists.
    pub fn key(self) -> &'static str {
        match self {
            Self::Temp => "temp",
            Self::BrowserCache => "browser_cache",
            Self::WindowsUpdate => "windows_update",
            Self::Logs => "logs",
            Self::Dumps => "dumps",
            Self::Thumbnails => "thumbnails",
            Self::Prefetch => "prefetch",
            Self::RecycleBin => "recycle_bin",
            Self::StoreCache => "store_cache",
            Self::DeliveryOptimization => "delivery_optimization",
            Self::Installers => "installers",
            Self::Recent => "recent",
            Self::FontCache => "font_cache",
            Self::OldWindows => "old_windows",
            Self::Leftovers => "leftovers",
            Self::DeveloperCache => "developer_cache",
            Self::PackageManagerCache => "package_manager_cache",
            Self::ContainerCache => "container_cache",
            Self::SystemJournal => "system_journal",
            Self::ShaderCache => "shader_cache",
            Self::CoreDump => "core_dump",
        }
    }

    /// User-facing label, matching the style of the original category list.
    pub fn title(self) -> &'static str {
        match self {
            Self::Temp => "Temporary Files",
            Self::BrowserCache => "Browser Cache",
            Self::WindowsUpdate => "Windows Update Cache",
            Self::Logs => "Log Files",
            Self::Dumps => "Crash Dumps",
            Self::Thumbnails => "Thumbnail Cache",
            Self::Prefetch => "Prefetch Data",
            Self::RecycleBin => "Recycle Bin",
            Self::StoreCache => "Microsoft Store Cache",
            Self::DeliveryOptimization => "Delivery Optimization Files",
            Self::Installers => "Old Installers",
            Self::Recent => "Recent Documents",
            Self::FontCache => "Font Cache",
            Self::OldWindows => "Previous Windows Installation",
            Self::Leftovers => "System Leftovers",
            Self::DeveloperCache => "Developer Caches",
            Self::PackageManagerCache => "Package Manager Caches",
            Self::ContainerCache => "Container & Image Caches",
            Self::SystemJournal => "System Journals",
            Self::ShaderCache => "GPU Shader Caches",
            Self::CoreDump => "Core Dumps",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Temp => "Temporary files left behind by applications and Windows",
            Self::BrowserCache => "Cached web pages, scripts and images from browsers",
            Self::WindowsUpdate => "Downloaded Windows Update packages that are no longer needed",
            Self::Logs => "Diagnostic and application log files",
            Self::Dumps => "Memory dump files created after crashes",
            Self::Thumbnails => "Cached thumbnail images used by Explorer",
            Self::Prefetch => "Prefetch data that speeds up application start",
            Self::RecycleBin => "Files currently waiting in the Recycle Bin",
            Self::StoreCache => "Cached Microsoft Store application data",
            Self::DeliveryOptimization => "Cached Delivery Optimization update payloads",
            Self::Installers => "Temporary setup packages left after installation",
            Self::Recent => "Recently used document shortcuts",
            Self::FontCache => "Cached font data rebuilt automatically by Windows",
            Self::OldWindows => "Files from a previous Windows installation",
            Self::Leftovers => {
                "Stale backup, old and temporary files left in application configuration"
            }
            Self::DeveloperCache => {
                "Build tool, compiler and language package caches rebuilt automatically on demand"
            }
            Self::PackageManagerCache => {
                "Downloaded OS package archives cached by apt, dnf, pacman, zypper, apk or Homebrew"
            }
            Self::ContainerCache => {
                "Unused container images, build cache and temporary storage from Docker/Podman"
            }
            Self::SystemJournal => "Archived systemd journal segments and rotated system logs",
            Self::ShaderCache => {
                "Compiled GPU shaders cached by DirectX, NVIDIA, AMD, Mesa or Metal"
            }
            Self::CoreDump => "Process core dumps saved after crashes",
        }
    }

    /// Risk of removing the category. Most caches are safe; the recycle bin
    /// can contain user data, and a previous Windows installation may still be
    /// needed for a rollback.
    pub fn risk(self) -> Risk {
        match self {
            Self::Logs | Self::Thumbnails | Self::FontCache | Self::ShaderCache => Risk::Info,
            Self::RecycleBin | Self::OldWindows | Self::ContainerCache => Risk::Medium,
            _ => Risk::Low,
        }
    }

    /// Ignore.ini identifier for the whole category. The original file stores
    /// opaque ids; using the module prefix keeps ours stable and readable.
    pub fn ignore_id(self) -> String {
        format!(
            "{}.{}",
            asc_core::ModuleId::JunkFilesClean.key(),
            self.key()
        )
    }

    pub fn from_key(key: &str) -> Option<Self> {
        let key = key.trim();
        Self::ALL
            .into_iter()
            .find(|c| c.key().eq_ignore_ascii_case(key) || c.title().eq_ignore_ascii_case(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_unique_and_round_trip() {
        let mut keys = std::collections::HashSet::new();
        for category in JunkCategory::ALL {
            assert!(
                keys.insert(category.key()),
                "duplicate key {}",
                category.key()
            );
            assert_eq!(JunkCategory::from_key(category.key()), Some(category));
        }
        assert_eq!(keys.len(), 21);
    }

    #[test]
    fn ignore_ids_are_module_namespaced() {
        assert_eq!(JunkCategory::Temp.ignore_id(), "wmJunkFilesClean.temp");
    }
}
