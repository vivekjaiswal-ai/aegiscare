//! Update metadata, version comparison, verified downloads and safe staging
//! for the Advanced SystemCare clean-room rebuild.
//!
//! The crate mirrors the observable update protocol in
//! `reference/asc/Update/`:
//!
//! * `Update.ini` supplies the current version, free-patch URL, MD5, size and
//!   silent setup switches.
//! * `Toolbox.ini` promotes first-party tools with OS/country/language gates.
//! * `SoftUpdater.ini` describes third-party Software Health entries.
//! * `appver-ac.ini` lists component versions.
//! * `LastCheck.ini` stores the last check as a Delphi `TDateTime`.
//!
//! Networking is opt-in. By default [`download`] returns
//! [`UpdaterError::HttpDisabled`]; tests and embedders use
//! [`download_with_fetcher`] with a [`Fetcher`]. The optional `http` feature
//! adds a plain-HTTP implementation. Downloads always stream through a
//! `<name>.part` file, honour resume ranges, enforce a size cap, verify MD5 and
//! promote atomically. Installed payloads are copied to `Update/Pub` and are
//! never executed by this crate; [`install_command`] only builds argv.

#![forbid(unsafe_code)]

mod download;
mod error;
mod freeware;
mod ini_util;
mod lastcheck;
mod manifest;
pub mod providers;
mod softupdater;
mod staging;
mod toolbox;

#[cfg(feature = "http")]
pub mod http;

pub use download::{
    download, download_to_cache, download_with_fetcher, download_with_options, md5_hex, part_path,
    sha256_file, sha256_hex, DownloadOptions, DownloadProgress, DownloadReport, FetchOutcome,
    Fetcher, SystemHttpsFetcher, DEFAULT_MAX_DOWNLOAD_BYTES,
};
pub use error::{Result, UpdaterError};
pub use freeware::{
    freeware_path, read_freeware, read_freeware_from, read_windows_apps, read_windows_apps_from,
    windows_apps_path, FreewareCatalog, FreewareGroup, WindowsAppsCatalog,
};
pub use ini_util::split_command_line;
pub use lastcheck::{
    last_check_path, read_last_check, read_last_check_from, write_last_check, write_last_check_to,
    LastCheck, DELPHI_UNIX_EPOCH_DAYS,
};
pub use manifest::{
    app_versions_path, check_for_update, compare_versions, hmac_sha256_hex, read_app_versions,
    read_app_versions_from, read_update_manifest, read_update_manifest_from,
    read_verified_manifest, read_verified_manifest_from, update_manifest_path, verify_hmac_sha256,
    SignatureEnvelope, UpdateCheck, UpdateManifest, VerifiedManifest,
};
pub use providers::{
    ApplyPlan, ApplyStep, AvailableUpdate, ProviderDiagnostic, UpdateAuditReport, UpdateKind,
    UpdateManager, UpdateProvider,
};
pub use softupdater::{
    read_soft_updater, read_soft_updater_from, soft_updater_path, SoftUpdaterApp,
    SoftUpdaterCatalog, SoftUpdaterDownload,
};
pub use staging::{
    install_args, install_command, install_command_for, stage_installer, stage_installer_named,
    staging_dir, InstallVariant,
};
pub use toolbox::{
    read_toolbox, read_toolbox_from, toolbox_path, ToolboxApp, ToolboxCatalog, ToolboxFile,
    ToolboxGroup,
};

#[cfg(feature = "http")]
pub use http::HttpFetcher;

/// Reference product version observed in `Update/Update.ini` and
/// `Update/appver-ac.ini`.
pub const PRODUCT_VERSION: &str = "20.0.1.256";

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;

    use asc_core::AppPaths;

    /// Root of the optional, external reference corpus (read-only).
    ///
    /// The corpus is proprietary and never ships with AegisCare. Set
    /// `AEGIS_REFERENCE_ROOT` or keep it in the sibling `iobit-reference`
    /// folder next to this repository to exercise the reference tests.
    pub fn reference_root() -> PathBuf {
        if let Some(root) = std::env::var_os("AEGIS_REFERENCE_ROOT") {
            return PathBuf::from(root);
        }
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let sibling = manifest.join("..").join("..").join("iobit-reference");
        if sibling.is_dir() {
            sibling
        } else {
            manifest.join("..").join("..").join("reference")
        }
    }

    /// True when the external reference installation is available.
    pub fn reference_available() -> bool {
        reference_root().join("asc").is_dir()
    }

    /// Paths pointing at the external reference installation (read-only).
    pub fn reference_paths() -> AppPaths {
        let mut paths = AppPaths::discover();
        paths.install_dir = reference_root().join("asc");
        paths
    }
}
