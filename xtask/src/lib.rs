//! Build automation for the ASC-RS workspace.
//!
//! The binary in `main.rs` is a thin wrapper around the modules here so every
//! command can also be exercised from unit tests without spawning the CLI.

pub mod bench;
pub mod check;
pub mod doctor;
pub mod hash;
pub mod manifest;
pub mod package;
pub mod parity;
pub mod staging;
pub mod util;
pub mod version;
pub mod zip;

pub use manifest::{ManifestFile, ResourceManifest};
pub use version::Version;

/// Version of the `xtask` crate itself (workspace package version).
pub const XTASK_VERSION: &str = env!("CARGO_PKG_VERSION");
