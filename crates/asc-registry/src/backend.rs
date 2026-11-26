//! Platform-neutral registry access.
//!
//! [`RegistryBackend`] is the seam used by the scanner, fixer, defrag
//! estimator and `.reg` import/export code. Two implementations ship with the
//! crate:
//!
//! * [`crate::WindowsRegistry`] — real Win32 registry on Windows, built on
//!   `windows::Win32::System::Registry`.
//! * [`crate::SimRegistry`] — a JSON-backed simulation that is always
//!   available, so scans/fixes and tests run on non-Windows hosts.
//!
//! All methods take a [`RegistryKey`] (hive + subkey + view) so no raw handles
//! leak through the public API.

use crate::key::{RegistryKey, RegistryValue};
use asc_core::Result;

/// Registry operations required by the registry module.
pub trait RegistryBackend: Send + Sync {
    /// Human readable backend name (`windows`, `simulated`).
    fn name(&self) -> &'static str {
        "registry"
    }

    /// Verify that a key exists and can be opened with read access.
    fn open_key(&self, key: &RegistryKey) -> Result<()>;

    /// Create a key and any missing ancestors. Existing keys are left intact.
    fn create_key(&self, key: &RegistryKey) -> Result<()>;

    /// Immediate child key names, sorted case-insensitively.
    fn enum_keys(&self, key: &RegistryKey) -> Result<Vec<String>>;

    /// Value names in a key, including the empty name for the default value.
    fn enum_values(&self, key: &RegistryKey) -> Result<Vec<String>>;

    /// Read a value. A missing key or value is reported as `Ok(None)`.
    fn read_value(&self, key: &RegistryKey, name: &str) -> Result<Option<RegistryValue>>;

    /// Create/overwrite a value, creating the key and ancestors if needed.
    fn write_value(&self, key: &RegistryKey, name: &str, value: &RegistryValue) -> Result<()>;

    /// Delete a named value (empty name = default value).
    fn delete_value(&self, key: &RegistryKey, name: &str) -> Result<()>;

    /// Delete a key. When `recursive` is true the whole subtree is removed;
    /// otherwise the backend returns an error if the key has subkeys.
    fn delete_key(&self, key: &RegistryKey, recursive: bool) -> Result<()>;

    /// True when the key exists and is readable.
    fn key_exists(&self, key: &RegistryKey) -> Result<bool>;
}
