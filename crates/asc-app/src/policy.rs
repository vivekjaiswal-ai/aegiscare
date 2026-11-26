//! Execution safety policy shared across GUI, CLI, service, and automation surfaces.

use std::path::{Path, PathBuf};

use asc_core::{AppConfig, ProblemItem, ProductProfile};
use serde::{Deserialize, Serialize};

/// Safety and scope policy controlling mutations and path exclusions.
///
/// Defaults are conservative (`dry_run = true`, `backup_before_fix = true`) so
/// unattended or newly wired callers never mutate host state without explicit
/// opt-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub dry_run: bool,
    pub backup_before_fix: bool,
    pub profile: ProductProfile,
    pub exclusions: Vec<PathBuf>,
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self {
            dry_run: true,
            backup_before_fix: true,
            profile: ProductProfile::ConsumerDesktop,
            exclusions: Vec::new(),
        }
    }
}

impl SafetyPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Derive policy defaults from persisted [`AppConfig`] and environment profile.
    ///
    /// Keeps `dry_run = true` by default; callers that have received user
    /// confirmation opt in with [`SafetyPolicy::with_dry_run`].
    pub fn from_config(config: &AppConfig) -> Self {
        Self {
            dry_run: true,
            backup_before_fix: config.backup_before_fix,
            profile: ProductProfile::detect(),
            exclusions: Vec::new(),
        }
    }

    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    pub fn with_backup_before_fix(mut self, backup_before_fix: bool) -> Self {
        self.backup_before_fix = backup_before_fix;
        self
    }

    pub fn with_profile(mut self, profile: ProductProfile) -> Self {
        self.profile = profile;
        self
    }

    pub fn with_exclusions(mut self, exclusions: Vec<PathBuf>) -> Self {
        self.exclusions = exclusions;
        self
    }

    pub fn add_exclusion(&mut self, path: impl Into<PathBuf>) {
        let path = path.into();
        if !path.as_os_str().is_empty() && !self.exclusions.contains(&path) {
            self.exclusions.push(path);
        }
    }

    pub fn set_exclusions(&mut self, exclusions: Vec<PathBuf>) {
        self.exclusions = exclusions;
    }

    /// True when `path` equals or is located inside any excluded directory.
    pub fn is_excluded(&self, path: &Path) -> bool {
        asc_core::is_path_excluded(path, &self.exclusions)
    }

    /// True when a [`ProblemItem`] carries a path matched by [`SafetyPolicy::is_excluded`].
    pub fn is_item_excluded(&self, item: &ProblemItem) -> bool {
        item.path
            .as_deref()
            .is_some_and(|path| self.is_excluded(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::ModuleId;

    #[test]
    fn defaults_are_safe_by_default() {
        let policy = SafetyPolicy::default();
        assert!(policy.dry_run);
        assert!(policy.backup_before_fix);
        assert_eq!(policy.profile, ProductProfile::ConsumerDesktop);
        assert!(policy.exclusions.is_empty());
    }

    #[test]
    fn exclusions_match_nested_and_mixed_separator_paths() {
        let policy = SafetyPolicy::new().with_exclusions(vec![
            PathBuf::from("/var/keep"),
            PathBuf::from(r"C:\Users\Alice\Protected"),
        ]);

        assert!(policy.is_excluded(Path::new("/var/keep")));
        assert!(policy.is_excluded(Path::new("/var/keep/sub/file.tmp")));
        assert!(!policy.is_excluded(Path::new("/var/keep-other/file.tmp")));
        assert!(policy.is_excluded(Path::new("C:/Users/Alice/Protected/doc.txt")));
        assert!(!policy.is_excluded(Path::new("/tmp/other.tmp")));

        let excluded_item =
            ProblemItem::new(ModuleId::JunkFilesClean, "excluded").with_path("/var/keep/a.tmp");
        let kept_item =
            ProblemItem::new(ModuleId::JunkFilesClean, "allowed").with_path("/tmp/a.tmp");
        let pathless_item = ProblemItem::new(ModuleId::RegistryFix, "no-path");

        assert!(policy.is_item_excluded(&excluded_item));
        assert!(!policy.is_item_excluded(&kept_item));
        assert!(!policy.is_item_excluded(&pathless_item));
    }

    #[test]
    fn from_config_copies_backup_preference() {
        let cfg = AppConfig {
            backup_before_fix: false,
            ..AppConfig::default()
        };
        let policy = SafetyPolicy::from_config(&cfg);
        assert!(policy.dry_run);
        assert!(!policy.backup_before_fix);
    }
}
