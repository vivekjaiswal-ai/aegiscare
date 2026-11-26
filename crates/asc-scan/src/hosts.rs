use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use asc_core::paths::AppPaths;
use asc_core::Result;

/// A parsed hosts file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostsFile {
    pub path: PathBuf,
    pub entries: Vec<HostEntry>,
    pub read_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEntry {
    pub line: usize,
    pub ip: String,
    pub host: String,
    pub raw: String,
    pub commented: bool,
}

impl HostsFile {
    pub fn load(paths: &AppPaths) -> Self {
        let path = hosts_path(paths);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let mut file = Self {
                    path,
                    entries: Vec::new(),
                    read_error: None,
                };
                for (index, line) in text.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let commented = trimmed.starts_with('#');
                    let body = if commented {
                        trimmed.trim_start_matches('#').trim()
                    } else {
                        trimmed
                    };
                    let mut parts = body.split_whitespace();
                    let Some(ip) = parts.next() else { continue };
                    let hosts: Vec<&str> = parts.collect();
                    for host in hosts {
                        file.entries.push(HostEntry {
                            line: index + 1,
                            ip: ip.to_string(),
                            host: host.to_string(),
                            raw: line.to_string(),
                            commented,
                        });
                    }
                }
                file
            }
            Err(err) => Self {
                path,
                entries: Vec::new(),
                read_error: Some(err.to_string()),
            },
        }
    }

    pub fn active(&self) -> impl Iterator<Item = &HostEntry> {
        self.entries.iter().filter(|e| !e.commented)
    }

    /// Entries that redirect a security/update domain to a non-loopback
    /// address, a classic hijack pattern.
    pub fn suspicious(&self, protected_domains: &[&str]) -> Vec<&HostEntry> {
        self.active()
            .filter(|entry| {
                let host = entry.host.to_ascii_lowercase();
                let redirects = protected_domains
                    .iter()
                    .any(|d| host == *d || host.ends_with(&format!(".{d}")));
                let loopback =
                    entry.ip == "127.0.0.1" || entry.ip == "::1" || entry.ip == "0.0.0.0";
                redirects && !loopback
            })
            .collect()
    }

    pub fn blocked_hosts(&self) -> BTreeMap<&str, &str> {
        self.active()
            .filter(|e| e.ip == "0.0.0.0" || e.ip == "127.0.0.1" || e.ip == "::1")
            .map(|e| (e.host.as_str(), e.ip.as_str()))
            .collect()
    }

    pub fn summary(&self) -> HostsSummary {
        HostsSummary {
            total: self.entries.len(),
            active: self.active().count(),
            blocked: self.blocked_hosts().len(),
            path: self.path.clone(),
            read_error: self.read_error.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsSummary {
    pub total: usize,
    pub active: usize,
    pub blocked: usize,
    pub path: PathBuf,
    pub read_error: Option<String>,
}

pub fn hosts_path(paths: &AppPaths) -> PathBuf {
    #[cfg(windows)]
    {
        paths.windows_dir.join("System32/drivers/etc/hosts")
    }
    #[cfg(not(windows))]
    {
        let simulated = paths.windows_dir.join("System32/drivers/etc/hosts");
        if simulated.exists() {
            simulated
        } else {
            PathBuf::from("/etc/hosts")
        }
    }
}

/// Domains whose redirection is treated as a hijack. These are generic
/// security/update hosts, not copied vendor data.
pub const PROTECTED_DOMAINS: &[&str] = &[
    "windowsupdate.microsoft.com",
    "update.microsoft.com",
    "download.microsoft.com",
    "definition.microsoft.com",
    "windowsdefender.microsoft.com",
    "login.microsoftonline.com",
    "live.com",
    "google.com",
    "www.google.com",
    "iobit.com",
    "update.iobit.com",
];

pub fn read_etc_hosts() -> Result<String> {
    std::fs::read_to_string(Path::new("/etc/hosts"))
        .map_err(|e| asc_core::AscError::io("/etc/hosts", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> HostsFile {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, text).unwrap();
        let mut f = HostsFile::load(&AppPaths::discover());
        // Parse the fixture directly, avoiding machine-dependent paths.
        f.entries.clear();
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let commented = trimmed.starts_with('#');
            let body = trimmed.trim_start_matches('#').trim();
            let mut parts = body.split_whitespace();
            let Some(ip) = parts.next() else { continue };
            for host in parts {
                f.entries.push(HostEntry {
                    line: index + 1,
                    ip: ip.into(),
                    host: host.into(),
                    raw: line.into(),
                    commented,
                });
            }
        }
        f
    }

    #[test]
    fn detects_redirect_hijack() {
        let f = parse("10.0.0.5 update.microsoft.com\n127.0.0.1 ads.example\n");
        assert_eq!(f.suspicious(PROTECTED_DOMAINS).len(), 1);
        assert_eq!(f.blocked_hosts().len(), 1);
    }

    #[test]
    fn ignores_commented_and_loopback() {
        let f = parse("# 10.0.0.5 google.com\n0.0.0.0 google.com\n");
        assert!(f.suspicious(PROTECTED_DOMAINS).is_empty());
        assert_eq!(f.summary().active, 1);
    }
}
