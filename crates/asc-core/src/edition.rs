use serde::{Deserialize, Serialize};

/// Edition state shown in the VCL header and used to gate premium modules.
///
/// The original product distinguishes Free, Pro and Trial; `License.log`
/// records the service's `SET Reg Sta`, `LAT EXP` and `GET ET` transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Edition {
    #[default]
    Free,
    Pro,
    Trial {
        days_left: i64,
    },
}

impl Edition {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Free => "Free",
            Self::Pro => "Pro",
            Self::Trial { .. } => "Trial",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "pro" | "professional" | "1" => Self::Pro,
            "trial" => Self::Trial { days_left: 30 },
            _ => Self::Free,
        }
    }

    pub fn is_pro(&self) -> bool {
        matches!(self, Self::Pro)
    }

    pub fn is_trial(&self) -> bool {
        matches!(self, Self::Trial { .. })
    }

    /// Free edition still scans every module; premium-only actions are gated
    /// the same way the original shows the "PRO" badge on those tiles.
    pub fn can_fix(&self, _module: crate::ModuleId) -> bool {
        // AegisCare is fully open source: every feature is available without
        // activation, keys, trials or online checks.
        true
    }

    pub fn badge(&self) -> &'static str {
        match self {
            Self::Free => "OPEN",
            Self::Pro => "OPEN",
            Self::Trial { .. } => "OPEN",
        }
    }

    /// Read the edition from the environment or a license file. The real
    /// product validates a signed key; the rebuild keeps the same state
    /// machine and exposes `ASC_EDITION` for testing.
    pub fn detect(paths: &crate::AppPaths) -> Self {
        if let Ok(v) = std::env::var("ASC_EDITION") {
            return Self::parse(&v);
        }
        let _ = paths;
        // No license files, activation servers or edition checks.
        Self::Pro
    }
}

/// Deployment target profile: consumer desktop vs standalone B2B server agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProductProfile {
    #[default]
    ConsumerDesktop,
    EnterpriseServer,
}

impl ProductProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConsumerDesktop => "consumer_desktop",
            Self::EnterpriseServer => "enterprise_server",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "server" | "b2b" | "enterprise" | "enterprise_server" => Self::EnterpriseServer,
            _ => Self::ConsumerDesktop,
        }
    }

    pub fn detect() -> Self {
        if let Ok(value) = std::env::var("AEGIS_PROFILE") {
            return Self::parse(&value);
        }
        Self::ConsumerDesktop
    }

    pub fn is_server(self) -> bool {
        matches!(self, Self::EnterpriseServer)
    }
}
