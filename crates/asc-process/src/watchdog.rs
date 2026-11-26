//! B2B OOM and runaway-CPU watchdog policy and evaluation engine.

use asc_core::ProductProfile;
use serde::{Deserialize, Serialize};

use crate::classifier::is_protected;
use crate::model::{ProcessClass, ProcessSnapshot};

/// Action requested when a process breaches a [`WatchdogPolicy`] threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogActionKind {
    Alert,
    Renice,
    Terminate,
}

/// Declarative OOM / runaway-CPU watchdog policy.
///
/// Defaults are conservative (`action = Alert`, `dry_run = true`,
/// `profile = EnterpriseServer`). Even when `action = Terminate` or `Renice`,
/// protected OS processes and server daemons are automatically downgraded to
/// `Alert` so the watchdog can never bring down critical services.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchdogPolicy {
    pub max_cpu_percent: f32,
    pub max_memory_bytes: u64,
    pub max_memory_ratio: f32,
    /// Ignore freshly spawned processes younger than this threshold (seconds).
    pub min_uptime_secs: u64,
    pub action: WatchdogActionKind,
    pub dry_run: bool,
    pub profile: ProductProfile,
    /// Process names (case-insensitive) exempt from automated watchdog actions.
    pub allowlist: Vec<String>,
}

impl Default for WatchdogPolicy {
    fn default() -> Self {
        Self {
            max_cpu_percent: 90.0,
            max_memory_bytes: 4 * 1024 * 1024 * 1024,
            max_memory_ratio: 0.75,
            min_uptime_secs: 60,
            action: WatchdogActionKind::Alert,
            dry_run: true,
            profile: ProductProfile::EnterpriseServer,
            allowlist: Vec::new(),
        }
    }
}

/// Single remediation/alert decision produced by [`evaluate_watchdog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogDecision {
    pub pid: u32,
    pub name: String,
    pub class: ProcessClass,
    pub protected: bool,
    pub requested_action: WatchdogActionKind,
    pub effective_action: WatchdogActionKind,
    pub dry_run: bool,
    pub reason: String,
}

/// Evaluate a [`ProcessSnapshot`] against a [`WatchdogPolicy`] and return
/// deterministic remediation/alert decisions.
pub fn evaluate_watchdog(
    snapshot: &ProcessSnapshot,
    policy: &WatchdogPolicy,
) -> Vec<WatchdogDecision> {
    let mut decisions = Vec::new();
    for proc in &snapshot.processes {
        if policy
            .allowlist
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&proc.name))
        {
            continue;
        }
        if policy.min_uptime_secs > 0 && proc.uptime_secs < policy.min_uptime_secs {
            continue;
        }

        let mut reasons = Vec::new();
        if policy.max_cpu_percent > 0.0 && proc.cpu_percent >= policy.max_cpu_percent {
            reasons.push(format!(
                "CPU {:.1}% >= {:.1}%",
                proc.cpu_percent, policy.max_cpu_percent
            ));
        }
        if policy.max_memory_bytes > 0 && proc.memory_bytes >= policy.max_memory_bytes {
            reasons.push(format!(
                "RAM {} bytes >= {} bytes",
                proc.memory_bytes, policy.max_memory_bytes
            ));
        }
        if policy.max_memory_ratio > 0.0 && snapshot.total_memory_bytes > 0 {
            let ratio = proc.memory_bytes as f64 / snapshot.total_memory_bytes as f64;
            if ratio >= f64::from(policy.max_memory_ratio) {
                reasons.push(format!(
                    "RAM share {:.1}% >= {:.1}%",
                    ratio * 100.0,
                    policy.max_memory_ratio * 100.0
                ));
            }
        }
        if reasons.is_empty() {
            continue;
        }

        let protected = proc.protected || is_protected(&proc.name, proc.pid, policy.profile);
        let effective_action = if protected {
            WatchdogActionKind::Alert
        } else {
            policy.action
        };
        let mut reason = reasons.join("; ");
        if protected && policy.action != WatchdogActionKind::Alert {
            reason.push_str(" (downgraded to alert: protected process)");
        }
        decisions.push(WatchdogDecision {
            pid: proc.pid,
            name: proc.name.clone(),
            class: proc.class,
            protected,
            requested_action: policy.action,
            effective_action,
            dry_run: policy.dry_run,
            reason,
        });
    }
    decisions.sort_by_key(|d| d.pid);
    decisions
}
