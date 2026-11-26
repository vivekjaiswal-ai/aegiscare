//! Data model for system process snapshots, parent-child trees, priorities,
//! and action outcomes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Semantic classification assigned to every process by the smart classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessClass {
    CriticalSystem,
    ServerDaemon,
    UserApplication,
    BackgroundIdle,
    ResourceAnomaly,
    ZombieOrOrphan,
    Suspicious,
}

impl ProcessClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::CriticalSystem => "Critical System",
            Self::ServerDaemon => "Server Daemon",
            Self::UserApplication => "User Application",
            Self::BackgroundIdle => "Background Idle",
            Self::ResourceAnomaly => "Resource Anomaly",
            Self::ZombieOrOrphan => "Zombie / Orphan",
            Self::Suspicious => "Suspicious",
        }
    }
}

/// Cross-platform scheduling priority levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityLevel {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
}

impl PriorityLevel {
    /// Corresponding POSIX `nice` increment (`setpriority`).
    pub fn unix_nice(self) -> i32 {
        match self {
            Self::Idle => 19,
            Self::BelowNormal => 10,
            Self::Normal => 0,
            Self::AboveNormal => -5,
            Self::High => -10,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::BelowNormal => "Below Normal",
            Self::Normal => "Normal",
            Self::AboveNormal => "Above Normal",
            Self::High => "High",
        }
    }
}

/// Enriched information for a single OS process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub user: Option<String>,
    pub cpu_percent: f32,
    /// Resident set size (RSS) in bytes.
    pub memory_bytes: u64,
    pub virtual_bytes: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub status: String,
    pub exe_path: Option<PathBuf>,
    pub cmdline: Vec<String>,
    pub start_time_secs: u64,
    pub uptime_secs: u64,
    pub class: ProcessClass,
    pub protected: bool,
    pub anomaly_reason: Option<String>,
    pub open_ports: Vec<u16>,
}

/// Recursive parent-child process tree node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessTreeNode {
    pub process: ProcessInfo,
    pub children: Vec<ProcessTreeNode>,
}

/// Point-in-time snapshot of all running processes on the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub captured_at: DateTime<Utc>,
    pub total_memory_bytes: u64,
    pub processes: Vec<ProcessInfo>,
}

impl ProcessSnapshot {
    pub fn by_pid(&self, pid: u32) -> Option<&ProcessInfo> {
        self.processes.iter().find(|proc| proc.pid == pid)
    }

    pub fn top_by_cpu(&self, limit: usize) -> Vec<&ProcessInfo> {
        let mut refs: Vec<&ProcessInfo> = self.processes.iter().collect();
        refs.sort_by(|a, b| {
            b.cpu_percent
                .total_cmp(&a.cpu_percent)
                .then_with(|| a.pid.cmp(&b.pid))
        });
        refs.truncate(limit);
        refs
    }

    pub fn top_by_memory(&self, limit: usize) -> Vec<&ProcessInfo> {
        let mut refs: Vec<&ProcessInfo> = self.processes.iter().collect();
        refs.sort_by(|a, b| {
            b.memory_bytes
                .cmp(&a.memory_bytes)
                .then_with(|| a.pid.cmp(&b.pid))
        });
        refs.truncate(limit);
        refs
    }

    pub fn build_tree(&self) -> Vec<ProcessTreeNode> {
        build_process_tree(&self.processes)
    }
}

/// Build a deterministic parent-child forest from a flat list of [`ProcessInfo`].
///
/// Missing parents, self-parented processes (PID 0/1), and synthetic cycles are
/// handled cleanly without dropping processes or recursing infinitely.
pub fn build_process_tree(processes: &[ProcessInfo]) -> Vec<ProcessTreeNode> {
    let mut by_pid: BTreeMap<u32, &ProcessInfo> = BTreeMap::new();
    for proc in processes {
        by_pid.insert(proc.pid, proc);
    }

    let mut children_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut roots: Vec<u32> = Vec::new();

    for (&pid, proc) in &by_pid {
        match proc.ppid {
            Some(ppid) if ppid != pid && by_pid.contains_key(&ppid) => {
                children_map.entry(ppid).or_default().push(pid);
            }
            _ => roots.push(pid),
        }
    }

    fn build_node(
        pid: u32,
        by_pid: &BTreeMap<u32, &ProcessInfo>,
        children_map: &BTreeMap<u32, Vec<u32>>,
        visited: &mut BTreeSet<u32>,
    ) -> Option<ProcessTreeNode> {
        if !visited.insert(pid) {
            return None;
        }
        let process = (*by_pid.get(&pid)?).clone();
        let mut children = Vec::new();
        if let Some(child_pids) = children_map.get(&pid) {
            for &child_pid in child_pids {
                if let Some(child_node) = build_node(child_pid, by_pid, children_map, visited) {
                    children.push(child_node);
                }
            }
        }
        Some(ProcessTreeNode { process, children })
    }

    let mut visited = BTreeSet::new();
    let mut forest = Vec::new();
    for root_pid in roots {
        if let Some(node) = build_node(root_pid, &by_pid, &children_map, &mut visited) {
            forest.push(node);
        }
    }
    // Include any isolated cycle components deterministically as roots.
    for &pid in by_pid.keys() {
        if !visited.contains(&pid) {
            if let Some(node) = build_node(pid, &by_pid, &children_map, &mut visited) {
                forest.push(node);
            }
        }
    }
    forest
}

/// Outcome returned by terminate, suspend, resume, and priority operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessActionOutcome {
    pub action: String,
    pub pid: u32,
    pub name: String,
    pub dry_run: bool,
    pub performed: bool,
    pub message: String,
}

/// Reversible background-pause recommendation produced for Turbo Mode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurboCandidate {
    pub pid: u32,
    pub name: String,
    pub memory_bytes: u64,
    pub cpu_percent: f32,
    pub recommended_action: String,
    pub reason: String,
}
