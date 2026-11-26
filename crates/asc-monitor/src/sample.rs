//! One performance sample and the health scoring heuristic.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Maximum score contribution of the CPU load (35 points).
pub const HEALTH_CPU_WEIGHT: f64 = 35.0;
/// Maximum score contribution of the memory load (35 points).
pub const HEALTH_MEM_WEIGHT: f64 = 35.0;
/// Maximum score contribution of the disk temperature (15 points).
pub const HEALTH_TEMP_WEIGHT: f64 = 15.0;
/// Maximum score contribution of combined disk I/O (15 points).
pub const HEALTH_IO_WEIGHT: f64 = 15.0;

/// Disk temperature at which the temperature penalty starts.
const TEMP_WARN_C: f64 = 40.0;
/// Disk temperature at which the temperature penalty is maximal.
const TEMP_MAX_C: f64 = 90.0;
/// Combined disk throughput at which the I/O penalty is maximal (100 MiB/s).
const IO_SATURATION_BPS: f64 = 100.0 * 1024.0 * 1024.0;

/// Per-mount storage telemetry included in a rich [`MonitorSample`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskStat {
    pub name: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub read_bps: u64,
    pub write_bps: u64,
}

impl DiskStat {
    /// Used space percentage in `0.0..=100.0`.
    pub fn used_percent(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            let used = self.total_bytes.saturating_sub(self.available_bytes);
            ((used as f64 / self.total_bytes as f64) * 100.0) as f32
        }
    }
}

/// Per-NIC throughput and error counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetInterfaceStat {
    pub name: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// Top resource-consuming process summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopProcess {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
}

/// Severity of an alert produced by [`evaluate_alerts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Warning,
    Critical,
}

/// Metric category evaluated by [`evaluate_alerts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertMetric {
    Cpu,
    Memory,
    Swap,
    DiskUsage,
    DiskTemperature,
}

/// Configurable thresholds for [`evaluate_alerts`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertThresholds {
    pub cpu_warn_percent: f32,
    pub cpu_crit_percent: f32,
    pub mem_warn_percent: f32,
    pub mem_crit_percent: f32,
    pub swap_warn_percent: f32,
    pub swap_crit_percent: f32,
    pub disk_warn_percent: f32,
    pub disk_crit_percent: f32,
    pub disk_temp_warn_c: f32,
    pub disk_temp_crit_c: f32,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            cpu_warn_percent: 80.0,
            cpu_crit_percent: 95.0,
            mem_warn_percent: 85.0,
            mem_crit_percent: 95.0,
            swap_warn_percent: 70.0,
            swap_crit_percent: 90.0,
            disk_warn_percent: 85.0,
            disk_crit_percent: 95.0,
            disk_temp_warn_c: 55.0,
            disk_temp_crit_c: 70.0,
        }
    }
}

/// One threshold breach detected in a [`MonitorSample`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorAlert {
    pub metric: AlertMetric,
    pub severity: AlertSeverity,
    pub subject: Option<String>,
    pub value: f64,
    pub threshold: f64,
    pub message: String,
}

/// Evaluate CPU, RAM, swap, per-disk capacity and disk temperature alerts.
pub fn evaluate_alerts(sample: &MonitorSample, thresholds: &AlertThresholds) -> Vec<MonitorAlert> {
    let mut alerts = Vec::new();

    check_threshold(
        &mut alerts,
        AlertMetric::Cpu,
        None,
        sample.cpu_percent,
        thresholds.cpu_warn_percent,
        thresholds.cpu_crit_percent,
        "CPU usage",
        "%",
    );
    check_threshold(
        &mut alerts,
        AlertMetric::Memory,
        None,
        sample.mem_percent,
        thresholds.mem_warn_percent,
        thresholds.mem_crit_percent,
        "Memory usage",
        "%",
    );
    check_threshold(
        &mut alerts,
        AlertMetric::Swap,
        None,
        sample.swap_percent,
        thresholds.swap_warn_percent,
        thresholds.swap_crit_percent,
        "Swap usage",
        "%",
    );
    for disk in &sample.disks {
        if disk.total_bytes == 0 {
            continue;
        }
        let used_pct = disk.used_percent();
        check_threshold(
            &mut alerts,
            AlertMetric::DiskUsage,
            Some(disk.mount_point.clone()),
            used_pct,
            thresholds.disk_warn_percent,
            thresholds.disk_crit_percent,
            &format!("Disk usage on {}", disk.mount_point),
            "%",
        );
    }
    if let Some(temp) = sample.disk_temp_c {
        check_threshold(
            &mut alerts,
            AlertMetric::DiskTemperature,
            None,
            temp,
            thresholds.disk_temp_warn_c,
            thresholds.disk_temp_crit_c,
            "Disk temperature",
            "°C",
        );
    }

    alerts
}

#[allow(clippy::too_many_arguments)]
fn check_threshold(
    alerts: &mut Vec<MonitorAlert>,
    metric: AlertMetric,
    subject: Option<String>,
    value: f32,
    warn: f32,
    crit: f32,
    label: &str,
    unit: &str,
) {
    if !value.is_finite() {
        return;
    }
    if value >= crit {
        alerts.push(MonitorAlert {
            metric,
            severity: AlertSeverity::Critical,
            subject,
            value: f64::from(value),
            threshold: f64::from(crit),
            message: format!("{label} is critical: {value:.1}{unit} (>= {crit:.1}{unit})"),
        });
    } else if value >= warn {
        alerts.push(MonitorAlert {
            metric,
            severity: AlertSeverity::Warning,
            subject,
            value: f64::from(value),
            threshold: f64::from(warn),
            message: format!("{label} is elevated: {value:.1}{unit} (>= {warn:.1}{unit})"),
        });
    }
}

/// A single performance observation.
///
/// Sizes are bytes and rates are bytes per second. `disk_temp_c` is `None`
/// when the platform exposes no disk temperature sensor (or no sensor whose
/// label identifies a disk). `health` is the 0..100 health level derived from
/// this sample by [`health_score`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MonitorSample {
    pub timestamp: DateTime<Utc>,
    pub cpu_percent: f32,
    pub mem_total: u64,
    pub mem_used: u64,
    pub mem_percent: f32,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub disk_temp_c: Option<f32>,
    pub health: u8,
    #[serde(default)]
    pub per_core_cpu: Vec<f32>,
    #[serde(default)]
    pub swap_total_bytes: u64,
    #[serde(default)]
    pub swap_used_bytes: u64,
    #[serde(default)]
    pub swap_percent: f32,
    #[serde(default)]
    pub load_avg: [f64; 3],
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub cpu_temp_c: Option<f32>,
    #[serde(default)]
    pub gpu_temp_c: Option<f32>,
    #[serde(default)]
    pub disks: Vec<DiskStat>,
    #[serde(default)]
    pub interfaces: Vec<NetInterfaceStat>,
    #[serde(default)]
    pub top_processes: Vec<TopProcess>,
}

impl MonitorSample {
    /// Build a sample from already measured values and derive `mem_percent`
    /// and `health`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        timestamp: DateTime<Utc>,
        cpu_percent: f32,
        mem_total: u64,
        mem_used: u64,
        disk_read_bps: u64,
        disk_write_bps: u64,
        net_rx_bps: u64,
        net_tx_bps: u64,
        disk_temp_c: Option<f32>,
    ) -> Self {
        let mem_percent = memory_percent(mem_total, mem_used);
        let mut sample = Self {
            timestamp,
            cpu_percent: sanitize_percent(cpu_percent),
            mem_total,
            mem_used,
            mem_percent,
            disk_read_bps,
            disk_write_bps,
            net_rx_bps,
            net_tx_bps,
            disk_temp_c: disk_temp_c.filter(|t| t.is_finite() && *t >= 0.0),
            health: 0,
            per_core_cpu: Vec::new(),
            swap_total_bytes: 0,
            swap_used_bytes: 0,
            swap_percent: 0.0,
            load_avg: [0.0; 3],
            uptime_secs: 0,
            cpu_temp_c: None,
            gpu_temp_c: None,
            disks: Vec::new(),
            interfaces: Vec::new(),
            top_processes: Vec::new(),
        };
        sample.recompute_health();
        sample
    }

    /// A deterministic sample for previews, GUI placeholders and tests.
    ///
    /// Memory is reported against a synthetic 8 GiB machine and all rates are
    /// zero. Use [`Monitor::sample`](crate::Monitor::sample) for live data.
    pub fn simulated(cpu_percent: f32, mem_percent: f32, disk_temp_c: Option<f32>) -> Self {
        const TOTAL: u64 = 8 * 1024 * 1024 * 1024;
        let pct = sanitize_percent(mem_percent);
        let used = ((TOTAL as f64) * f64::from(pct) / 100.0).round() as u64;
        Self::new(
            Utc::now(),
            cpu_percent,
            TOTAL,
            used,
            0,
            0,
            0,
            0,
            disk_temp_c,
        )
    }

    /// Total disk throughput in bytes per second.
    pub fn total_disk_bps(&self) -> u64 {
        self.disk_read_bps.saturating_add(self.disk_write_bps)
    }

    /// Total network throughput in bytes per second.
    pub fn total_net_bps(&self) -> u64 {
        self.net_rx_bps.saturating_add(self.net_tx_bps)
    }

    /// Recompute [`Self::health`] after changing metric fields.
    pub fn recompute_health(&mut self) {
        self.health = self.health_level();
    }

    /// Health level implied by this sample's metrics.
    pub fn health_level(&self) -> u8 {
        health_score(
            self.cpu_percent,
            self.mem_percent,
            self.disk_temp_c,
            self.total_disk_bps(),
        )
    }

    /// Compact JSON, suitable for `asc monitor --json`.
    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }

    /// Pretty JSON for logs and reports.
    pub fn to_json_pretty(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(text: &str) -> serde_json::Result<Self> {
        serde_json::from_str(text)
    }
}

/// Memory usage percentage; guarded against a zero total.
pub fn memory_percent(total: u64, used: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        ((used.min(total) as f64 / total as f64) * 100.0) as f32
    }
}

/// Health score in `0..=100`.
///
/// The weights are an original, documented heuristic rather than a copy of the
/// proprietary product constants:
///
/// * CPU load contributes up to [`HEALTH_CPU_WEIGHT`] points.
/// * Memory load contributes up to [`HEALTH_MEM_WEIGHT`] points.
/// * Disk temperature above 40 °C contributes up to [`HEALTH_TEMP_WEIGHT`]
///   points (maximal at 90 °C); no sensor means no penalty.
/// * Combined disk I/O above zero contributes up to [`HEALTH_IO_WEIGHT`]
///   points (maximal at 100 MiB/s).
///
/// A perfectly idle machine therefore scores 100 and a machine with all
/// penalties saturated scores 0.
pub fn health_score(
    cpu_percent: f32,
    mem_percent: f32,
    disk_temp_c: Option<f32>,
    disk_io_bps: u64,
) -> u8 {
    let cpu = f64::from(sanitize_percent(cpu_percent)) / 100.0;
    let mem = f64::from(sanitize_percent(mem_percent)) / 100.0;
    let temp = disk_temp_c
        .filter(|t| t.is_finite())
        .map(|t| ((f64::from(t) - TEMP_WARN_C) / (TEMP_MAX_C - TEMP_WARN_C)).clamp(0.0, 1.0))
        .unwrap_or(0.0);
    let io = (disk_io_bps as f64 / IO_SATURATION_BPS).clamp(0.0, 1.0);

    let score = 100.0
        - cpu * HEALTH_CPU_WEIGHT
        - mem * HEALTH_MEM_WEIGHT
        - temp * HEALTH_TEMP_WEIGHT
        - io * HEALTH_IO_WEIGHT;
    score.round().clamp(0.0, 100.0) as u8
}

fn sanitize_percent(value: f32) -> f32 {
    if value.is_finite() {
        value.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_machine_scores_one_hundred() {
        assert_eq!(health_score(0.0, 0.0, None, 0), 100);
        assert_eq!(health_score(0.0, 0.0, Some(35.0), 0), 100);
    }

    #[test]
    fn saturated_machine_scores_zero() {
        let io = 500 * 1024 * 1024;
        assert_eq!(health_score(100.0, 100.0, Some(100.0), io), 0);
    }

    #[test]
    fn health_mapping_is_monotonic() {
        let idle = health_score(10.0, 20.0, None, 0);
        let busy = health_score(60.0, 70.0, Some(70.0), 50 * 1024 * 1024);
        let full = health_score(100.0, 100.0, Some(90.0), 100 * 1024 * 1024);
        assert!(idle > busy, "idle {idle} should beat busy {busy}");
        assert!(busy > full, "busy {busy} should beat full {full}");
    }

    #[test]
    fn half_load_and_temperature_are_expected() {
        // 100 - 17.5 - 17.5 = 65.
        assert_eq!(health_score(50.0, 50.0, None, 0), 65);
        // 100 - 7.5 (temperature halfway between 40 and 90) = 92.5 -> 93.
        assert_eq!(health_score(0.0, 0.0, Some(65.0), 0), 93);
    }

    #[test]
    fn non_finite_inputs_are_neutral() {
        assert_eq!(health_score(f32::NAN, f32::INFINITY, None, 0), 100);
        assert_eq!(memory_percent(0, 100), 0.0);
        assert_eq!(memory_percent(100, 250), 100.0);
    }

    #[test]
    fn simulated_sample_is_self_consistent() {
        let sample = MonitorSample::simulated(25.0, 50.0, Some(42.0));
        assert_eq!(sample.mem_total, 8 * 1024 * 1024 * 1024);
        assert!((sample.mem_percent - 50.0).abs() < 0.001);
        assert_eq!(sample.disk_read_bps, 0);
        assert!(sample.health > 0 && sample.health <= 100);
        let json = sample.to_json().unwrap();
        let back = MonitorSample::from_json(&json).unwrap();
        assert_eq!(back, sample);
    }

    #[test]
    fn legacy_json_without_extended_fields_deserializes_cleanly() {
        let legacy = r#"{
            "timestamp": "2026-01-01T00:00:00Z",
            "cpu_percent": 15.0,
            "mem_total": 1000,
            "mem_used": 400,
            "mem_percent": 40.0,
            "disk_read_bps": 10,
            "disk_write_bps": 20,
            "net_rx_bps": 30,
            "net_tx_bps": 40,
            "disk_temp_c": 42.0,
            "health": 80
        }"#;
        let sample = MonitorSample::from_json(legacy).expect("legacy json parses");
        assert!((sample.cpu_percent - 15.0).abs() < 0.001);
        assert!(sample.per_core_cpu.is_empty());
        assert_eq!(sample.swap_total_bytes, 0);
        assert_eq!(sample.load_avg, [0.0; 3]);
        assert_eq!(sample.uptime_secs, 0);
        assert_eq!(sample.cpu_temp_c, None);
        assert_eq!(sample.gpu_temp_c, None);
        assert!(sample.disks.is_empty());
        assert!(sample.interfaces.is_empty());
        assert!(sample.top_processes.is_empty());
    }

    #[test]
    fn evaluate_alerts_detects_warnings_and_critical_breaches() {
        let thresholds = AlertThresholds::default();
        let healthy = MonitorSample::simulated(20.0, 40.0, Some(38.0));
        assert!(evaluate_alerts(&healthy, &thresholds).is_empty());

        let mut stressed = MonitorSample::simulated(96.0, 88.0, Some(72.0));
        stressed.swap_total_bytes = 1000;
        stressed.swap_used_bytes = 750;
        stressed.swap_percent = 75.0;
        stressed.disks.push(DiskStat {
            name: "/dev/nvme0n1p1".into(),
            mount_point: "/".into(),
            fs_type: "ext4".into(),
            total_bytes: 1000,
            available_bytes: 40, // 96% used
            read_bps: 0,
            write_bps: 0,
        });

        let alerts = evaluate_alerts(&stressed, &thresholds);
        assert_eq!(alerts.len(), 5);
        assert!(alerts
            .iter()
            .any(|a| a.metric == AlertMetric::Cpu && a.severity == AlertSeverity::Critical));
        assert!(alerts
            .iter()
            .any(|a| a.metric == AlertMetric::Memory && a.severity == AlertSeverity::Warning));
        assert!(alerts
            .iter()
            .any(|a| a.metric == AlertMetric::Swap && a.severity == AlertSeverity::Warning));
        assert!(alerts.iter().any(|a| a.metric == AlertMetric::DiskUsage
            && a.severity == AlertSeverity::Critical
            && a.subject.as_deref() == Some("/")));
        assert!(alerts
            .iter()
            .any(|a| a.metric == AlertMetric::DiskTemperature
                && a.severity == AlertSeverity::Critical));
    }
}
