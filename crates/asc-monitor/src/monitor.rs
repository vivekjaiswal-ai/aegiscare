//! sysinfo-backed sampler, ring-buffer history and averages.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use chrono::Utc;
use sysinfo::{Components, Disks, Networks, ProcessRefreshKind, ProcessesToUpdate, System};

use crate::sample::{
    health_score, memory_percent, DiskStat, MonitorSample, NetInterfaceStat, TopProcess,
};

/// Default number of samples kept in the in-memory ring buffer.
pub const DEFAULT_HISTORY_CAPACITY: usize = 300;

/// Maximum number of top processes included in each [`MonitorSample`].
pub const MAX_TOP_PROCESSES: usize = 8;

/// Labels that identify a disk temperature sensor. Motherboard/CPU sensors are
/// deliberately excluded so an unavailable disk sensor stays `None`.
const DISK_TEMP_KEYWORDS: &[&str] = &["disk", "drive", "nvme", "ssd", "hdd", "composite"];
const CPU_TEMP_KEYWORDS: &[&str] = &[
    "cpu", "coretemp", "package", "tctl", "tdie", "k10temp", "zenpower", "soc",
];
const GPU_TEMP_KEYWORDS: &[&str] = &[
    "gpu", "edge", "junction", "amdgpu", "nvidia", "radeon", "nouveau",
];

/// Cumulative byte counters read from the operating system.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct IoCounters {
    disk_read: u64,
    disk_write: u64,
    net_rx: u64,
    net_tx: u64,
}

/// Rate values derived from two counter snapshots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Rates {
    disk_read_bps: u64,
    disk_write_bps: u64,
    net_rx_bps: u64,
    net_tx_bps: u64,
}

impl IoCounters {
    fn rates_since(self, previous: Self, elapsed: Duration) -> Rates {
        Rates {
            disk_read_bps: rate_per_second(previous.disk_read, self.disk_read, elapsed),
            disk_write_bps: rate_per_second(previous.disk_write, self.disk_write, elapsed),
            net_rx_bps: rate_per_second(previous.net_rx, self.net_rx, elapsed),
            net_tx_bps: rate_per_second(previous.net_tx, self.net_tx, elapsed),
        }
    }
}

/// Byte rate between two cumulative counters.
///
/// Returns 0 when the elapsed time is zero/non-finite or when the counter went
/// backwards (interface reset, hot-unplugged device, counter wrap), so callers
/// never see `NaN` or a division panic.
pub fn rate_per_second(previous: u64, current: u64, elapsed: Duration) -> u64 {
    let seconds = elapsed.as_secs_f64();
    if !seconds.is_finite() || seconds <= 0.0 {
        return 0;
    }
    let delta = current.saturating_sub(previous) as f64;
    let rate = (delta / seconds).round();
    if !rate.is_finite() || rate <= 0.0 {
        0
    } else if rate >= u64::MAX as f64 {
        u64::MAX
    } else {
        rate as u64
    }
}

/// CPU/RAM/disk/network sampler.
///
/// `interval` is the intended sampling period; it is stored for callers (the
/// service/tray scheduler) and does not sleep inside [`Monitor::sample`].
pub struct Monitor {
    interval: Duration,
    history_capacity: usize,
    sys: System,
    disks: Disks,
    networks: Networks,
    components: Components,
    previous: IoCounters,
    previous_disks: BTreeMap<String, (u64, u64)>,
    previous_nets: BTreeMap<String, (u64, u64)>,
    last_sample_at: Instant,
    history: VecDeque<MonitorSample>,
}

impl Monitor {
    /// Create a monitor with the default history capacity
    /// ([`DEFAULT_HISTORY_CAPACITY`]).
    pub fn new(interval: Duration) -> Self {
        Self::with_history(interval, DEFAULT_HISTORY_CAPACITY)
    }

    /// Create a monitor with an explicit ring-buffer capacity.
    pub fn with_history(interval: Duration, history_capacity: usize) -> Self {
        let mut sys = System::new();
        sys.refresh_memory();
        sys.refresh_cpu_usage();

        let mut monitor = Self {
            interval,
            history_capacity,
            sys,
            disks: Disks::new_with_refreshed_list(),
            networks: Networks::new_with_refreshed_list(),
            components: Components::new_with_refreshed_list(),
            previous: IoCounters::default(),
            previous_disks: BTreeMap::new(),
            previous_nets: BTreeMap::new(),
            last_sample_at: Instant::now(),
            history: VecDeque::with_capacity(history_capacity.min(4096)),
        };
        monitor.previous = monitor.read_counters();
        monitor.previous_disks = monitor.read_disk_counters();
        monitor.previous_nets = monitor.read_net_counters();
        monitor
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    pub fn history_capacity(&self) -> usize {
        self.history_capacity
    }

    /// Take one live sample, update the ring buffer and return it.
    ///
    /// Rates are computed from the delta against the previous sample (or the
    /// monitor creation time for the very first sample) and the elapsed wall
    /// clock time.
    pub fn sample(&mut self) -> MonitorSample {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_sample_at);
        self.last_sample_at = now;

        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_cpu().with_memory(),
        );
        self.disks.refresh(true);
        self.networks.refresh(true);
        self.components.refresh(true);

        let counters = self.read_counters();
        let rates = counters.rates_since(self.previous, elapsed);
        self.previous = counters;

        let timestamp = Utc::now();
        let mem_total = self.sys.total_memory();
        let mem_used = self.sys.used_memory();
        let swap_total_bytes = self.sys.total_swap();
        let swap_used_bytes = self.sys.used_swap();
        let swap_percent = memory_percent(swap_total_bytes, swap_used_bytes);
        let load = System::load_average();
        let per_core_cpu: Vec<f32> = self
            .sys
            .cpus()
            .iter()
            .map(|cpu| {
                let v = cpu.cpu_usage();
                if v.is_finite() {
                    v.clamp(0.0, 100.0)
                } else {
                    0.0
                }
            })
            .collect();
        let disks = self.collect_disk_stats(elapsed);
        let interfaces = self.collect_net_stats(elapsed);
        let top_processes = self.collect_top_processes();
        let disk_temp_c = self.read_temperature(DISK_TEMP_KEYWORDS);
        let cpu_temp_c = self.read_temperature(CPU_TEMP_KEYWORDS);
        let gpu_temp_c = self.read_temperature(GPU_TEMP_KEYWORDS);

        let mut sample = MonitorSample::new(
            timestamp,
            self.sys.global_cpu_usage(),
            mem_total,
            mem_used,
            rates.disk_read_bps,
            rates.disk_write_bps,
            rates.net_rx_bps,
            rates.net_tx_bps,
            disk_temp_c,
        );
        sample.per_core_cpu = per_core_cpu;
        sample.swap_total_bytes = swap_total_bytes;
        sample.swap_used_bytes = swap_used_bytes;
        sample.swap_percent = swap_percent;
        sample.load_avg = [load.one, load.five, load.fifteen];
        sample.uptime_secs = System::uptime();
        sample.cpu_temp_c = cpu_temp_c;
        sample.gpu_temp_c = gpu_temp_c;
        sample.disks = disks;
        sample.interfaces = interfaces;
        sample.top_processes = top_processes;

        self.push_history(sample.clone());
        sample
    }

    /// Health level for an arbitrary sample, using the documented heuristic.
    pub fn health_level(&self, sample: &MonitorSample) -> u8 {
        health_score(
            sample.cpu_percent,
            sample.mem_percent,
            sample.disk_temp_c,
            sample.total_disk_bps(),
        )
    }

    /// Latest `limit` samples in chronological order (oldest first).
    pub fn history(&self, limit: usize) -> Vec<MonitorSample> {
        if limit == 0 {
            return Vec::new();
        }
        let skip = self.history.len().saturating_sub(limit);
        self.history.iter().skip(skip).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.history.len()
    }

    pub fn is_empty(&self) -> bool {
        self.history.is_empty()
    }

    pub fn latest(&self) -> Option<&MonitorSample> {
        self.history.back()
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
    }

    /// Average of the whole ring buffer, or `None` when it is empty.
    pub fn average(&self) -> Option<MonitorSample> {
        average_samples(self.history.iter())
    }

    /// Average of the newest `limit` samples.
    pub fn average_over(&self, limit: usize) -> Option<MonitorSample> {
        if limit == 0 {
            return None;
        }
        let skip = self.history.len().saturating_sub(limit);
        average_samples(self.history.iter().skip(skip))
    }

    /// JSON array of the newest `limit` samples (compact).
    pub fn history_json(&self, limit: usize) -> serde_json::Result<String> {
        export_json(&self.history(limit))
    }

    /// JSON array of the newest `limit` samples (pretty).
    pub fn history_json_pretty(&self, limit: usize) -> serde_json::Result<String> {
        export_json_pretty(&self.history(limit))
    }

    fn push_history(&mut self, sample: MonitorSample) {
        if self.history_capacity == 0 {
            return;
        }
        if self.history.len() == self.history_capacity {
            self.history.pop_front();
        }
        self.history.push_back(sample);
    }

    fn read_counters(&self) -> IoCounters {
        let mut counters = IoCounters::default();
        for disk in self.disks.list() {
            let usage = disk.usage();
            counters.disk_read = counters.disk_read.saturating_add(usage.total_read_bytes);
            counters.disk_write = counters
                .disk_write
                .saturating_add(usage.total_written_bytes);
        }
        for data in self.networks.list().values() {
            counters.net_rx = counters.net_rx.saturating_add(data.total_received());
            counters.net_tx = counters.net_tx.saturating_add(data.total_transmitted());
        }
        counters
    }

    fn read_disk_counters(&self) -> BTreeMap<String, (u64, u64)> {
        let mut out = BTreeMap::new();
        for disk in self.disks.list() {
            let key = disk.mount_point().to_string_lossy().into_owned();
            let usage = disk.usage();
            out.insert(key, (usage.total_read_bytes, usage.total_written_bytes));
        }
        out
    }

    fn read_net_counters(&self) -> BTreeMap<String, (u64, u64)> {
        let mut out = BTreeMap::new();
        for (name, data) in self.networks.list() {
            out.insert(
                name.clone(),
                (data.total_received(), data.total_transmitted()),
            );
        }
        out
    }

    fn collect_disk_stats(&mut self, elapsed: Duration) -> Vec<DiskStat> {
        let mut current_map = BTreeMap::new();
        let mut stats = Vec::new();
        for disk in self.disks.list() {
            let mount_point = disk.mount_point().to_string_lossy().into_owned();
            let usage = disk.usage();
            let (prev_r, prev_w) = self
                .previous_disks
                .get(&mount_point)
                .copied()
                .unwrap_or((usage.total_read_bytes, usage.total_written_bytes));
            current_map.insert(
                mount_point.clone(),
                (usage.total_read_bytes, usage.total_written_bytes),
            );
            stats.push(DiskStat {
                name: disk.name().to_string_lossy().into_owned(),
                mount_point,
                fs_type: disk.file_system().to_string_lossy().into_owned(),
                total_bytes: disk.total_space(),
                available_bytes: disk.available_space(),
                read_bps: rate_per_second(prev_r, usage.total_read_bytes, elapsed),
                write_bps: rate_per_second(prev_w, usage.total_written_bytes, elapsed),
            });
        }
        self.previous_disks = current_map;
        stats
    }

    fn collect_net_stats(&mut self, elapsed: Duration) -> Vec<NetInterfaceStat> {
        let mut current_map = BTreeMap::new();
        let mut stats = Vec::new();
        for (name, data) in self.networks.list() {
            let rx = data.total_received();
            let tx = data.total_transmitted();
            let (prev_rx, prev_tx) = self.previous_nets.get(name).copied().unwrap_or((rx, tx));
            current_map.insert(name.clone(), (rx, tx));
            stats.push(NetInterfaceStat {
                name: name.clone(),
                rx_bps: rate_per_second(prev_rx, rx, elapsed),
                tx_bps: rate_per_second(prev_tx, tx, elapsed),
                rx_errors: data.total_errors_on_received(),
                tx_errors: data.total_errors_on_transmitted(),
            });
        }
        self.previous_nets = current_map;
        stats.sort_by(|a, b| a.name.cmp(&b.name));
        stats
    }

    fn collect_top_processes(&self) -> Vec<TopProcess> {
        let mut procs: Vec<TopProcess> = self
            .sys
            .processes()
            .iter()
            .map(|(pid, proc_info)| {
                let cpu = proc_info.cpu_usage();
                TopProcess {
                    pid: pid.as_u32(),
                    name: proc_info.name().to_string_lossy().into_owned(),
                    cpu_percent: if cpu.is_finite() && cpu >= 0.0 {
                        cpu
                    } else {
                        0.0
                    },
                    memory_bytes: proc_info.memory(),
                }
            })
            .collect();
        procs.sort_by(|a, b| {
            b.cpu_percent
                .total_cmp(&a.cpu_percent)
                .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        procs.truncate(MAX_TOP_PROCESSES);
        procs
    }

    fn read_temperature(&self, keywords: &[&str]) -> Option<f32> {
        let mut best: Option<f32> = None;
        for component in self.components.list() {
            let label = component.label().to_ascii_lowercase();
            if !keywords.iter().any(|key| label.contains(key)) {
                continue;
            }
            let Some(temp) = component.temperature() else {
                continue;
            };
            if !temp.is_finite() || temp <= 0.0 {
                continue;
            }
            best = Some(best.map_or(temp, |current: f32| current.max(temp)));
        }
        best
    }
}

/// Average a sequence of samples.
///
/// Totals and rates are averaged, `mem_percent` and `health` are recomputed
/// from those averages, and the timestamp is the newest sample's timestamp.
pub fn average_samples<'a>(
    samples: impl IntoIterator<Item = &'a MonitorSample>,
) -> Option<MonitorSample> {
    let mut count: u64 = 0;
    let mut cpu = 0.0f64;
    let mut mem_total = 0.0f64;
    let mut mem_used = 0.0f64;
    let mut disk_read = 0.0f64;
    let mut disk_write = 0.0f64;
    let mut net_rx = 0.0f64;
    let mut net_tx = 0.0f64;
    let mut temp_sum = 0.0f64;
    let mut temp_count: u64 = 0;
    let mut timestamp = None;

    for sample in samples {
        count += 1;
        cpu += f64::from(sample.cpu_percent);
        mem_total += sample.mem_total as f64;
        mem_used += sample.mem_used as f64;
        disk_read += sample.disk_read_bps as f64;
        disk_write += sample.disk_write_bps as f64;
        net_rx += sample.net_rx_bps as f64;
        net_tx += sample.net_tx_bps as f64;
        if let Some(temp) = sample.disk_temp_c {
            temp_sum += f64::from(temp);
            temp_count += 1;
        }
        timestamp = Some(sample.timestamp);
    }

    if count == 0 {
        return None;
    }
    let n = count as f64;
    let mem_total_avg = mem_total / n;
    let mem_used_avg = mem_used / n;
    Some(MonitorSample::new(
        timestamp.unwrap_or_else(Utc::now),
        (cpu / n) as f32,
        mem_total_avg.round() as u64,
        mem_used_avg.round() as u64,
        (disk_read / n).round() as u64,
        (disk_write / n).round() as u64,
        (net_rx / n).round() as u64,
        (net_tx / n).round() as u64,
        if temp_count == 0 {
            None
        } else {
            Some((temp_sum / temp_count as f64) as f32)
        },
    ))
}

/// Compact JSON export used by `asc monitor --json` and the GUI.
pub fn export_json(samples: &[MonitorSample]) -> serde_json::Result<String> {
    serde_json::to_string(samples)
}

/// Pretty JSON export for reports and debugging.
pub fn export_json_pretty(samples: &[MonitorSample]) -> serde_json::Result<String> {
    serde_json::to_string_pretty(samples)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::MonitorSample;

    #[test]
    fn rates_use_elapsed_time() {
        assert_eq!(rate_per_second(1_000, 4_000, Duration::from_secs(2)), 1_500);
        assert_eq!(
            rate_per_second(0, 1024 * 1024, Duration::from_millis(500)),
            2 * 1024 * 1024
        );
    }

    #[test]
    fn rates_guard_zero_and_backwards_counters() {
        assert_eq!(rate_per_second(10, 20, Duration::ZERO), 0);
        assert_eq!(rate_per_second(50, 10, Duration::from_secs(1)), 0);
        assert_eq!(rate_per_second(0, 0, Duration::from_secs(1)), 0);
    }

    #[test]
    fn ring_buffer_keeps_newest_samples() {
        let mut monitor = Monitor::with_history(Duration::from_secs(1), 3);
        for level in 0..5 {
            monitor.push_history(MonitorSample::simulated(level as f32, 20.0, None));
        }
        assert_eq!(monitor.len(), 3);
        let history = monitor.history(10);
        assert_eq!(history.len(), 3);
        assert_eq!(history[2].cpu_percent, 4.0);
        assert_eq!(monitor.history(0).len(), 0);
        assert_eq!(monitor.history(1).len(), 1);
        assert_eq!(monitor.history(1)[0].cpu_percent, 4.0);
    }

    #[test]
    fn average_is_computed_from_history() {
        let mut monitor = Monitor::with_history(Duration::from_secs(1), 10);
        monitor.push_history(MonitorSample::new(
            Utc::now(),
            10.0,
            0,
            0,
            100,
            200,
            300,
            400,
            Some(40.0),
        ));
        monitor.push_history(MonitorSample::new(
            Utc::now(),
            30.0,
            0,
            0,
            300,
            400,
            500,
            600,
            Some(60.0),
        ));
        let avg = monitor.average().expect("history not empty");
        assert!((avg.cpu_percent - 20.0).abs() < 0.001);
        assert_eq!(avg.disk_read_bps, 200);
        assert_eq!(avg.disk_write_bps, 300);
        assert_eq!(avg.net_rx_bps, 400);
        assert_eq!(avg.net_tx_bps, 500);
        assert_eq!(avg.disk_temp_c, Some(50.0));
        assert_eq!(monitor.average_over(1).unwrap().cpu_percent, 30.0);
        assert!(monitor.average_over(0).is_none());
    }

    #[test]
    fn live_sample_is_within_bounds() {
        let mut monitor = Monitor::new(Duration::from_secs(1));
        let sample = monitor.sample();
        assert!(sample.cpu_percent.is_finite());
        assert!((0.0..=100.0).contains(&sample.cpu_percent));
        assert!((0.0..=100.0).contains(&sample.mem_percent));
        assert!(sample.health <= 100);
        assert!(sample.swap_percent.is_finite());
        assert!((0.0..=100.0).contains(&sample.swap_percent));
        assert!(!sample.per_core_cpu.is_empty());
        assert!(sample.top_processes.len() <= MAX_TOP_PROCESSES);
        assert_eq!(monitor.latest().unwrap().timestamp, sample.timestamp);
        let json = monitor.history_json(10).unwrap();
        let decoded: Vec<MonitorSample> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].per_core_cpu.len(), sample.per_core_cpu.len());
    }
}
