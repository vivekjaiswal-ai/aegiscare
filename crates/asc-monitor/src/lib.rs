//! Performance monitoring for the ASC clean-room rebuild.
//!
//! The shipped product has a separate `Monitor.exe` / `MonitorDisk.exe` that
//! feed the dashboard health ring and the tray icon. This crate provides the
//! same observable pieces:
//!
//! * [`MonitorSample`] — CPU, memory, disk and network throughput plus the
//!   optional disk temperature for one instant.
//! * [`Monitor`] — sysinfo-backed sampler with a ring-buffer history and
//!   averages.
//! * [`HealthLevel`] / [`HealthWriter`] — reader/writer for
//!   `%USERPROFILE%\AppData\LocalLow\IObit\Advanced SystemCare\HealthLevel.ini`
//!   (`[Health] Level`, `LastUpdate`, `By`). The `By` values match the ones
//!   observed in `Display.log`: `By_Service`, `By_ASC`, `By_Tray`.
//! * [`ServiceHistory`] — `ASCServiceLog\history.ini` with the observed
//!   `[YYYY-MM-DD]` / `HH:MM:SS=2 GB` layout, 90 day retention and size
//!   parsing/formatting.
//!
//! ```no_run
//! use std::time::Duration;
//! use asc_monitor::Monitor;
//!
//! let mut monitor = Monitor::new(Duration::from_secs(5));
//! let sample = monitor.sample();
//! println!("health={} cpu={:.1}% mem={:.1}%", sample.health, sample.cpu_percent, sample.mem_percent);
//! ```

pub mod health;
pub mod monitor;
pub mod sample;
pub mod service_history;

pub use health::{write_health_level, HealthLevel, HealthWriter};
pub use monitor::{
    average_samples, export_json, export_json_pretty, Monitor, DEFAULT_HISTORY_CAPACITY,
    MAX_TOP_PROCESSES,
};
pub use sample::{
    evaluate_alerts, health_score, memory_percent, AlertMetric, AlertSeverity, AlertThresholds,
    DiskStat, MonitorAlert, MonitorSample, NetInterfaceStat, TopProcess, HEALTH_CPU_WEIGHT,
    HEALTH_IO_WEIGHT, HEALTH_MEM_WEIGHT, HEALTH_TEMP_WEIGHT,
};
pub use service_history::{
    format_size, parse_size, ServiceHistory, ServiceHistoryEntry, HISTORY_RETENTION_DAYS,
};
