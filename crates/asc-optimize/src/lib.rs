//! Advanced SystemCare optimization modules (`wmRamClean`, `wmInternetBoost`,
//! `wmDiskDefrag`, `wmDiskCheck`, `wmSystemOptimization`).
//!
//! Every module implements [`asc_core::ScanModule`]. Scanning is read-only.
//! Fixes honour `dry_run`, `backup` and `selected`; registry changes are
//! preceded by a `.reg` backup and recorded in an [`ActionLog`] with old and
//! new values. External commands are only run when
//! [`OptimizeOptions::allow_system_commands`] is set, never during dry runs,
//! and always with a timeout. Simulation can be enabled explicitly or when
//! running against non-native simulation paths.

pub mod action_log;
pub mod command;
pub mod disk;
pub mod dns_benchmark;
pub mod internet;
pub mod ram;
pub mod settings;
pub mod system;

use std::time::Duration;

pub use action_log::{ActionLog, ActionRecord};
pub use command::{run_with_timeout, sanitize_drive, CommandOutcome, CommandSpec};
pub use disk::{
    defrag_command, disk_check_findings, diskutil_info_command, enumerate_native_volumes,
    enumerate_volumes, enumerate_volumes_for_paths, estimate_fragmentation,
    extract_block_device_name, fstrim_command, linux_hdd_advisory_command,
    optimize_command_for_volume, parse_nvme_smart_log_json, parse_proc_mounts,
    parse_rotational_flag, parse_smart_output, parse_smartctl_json, windows_defrag_analyze_command,
    DefragEngine, DiskCheck, DiskDefrag, HealthStatus, SmartTelemetry, VolumeInfo,
};
pub use dns_benchmark::{
    benchmark_dns_online, benchmark_dns_with_probe, curated_resolvers, dns_apply_advisories,
    macos_dns_advisory, DnsBenchmarkReport, DnsProbeResult, DnsResolver,
};
pub use internet::{
    apply_boost_findings, apply_linux_tcp_profile, autotuning_command, linux_tcp_profile_settings,
    macos_network_advisories, recommendations as internet_recommendations, rollback_sysctl_backup,
    sysctl_path, tcp_settings, write_sysctl_backup, ApplySettings, BoostApplyReport, InternetBoost,
    SysctlBackupEntry, SysctlBackupManifest, SysctlProfile, SysctlSnapshot, TcpFinding,
    TcpSettingSpec,
};
pub use ram::{
    analyze_ram, analyze_ram_with_options, estimate_reclaimable, is_protected_for_mode,
    is_protected_process, is_safe_process, is_safe_process_for_mode, is_server_protected_process,
    MemorySample, ProcessMemory, RamCandidate, RamCleaner, RamReport, PROTECTED_PROCESSES,
    SAFE_PROCESSES, SERVER_PROTECTED_PROCESSES,
};
pub use settings::{
    platform_store, write_reg_backup, BackupEntry, InMemoryStore, RegistryHive, SettingKey,
    SettingKind, SettingValue, SettingsStore,
};
pub use system::{
    apply_linux_kernel_profile, apply_system_findings, build_turbo_plan, linux_kernel_profile,
    macos_pmset_advisories, parse_pmset_output, power_plan_command,
    recommendations as system_recommendations, rollback_linux_kernel_backup, system_tweaks,
    LinuxKernelBackupEntry, LinuxKernelBackupManifest, LinuxKernelSetting, LinuxProfileApplyReport,
    SystemApplyReport, SystemApplySettings, SystemFinding, SystemOptimizer, SystemTweakSpec,
    TurboActionStep, TurboPlan, TurboProfile, TweakFixKind, HIGH_PERFORMANCE_GUID,
};

/// Shared safety switches for the optimizer modules.
#[derive(Debug, Clone, Copy)]
pub struct OptimizeOptions {
    /// Permit running `defrag.exe`, `powercfg.exe`, `chkdsk.exe`, etc.
    /// Defaults to `false`; scan code never needs it.
    pub allow_system_commands: bool,
    /// Hard timeout for external commands.
    pub command_timeout: Duration,
    /// Which Windows defrag front-end to use.
    pub defrag_engine: DefragEngine,
    /// Simulate mutations instead of touching the OS. Defaults to `false`;
    /// non-native simulation [`asc_core::AppPaths`] layouts are still treated
    /// as simulated so hermetic tests never mutate the live host.
    pub simulate: bool,
    /// B2B server-safe mode: protects databases, caches, JVMs, container
    /// runtimes, and reverse proxies from RAM trimming.
    pub server_safe: bool,
}

impl Default for OptimizeOptions {
    fn default() -> Self {
        Self {
            allow_system_commands: false,
            command_timeout: Duration::from_secs(120),
            defrag_engine: DefragEngine::default(),
            simulate: false,
            server_safe: false,
        }
    }
}

impl OptimizeOptions {
    /// True when execution should run in simulation mode: either explicitly
    /// requested via [`Self::simulate`] or because `paths` is not a native
    /// host layout.
    pub fn is_simulated(&self, paths: &asc_core::AppPaths) -> bool {
        self.simulate || !paths.is_native()
    }
    /// Enable external commands. This should only be set after an explicit user
    /// confirmation in the UI/CLI.
    pub fn with_system_commands(mut self, allow: bool) -> Self {
        self.allow_system_commands = allow;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    pub fn with_defrag_engine(mut self, engine: DefragEngine) -> Self {
        self.defrag_engine = engine;
        self
    }

    pub fn with_simulation(mut self, simulate: bool) -> Self {
        self.simulate = simulate;
        self
    }

    pub fn with_server_safe(mut self, server_safe: bool) -> Self {
        self.server_safe = server_safe;
        self
    }
}

/// Module ids owned by this crate, in the order the original scan runs them.
pub const OPTIMIZE_MODULES: [asc_core::ModuleId; 5] = [
    asc_core::ModuleId::InternetBoost,
    asc_core::ModuleId::SystemOptimization,
    asc_core::ModuleId::DiskDefrag,
    asc_core::ModuleId::DiskCheck,
    asc_core::ModuleId::RamClean,
];

#[cfg(test)]
mod tests {
    use super::*;
    use asc_core::ModuleId;

    #[test]
    fn defaults_are_conservative() {
        let options = OptimizeOptions::default();
        assert!(!options.allow_system_commands);
        assert_eq!(options.command_timeout, Duration::from_secs(120));
        assert_eq!(options.defrag_engine, DefragEngine::Defrag);
        assert!(!options.simulate);
    }

    #[test]
    fn module_ids_match_contract_keys() {
        assert_eq!(ModuleId::RamClean.key(), "wmRamClean");
        assert_eq!(ModuleId::InternetBoost.key(), "wmInternetBoost");
        assert_eq!(ModuleId::DiskDefrag.key(), "wmDiskDefrag");
        assert_eq!(ModuleId::DiskCheck.key(), "wmDiskCheck");
        assert_eq!(ModuleId::SystemOptimization.key(), "wmSystemOptimization");
        assert_eq!(OPTIMIZE_MODULES.len(), 5);
    }

    #[test]
    fn drive_sanitizer_is_available_from_crate_root() {
        assert_eq!(sanitize_drive("C:\\").as_deref(), Some("C:"));
        assert_eq!(sanitize_drive("C:\\Windows"), None);
    }
}
