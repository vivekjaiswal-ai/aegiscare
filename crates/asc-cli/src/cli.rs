//! Clap command surface for the `aegis` binary.
//!
//! The command tree mirrors the shipped executables and the CLI contract in
//! `docs/CONTRACTS.md`:
//!
//! ```text
//! aegis scan | clean | optimize | registry | privacy | startup | monitor
//!     | service | tray | update | surfing | gui | report | doctor
//! ```
//!
//! The global options are accepted before or after a subcommand because they
//! describe the installation (`--install-dir`, `--data-dir`, `--root`), the
//! presentation (`--json`, `--verbose`) or the safety policy (`--yes`).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// AegisCare command line.
#[derive(Debug, Parser)]
#[command(
    name = "aegis",
    version = asc_core::APP_VERSION,
    about = "AegisCare · Clean · Optimize · Protect",
    long_about = "AegisCare 1.0.0 — Clean · Optimize · Protect\n\n\
                  Offline system care for Windows, Linux and macOS. Scan and fix \
                  commands are dry-run by default; pass --yes to apply a change.\n\n\
                  Exit codes: 0 success, 1 runtime error, 2 usage error, \
                  3 feature not available in this build.",
    after_help = "Examples:\n  aegis scan --deep --json\n  aegis clean --yes\n  \
                  aegis registry scan --modules wmRegistryFix\n  aegis doctor"
)]
pub struct Cli {
    /// Installation directory (contains Language/, Update/, Database/).
    #[arg(long, global = true, value_name = "DIR")]
    pub install_dir: Option<PathBuf>,

    /// Writable user-data directory (contains Main.ini, asc.db).
    #[arg(long, global = true, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// Isolated simulation root: install/, temp/, windows/, appdata/ ...
    #[arg(long, global = true, value_name = "DIR", conflicts_with_all = ["install_dir", "data_dir"])]
    pub root: Option<PathBuf>,

    /// UI language name or code (for example English or de).
    #[arg(long, global = true, value_name = "LANG")]
    pub language: Option<String>,

    /// Print progress and diagnostic detail on stderr.
    #[arg(long, short = 'v', global = true)]
    pub verbose: bool,

    /// Apply a mutating command (without it every fix is a dry run).
    #[arg(long, short = 'y', global = true)]
    pub yes: bool,

    /// Acknowledge that --install-dir/--data-dir point inside reference/.
    /// This only permits read-only commands; mutating commands still refuse.
    #[arg(long, global = true)]
    pub allow_reference: bool,

    /// Emit machine-readable JSON instead of the human report.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan the machine, report problems and bytes per module.
    Scan(ScanArgs),
    /// Clean junk files (and optionally privacy traces).
    Clean(CleanArgs),
    /// RAM, internet, disk and system optimization.
    Optimize(OptimizeArgs),
    /// Registry scan, fix and defrag.
    Registry {
        #[command(subcommand)]
        command: RegistryCommand,
    },
    /// Privacy sweep scan and clean.
    Privacy {
        #[command(subcommand)]
        command: PrivacyCommand,
    },
    /// Startup item inventory and enable/disable.
    Startup {
        #[command(subcommand)]
        command: StartupCommand,
    },
    /// Live CPU/RAM/disk/network samples and health level.
    Monitor(MonitorArgs),
    /// Install, uninstall or run the Windows service host.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Notification-area tray (headless on non-Windows).
    Tray(TrayArgs),
    /// Check for updates or download the published patch.
    Update {
        #[command(subcommand)]
        command: UpdateCommand,
    },
    /// Surfing Protection adblock/URL classifier test.
    Surfing {
        #[command(subcommand)]
        command: SurfingCommand,
    },
    /// Open the desktop UI.
    Gui(GuiArgs),
    /// Summarize configuration, history, health and backups.
    Report(ReportArgs),
    /// Print toolchain, paths, language and module diagnostics.
    Doctor,
}

impl Command {
    /// Stable command name used in JSON summaries.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Scan(_) => "scan",
            Self::Clean(_) => "clean",
            Self::Optimize(_) => "optimize",
            Self::Registry { .. } => "registry",
            Self::Privacy { .. } => "privacy",
            Self::Startup { .. } => "startup",
            Self::Monitor(_) => "monitor",
            Self::Service { .. } => "service",
            Self::Tray(_) => "tray",
            Self::Update { .. } => "update",
            Self::Surfing { .. } => "surfing",
            Self::Gui(_) => "gui",
            Self::Report(_) => "report",
            Self::Doctor => "doctor",
        }
    }
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Deep scan (module-specific exhaustive mode).
    #[arg(long)]
    pub deep: bool,

    /// Module ids or aliases (comma separated); defaults to the full scan set.
    #[arg(long, value_name = "IDS", value_delimiter = ',', num_args = 1..)]
    pub modules: Vec<String>,

    /// Accepted for symmetry; a scan never mutates the machine.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Report what would be removed without deleting anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Do not create a backup before removing files.
    #[arg(long)]
    pub no_backup: bool,

    /// Modules to clean (default: junk,privacy).
    #[arg(long, value_name = "IDS", value_delimiter = ',', num_args = 1..)]
    pub modules: Vec<String>,

    /// Run the v20 Custom Clean (large files and duplicates) instead of junk categories.
    #[arg(long)]
    pub custom: bool,

    /// With --custom, report large files only.
    #[arg(long, requires = "custom")]
    pub large: bool,

    /// With --custom, report duplicate files only.
    #[arg(long, requires = "custom")]
    pub duplicates: bool,

    /// Large-file threshold (for example 100MB). Default 100 MiB.
    #[arg(long, value_name = "SIZE", requires = "custom")]
    pub min_large: Option<String>,

    /// Duplicate-candidate threshold (for example 1MB). Default 1 MiB.
    #[arg(long, value_name = "SIZE", requires = "custom")]
    pub min_duplicate: Option<String>,

    /// Root to scan with --custom (repeatable). Defaults to the user profile.
    #[arg(long, value_name = "DIR", requires = "custom")]
    pub root: Vec<PathBuf>,

    /// Which duplicate to keep: first, oldest, newest.
    #[arg(
        long,
        value_name = "POLICY",
        default_value = "first",
        requires = "custom"
    )]
    pub keep: KeepPolicyArg,

    /// Explicit path to keep in every duplicate group (overrides --keep).
    #[arg(long, value_name = "PATH", requires = "custom")]
    pub keep_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeepPolicyArg {
    First,
    Oldest,
    Newest,
}

#[derive(Debug, Args)]
pub struct OptimizeArgs {
    /// Clean working sets / standby memory.
    #[arg(long, group = "optimize_kind")]
    pub ram: bool,

    /// Apply TCP autotuning suggestions.
    #[arg(long, group = "optimize_kind")]
    pub internet: bool,

    /// Estimate disk fragmentation.
    #[arg(long, group = "optimize_kind")]
    pub disk: bool,

    /// Apply system optimization tweaks.
    #[arg(long, group = "optimize_kind")]
    pub system: bool,

    /// Report what would change without applying it.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Subcommand)]
pub enum RegistryCommand {
    /// Scan registry consistency problems.
    Scan(RegistryScanArgs),
    /// Fix selected registry problems (writes a .reg backup first).
    Fix(RegistryFixArgs),
    /// Analyze and defragment registry hives.
    Defrag(DryRunArgs),
}

impl RegistryCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Scan(_) => "scan",
            Self::Fix(_) => "fix",
            Self::Defrag(_) => "defrag",
        }
    }
}

#[derive(Debug, Args)]
pub struct RegistryScanArgs {
    /// Deep scan (module-specific exhaustive mode).
    #[arg(long)]
    pub deep: bool,

    /// Accepted for symmetry; a scan never mutates the machine.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RegistryFixArgs {
    /// Report what would be fixed without changing the registry.
    #[arg(long)]
    pub dry_run: bool,

    /// Do not write the `.reg` rollback file.
    #[arg(long)]
    pub no_backup: bool,
}

#[derive(Debug, Subcommand)]
pub enum PrivacyCommand {
    /// Enumerate browser and shell privacy traces.
    Scan(PrivacyScanArgs),
    /// Remove selected privacy traces.
    Clean(PrivacyCleanArgs),
}

impl PrivacyCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Scan(_) => "scan",
            Self::Clean(_) => "clean",
        }
    }
}

#[derive(Debug, Args)]
pub struct PrivacyScanArgs {
    /// Accepted for symmetry; a scan never mutates the machine.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct PrivacyCleanArgs {
    /// Report what would be removed without deleting anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Do not back up browser databases before cleaning.
    #[arg(long)]
    pub no_backup: bool,
}

#[derive(Debug, Subcommand)]
pub enum StartupCommand {
    /// List startup entries.
    List,
    /// Disable a startup entry by name.
    Disable(StartupToggleArgs),
    /// Re-enable a startup entry by name.
    Enable(StartupToggleArgs),
}

impl StartupCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Disable(_) => "disable",
            Self::Enable(_) => "enable",
        }
    }
}

#[derive(Debug, Args)]
pub struct StartupToggleArgs {
    /// Startup entry name (case-insensitive, exact match is preferred).
    #[arg(value_name = "NAME")]
    pub name: String,

    /// Report what would change without touching the entry.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct MonitorArgs {
    /// Number of samples to print (default 1).
    #[arg(long, default_value_t = 1, value_name = "N")]
    pub count: u64,

    /// Seconds between samples (default 1).
    #[arg(long, default_value_t = 1, value_name = "SECS")]
    pub interval: u64,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Install the Windows service.
    Install(DryRunArgs),
    /// Uninstall the Windows service.
    Uninstall(DryRunArgs),
    /// Run the service in the foreground/service dispatcher.
    Run,
    /// Run the scheduler loop in the console (useful on Linux/CI).
    Console(ConsoleArgs),
}

impl ServiceCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Install(_) => "install",
            Self::Uninstall(_) => "uninstall",
            Self::Run => "run",
            Self::Console(_) => "console",
        }
    }
}

#[derive(Debug, Args)]
pub struct ConsoleArgs {
    /// Stop after this many maintenance ticks.
    #[arg(long, value_name = "N")]
    pub max_ticks: Option<u64>,
}

#[derive(Debug, Args)]
pub struct TrayArgs {
    /// Force the deterministic headless tray loop even on Windows.
    #[arg(long)]
    pub headless: bool,
}

#[derive(Debug, Subcommand)]
pub enum UpdateCommand {
    /// Compare Update/Update.ini with the built product version.
    Check(DryRunArgs),
    /// Download the published patch to Update/ (MD5 verified).
    Download(DryRunArgs),
}

impl UpdateCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Check(_) => "check",
            Self::Download(_) => "download",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum SurfingCommand {
    /// Classify a URL with the adblock/phishing rule set.
    Test(SurfingTestArgs),
}

impl SurfingCommand {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Test(_) => "test",
        }
    }
}

#[derive(Debug, Args)]
pub struct SurfingTestArgs {
    /// URL or host to classify.
    #[arg(value_name = "URL")]
    pub url: String,

    /// Adblock rule directory (default: <install>/Surfing Protection/Adblock/db).
    #[arg(long, value_name = "DIR")]
    pub rules: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct GuiArgs {
    /// Page to open.
    #[arg(long, value_enum, value_name = "PAGE")]
    pub page: Option<GuiPage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GuiPage {
    Dashboard,
    Scan,
    Results,
    Clean,
    SpeedUp,
    Protect,
    Rescue,
    Settings,
    About,
}

impl GuiPage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dashboard => "dashboard",
            Self::Scan => "scan",
            Self::Results => "results",
            Self::Clean => "clean",
            Self::SpeedUp => "speedup",
            Self::Protect => "protect",
            Self::Rescue => "rescue",
            Self::Settings => "settings",
            Self::About => "about",
        }
    }
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Number of history rows to include.
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub limit: usize,
}

/// Shared switch for commands that only mutate when applied.
#[derive(Debug, Args)]
pub struct DryRunArgs {
    /// Report what would change without applying it.
    #[arg(long)]
    pub dry_run: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("arguments should parse")
    }

    #[test]
    fn parses_global_flags_before_and_after_subcommand() {
        let cli = parse(&[
            "asc",
            "--install-dir",
            "/tmp/install",
            "--data-dir",
            "/tmp/data",
            "--language",
            "German",
            "--verbose",
            "--yes",
            "--allow-reference",
            "scan",
            "--deep",
            "--json",
        ]);
        assert_eq!(
            cli.install_dir.as_deref(),
            Some(std::path::Path::new("/tmp/install"))
        );
        assert_eq!(
            cli.data_dir.as_deref(),
            Some(std::path::Path::new("/tmp/data"))
        );
        assert_eq!(cli.language.as_deref(), Some("German"));
        assert!(cli.verbose);
        assert!(cli.yes);
        assert!(cli.allow_reference);
        assert!(cli.json);
        match cli.command {
            Command::Scan(args) => {
                assert!(args.deep);
                assert!(args.modules.is_empty());
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_module_lists_and_aliases() {
        let cli = parse(&[
            "asc",
            "scan",
            "--modules",
            "junk,registry",
            "--modules",
            "privacy",
        ]);
        match cli.command {
            Command::Scan(args) => {
                assert_eq!(args.modules, vec!["junk", "registry", "privacy"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_every_area() {
        let cases: &[&[&str]] = &[
            &["asc", "clean", "--dry-run", "--no-backup"],
            &["asc", "privacy", "scan", "--dry-run"],
            &["asc", "privacy", "clean", "--no-backup"],
            &["asc", "startup", "list"],
            &["asc", "startup", "disable", "Some Updater", "--dry-run"],
            &["asc", "startup", "enable", "Some Updater"],
            &["asc", "monitor", "--count", "3", "--interval", "2"],
            &["asc", "service", "install", "--dry-run"],
            &["asc", "service", "console", "--max-ticks", "2"],
            &["asc", "tray", "--headless"],
            &["asc", "update", "check"],
            &["asc", "update", "download", "--dry-run"],
            &[
                "asc",
                "surfing",
                "test",
                "https://example.com",
                "--rules",
                "/tmp/rules",
            ],
            &["asc", "gui", "--page", "dashboard"],
            &["asc", "report", "--limit", "5"],
            &["asc", "doctor"],
            &["asc", "registry", "scan", "--deep"],
            &["asc", "registry", "fix"],
            &["asc", "registry", "defrag"],
            &["asc", "optimize", "--ram", "--dry-run"],
        ];
        for case in cases {
            let cli = Cli::try_parse_from(*case)
                .unwrap_or_else(|error| panic!("could not parse {case:?}: {error}"));
            assert!(matches!(&cli.command, Command::Doctor) || !cli.command.name().is_empty());
        }
    }

    #[test]
    fn optimize_flags_are_mutually_exclusive() {
        let error = Cli::try_parse_from(["asc", "optimize", "--ram", "--disk"])
            .expect_err("expected a clap conflict");
        assert!(error.to_string().contains("cannot be used with"));
    }

    #[test]
    fn rejects_unknown_page_and_removed_edition_flag() {
        assert!(Cli::try_parse_from(["asc", "gui", "--page", "nope"]).is_err());
        assert!(Cli::try_parse_from(["asc", "--edition", "pro", "scan"]).is_err());
    }

    #[test]
    fn version_matches_the_aegiscare_release() {
        let command = Cli::command();
        assert_eq!(command.get_name(), "aegis");
        let version = command.get_version().unwrap_or("").to_string();
        assert_eq!(version, asc_core::APP_VERSION);
        assert_eq!(version, "1.0.0");
        let error = Cli::try_parse_from(["aegis", "--version"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
        assert!(error.to_string().contains("aegis 1.0.0"));
    }

    #[test]
    fn help_uses_the_aegiscare_brand_and_hides_edition_gating() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("AegisCare"));
        assert!(help.contains("Clean · Optimize · Protect"));
        for forbidden in ["Advanced SystemCare", "PRO", "Trial", "licen"] {
            assert!(
                !help.contains(forbidden),
                "help still contains {forbidden:?}:\n{help}"
            );
        }
        assert!(!help.contains("--edition"));
    }
}
