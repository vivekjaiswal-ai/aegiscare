use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

use xtask::bench::{self, BenchOptions};
use xtask::check::{self, CheckOptions};
use xtask::doctor;
use xtask::package::{self, PackageOptions};
use xtask::parity::{self, ParityOptions};
use xtask::staging::{self, StageOptions};
use xtask::util::{resolve, workspace_root};

#[derive(Debug, Parser)]
#[command(
    name = "xtask",
    version,
    about = "Build automation for the ASC-RS clean-room rebuild",
    long_about = "Resource staging, parity reporting, packaging, checks and diagnostics for the \
                  Advanced SystemCare clean-room Rust rebuild. Every path is resolved relative to \
                  the workspace root unless it is absolute."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate original bundled resources (never proprietary IObit assets).
    #[command(name = "stage-resources")]
    StageResources {
        /// Resource output directory (default: resources).
        #[arg(long, value_name = "DIR")]
        resources: Option<PathBuf>,
        /// User-owned installation to link/copy into resources/local for local
        /// testing only. Never packaged.
        #[arg(long, value_name = "DIR")]
        from_install: Option<PathBuf>,
        /// Show what would be written without touching the filesystem.
        #[arg(long)]
        dry_run: bool,
    },
    /// Emit JSON + Markdown parity report from docs/ANALYSIS.md and crate sources.
    Parity {
        /// Observed analysis document.
        #[arg(long, value_name = "FILE", default_value = "docs/ANALYSIS.md")]
        analysis: PathBuf,
        /// Optional hand-maintained parity document used for status overrides.
        #[arg(long, value_name = "FILE", default_value = "docs/PARITY.md")]
        parity_doc: PathBuf,
        /// Workspace crates directory.
        #[arg(long, value_name = "DIR", default_value = "crates")]
        crates: PathBuf,
        /// JSON output path.
        #[arg(long, value_name = "FILE", default_value = "dist/parity-report.json")]
        json: PathBuf,
        /// Markdown output path.
        #[arg(long, value_name = "FILE", default_value = "dist/parity-report.md")]
        markdown: PathBuf,
    },
    /// Build release binaries, assemble dist/asc-rs-<version>/ and zip it.
    Package {
        /// Cross-compile target (for example x86_64-pc-windows-gnu or
        /// x86_64-unknown-linux-gnu). Toolchains are never installed by xtask.
        #[arg(long, value_name = "TRIPLE")]
        target: Option<String>,
        /// Override the package version (default: observed Update.ini version,
        /// then the Cargo workspace version).
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Output directory (default: dist).
        #[arg(long, value_name = "DIR")]
        dist: Option<PathBuf>,
        /// Reuse an existing release build instead of running cargo build.
        #[arg(long)]
        skip_build: bool,
        /// Do not regenerate original resources before packaging.
        #[arg(long)]
        no_stage: bool,
        /// Assemble the package directory but do not create a zip.
        #[arg(long)]
        no_zip: bool,
    },
    /// cargo fmt --check, optional clippy -D warnings, cargo test --workspace.
    Check {
        /// Also run cargo clippy --workspace --all-targets -- -D warnings.
        #[arg(long)]
        clippy: bool,
        /// Skip cargo test (formatting/clippy only).
        #[arg(long)]
        no_test: bool,
    },
    /// Report toolchain, targets, reference install, resources and OS.
    Doctor,
    /// Generate a temporary junk tree and time `asc scan --json`.
    #[command(name = "bench-scan")]
    BenchScan {
        /// Path to the asc binary (default: target/{release,debug}/asc).
        #[arg(long, value_name = "FILE")]
        binary: Option<PathBuf>,
        /// Number of timed scan runs.
        #[arg(long, default_value_t = 1)]
        runs: usize,
        /// Files per junk category.
        #[arg(long, default_value_t = 50)]
        files: usize,
        /// Base file size in bytes.
        #[arg(long, default_value_t = 8192)]
        file_size: usize,
        /// Pass --deep to the scanner.
        #[arg(long)]
        deep: bool,
        /// Keep the generated temporary tree.
        #[arg(long)]
        keep: bool,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let root = workspace_root();
    match Cli::parse().command {
        Command::StageResources {
            resources,
            from_install,
            dry_run,
        } => {
            let resources = resolve(
                &root,
                resources.unwrap_or_else(|| PathBuf::from("resources")),
            );
            let from_install = from_install.map(|path| resolve(&root, path));
            let report = staging::stage_resources(&StageOptions {
                resources: &resources,
                from_install: from_install.as_deref(),
                dry_run,
            })?;
            println!(
                "{} {} original resource files ({} bytes)",
                if dry_run {
                    "would generate"
                } else {
                    "generated"
                },
                report.generated,
                report.bytes
            );
            if report.adopted > 0 {
                println!(
                    "  adopted existing original rule/seed files: {}",
                    report.adopted
                );
            }
            println!("  manifest: {}", report.manifest_path.display());
            if report.removed > 0 {
                println!("  removed stale staged files: {}", report.removed);
            }
            for (kind, count) in &report.kinds {
                println!("  {kind:<18} {count}");
            }
            if report.local.enabled {
                println!(
                    "  local overlay: {} linked, {} copied ({} bytes)",
                    report.local.linked, report.local.copied, report.local.bytes
                );
                if let Some(path) = &report.local.manifest_path {
                    println!("  local manifest: {}", path.display());
                }
                println!("  resources/local/ is git-ignored and never packaged");
            }
            if dry_run {
                println!("  dry run: no files were written");
            }
        }
        Command::Parity {
            analysis,
            parity_doc,
            crates,
            json,
            markdown,
        } => {
            let options = ParityOptions {
                analysis: resolve(&root, analysis),
                parity_doc: resolve(&root, parity_doc),
                crates: resolve(&root, crates),
            };
            let json = resolve(&root, json);
            let markdown = resolve(&root, markdown);
            let report = parity::build_report(&root, &options)?;
            parity::write_report(&report, &json, &markdown)?;
            let summary = &report.summary;
            println!(
                "parity: {} modules ({} observed), {} implemented, {} partial, {} stub, {} missing",
                summary.modules,
                summary.observed_in_analysis,
                summary.implemented,
                summary.partial,
                summary.stub,
                summary.missing
            );
            println!("  json    : {}", json.display());
            println!("  markdown: {}", markdown.display());
        }
        Command::Package {
            target,
            version,
            dist,
            skip_build,
            no_stage,
            no_zip,
        } => {
            let dist = dist.map(|path| resolve(&root, path));
            let report = package::package(
                &root,
                &PackageOptions {
                    target,
                    version,
                    dist,
                    skip_build,
                    no_stage,
                    no_zip,
                },
            )?;
            println!("package: {}", report.package_dir.display());
            println!("  version  : {}", report.version);
            println!(
                "  target   : {}",
                report.target.as_deref().unwrap_or("host")
            );
            println!(
                "  binaries : {}",
                if report.binaries.is_empty() {
                    "<none>".to_string()
                } else {
                    report.binaries.join(", ")
                }
            );
            println!(
                "  resources: {} original files, {} bytes",
                report.resource_files, report.resource_bytes
            );
            if let Some(zip) = &report.zip_path {
                println!(
                    "  zip      : {} ({} bytes)",
                    zip.display(),
                    report.zip_bytes
                );
            }
        }
        Command::Check { clippy, no_test } => {
            check::run_check(&root, &CheckOptions { clippy, no_test })?;
        }
        Command::Doctor => doctor::run(&root)?,
        Command::BenchScan {
            binary,
            runs,
            files,
            file_size,
            deep,
            keep,
        } => {
            bench::run(
                &root,
                &BenchOptions {
                    binary,
                    runs,
                    files,
                    file_size,
                    deep,
                    keep,
                },
            )?;
        }
    }
    Ok(())
}
