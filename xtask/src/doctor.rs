//! `xtask doctor`: environment and resource diagnostics.

use std::fs;
use std::path::Path;

use anyhow::Result;

use asc_core::AppPaths;

use crate::manifest::{ResourceManifest, MANIFEST_NAME};
use crate::util::{command_exists, command_line, command_output, host_triple};
use crate::version::reference_version;

pub fn run(root: &Path) -> Result<()> {
    println!("ASC-RS doctor");
    println!("=============");
    println!("workspace     : {}", root.display());
    println!(
        "os            : {} {} ({})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::env::consts::FAMILY
    );
    println!(
        "host triple   : {}",
        host_triple().unwrap_or_else(|| "<unknown>".to_string())
    );
    println!(
        "rustc         : {}",
        command_line("rustc", &["--version"]).unwrap_or_else(|| "not found".to_string())
    );
    println!(
        "cargo         : {}",
        command_line("cargo", &["--version"]).unwrap_or_else(|| "not found".to_string())
    );
    println!(
        "rustfmt       : {}",
        command_line("cargo", &["fmt", "--version"]).unwrap_or_else(|| command_line(
            "rustfmt",
            &["--version"]
        )
        .unwrap_or_else(|| { "not installed (rustup component add rustfmt)".to_string() }))
    );
    println!(
        "clippy        : {}",
        command_line("cargo", &["clippy", "--version"])
            .unwrap_or_else(|| "not installed (rustup component add clippy)".to_string())
    );

    println!();
    println!("Targets");
    println!("-------");
    print_targets();
    print_cross_tools();

    println!();
    println!("Reference installation (read-only evidence)");
    println!("-------------------------------------------");
    let reference = root.join("reference").join("asc");
    if reference.is_dir() {
        println!("path          : {} [present]", reference.display());
        match reference_version(&reference) {
            Some(version) => println!("product       : observed version {version}"),
            None => println!("product       : Update/Update.ini not found or unparsable"),
        }
        println!(
            "languages     : {} Language/*.lng, {} Toolbox_Language/*.lng",
            count_extension(&reference.join("Language"), "lng"),
            count_extension(&reference.join("Toolbox_Language"), "lng"),
        );
        println!(
            "databases     : {} Database/*.db, {} Database/*.dbd (not staged)",
            count_extension(&reference.join("Database"), "db"),
            count_extension(&reference.join("Database"), "dbd"),
        );
        println!("note          : never written to; proprietary assets are never staged");
    } else {
        println!("path          : {} [missing]", reference.display());
        println!("note          : set ASC_INSTALL_DIR to an installed copy for runtime evidence");
    }

    println!();
    println!("Resources and environment");
    println!("-------------------------");
    for name in ["ASC_INSTALL_DIR", "ASC_ROOT"] {
        match std::env::var_os(name) {
            Some(value) => println!("{name:<14}: {} (set)", Path::new(&value).display()),
            None => println!("{name:<14}: <unset>"),
        }
    }
    let paths = AppPaths::discover();
    println!("install dir   : {}", paths.install_dir.display());
    println!("data dir      : {}", paths.data_dir.display());

    let resources = root.join("resources");
    let local = resources.join("local");
    println!("resources     : {}", resources.display());
    match ResourceManifest::load(&resources.join(MANIFEST_NAME)) {
        Ok(manifest) => {
            println!(
                "manifest      : {} original files, {} bytes",
                manifest.files.len(),
                manifest.total_bytes()
            );
            match manifest.verify(&resources) {
                Ok(issues) if issues.is_empty() => println!("integrity     : ok"),
                Ok(issues) => {
                    println!("integrity     : {} problem(s)", issues.len());
                    for issue in issues.iter().take(5) {
                        println!("  - {}: {}", issue.path, issue.problem);
                    }
                }
                Err(err) => println!("integrity     : verification failed: {err:#}"),
            }
            for (kind, count) in manifest.by_kind() {
                println!("  {kind:<20} {count}");
            }
        }
        Err(_) => println!("manifest      : missing (run `cargo run -p xtask -- stage-resources`)"),
    }
    if local.is_dir() {
        println!(
            "local overlay : {} ({} bytes, git-ignored, never packaged)",
            local.display(),
            crate::util::tree_size(&local)
        );
    } else {
        println!("local overlay : <absent> (optional; --from-install creates it)");
    }

    println!();
    println!("Reference policy: proprietary files under reference/ are read-only evidence.");
    println!("Runtime assets from your own installation can be exposed with ASC_INSTALL_DIR");
    println!("or staged locally with `stage-resources --from-install <dir>` (never packaged).");
    Ok(())
}

fn print_targets() {
    let installed = command_output("rustup", &["target", "list", "--installed"])
        .filter(|output| !output.is_empty());
    match installed {
        Some(list) => {
            for target in list.lines().map(str::trim).filter(|line| !line.is_empty()) {
                println!("installed     : {target}");
            }
        }
        None => {
            let host = host_triple().unwrap_or_else(|| "<unknown>".to_string());
            println!("installed     : {host} (rustup not available; host only)");
            println!("               : check `rustc --print target-libdir --target <triple>`");
        }
    }
    for target in ["x86_64-pc-windows-gnu", "x86_64-unknown-linux-gnu"] {
        let sysroot = command_output("rustc", &["--print", "sysroot"]);
        let installed = sysroot
            .map(|root| {
                Path::new(&root)
                    .join("lib")
                    .join("rustlib")
                    .join(target)
                    .join("lib")
                    .is_dir()
            })
            .unwrap_or(false);
        println!(
            "package target: {target} [{}]",
            if installed {
                "rust std present"
            } else {
                "not installed"
            }
        );
    }
}

fn print_cross_tools() {
    for (name, tool) in [
        ("mingw linker", "x86_64-w64-mingw32-gcc"),
        ("linux cc", "x86_64-linux-gnu-gcc"),
        ("zip cli", "zip"),
    ] {
        let status = if command_exists(tool) {
            "found"
        } else {
            "not found"
        };
        println!("{name:<14}: {tool} [{status}]");
    }
}

fn count_extension(dir: &Path, extension: &str) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .path()
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext.eq_ignore_ascii_case(extension))
                .unwrap_or(false)
        })
        .count()
}
