//! `xtask bench-scan`: generate a temporary junk tree and time `asc scan`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};

use crate::util::{command_exists, ensure_dir, resolve};

#[derive(Debug, Clone, Default)]
pub struct BenchOptions {
    pub binary: Option<PathBuf>,
    pub runs: usize,
    pub files: usize,
    pub file_size: usize,
    pub deep: bool,
    pub keep: bool,
}

pub fn run(root: &Path, options: &BenchOptions) -> Result<()> {
    let Some(binary) = find_binary(root, options.binary.as_deref())? else {
        println!("bench-scan: no `asc` binary found; skipping.");
        println!("  build one with: cargo build -p asc-cli --release");
        println!("  or pass --binary <path>");
        return Ok(());
    };
    let runs = options.runs.max(1);
    let files = options.files;
    let file_size = options.file_size.max(1);

    let temp = tempfile::Builder::new()
        .prefix("asc-rs-bench-")
        .tempdir()
        .context("creating benchmark temporary directory")?;
    let bench_root = temp.path().to_path_buf();
    let junk_root = bench_root.join("junk");
    let temp_dir = bench_root.join("temp");
    let scanner_temp = temp_dir.join("asc-rs");
    let home = bench_root.join("home");
    let asc_root = bench_root.join("asc-root");
    for dir in [
        &temp_dir,
        &scanner_temp.join("user"),
        &home,
        &asc_root,
        &junk_root.join("cache"),
        &junk_root.join("logs"),
        &junk_root.join("downloads"),
        &junk_root.join("thumbnails"),
        &junk_root.join("recycle"),
    ] {
        ensure_dir(dir)?;
    }

    let categories = ["cache", "logs", "downloads", "thumbnails", "recycle"];
    let mut written = 0usize;
    let mut bytes = 0u64;
    for (category_index, category) in categories.iter().enumerate() {
        let dir = junk_root.join(category);
        for index in 0..files {
            let size = file_size + index * 13 + category_index * 7;
            let path = dir.join(format!("junk-{category_index}-{index}.tmp"));
            let payload = vec![b'x'; size];
            fs::write(&path, &payload).with_context(|| format!("writing {}", path.display()))?;
            written += 1;
            bytes += size as u64;
        }
    }
    // Files that the user temp scanners normally pick up. `AppPaths` maps
    // %TEMP% to `<TMPDIR>/asc-rs` on Linux, so populate both that directory
    // and the plain temp root used by installer-log rules.
    for index in 0..files {
        let path = temp_dir.join(format!("asc-rs-bench-{index}.tmp"));
        fs::write(&path, vec![b't'; file_size])
            .with_context(|| format!("writing {}", path.display()))?;
        make_old(&path, 30);
        written += 1;
        bytes += file_size as u64;

        let path = scanner_temp
            .join("user")
            .join(format!("asc-rs-bench-{index}.tmp"));
        fs::write(&path, vec![b'u'; file_size])
            .with_context(|| format!("writing {}", path.display()))?;
        make_old(&path, 30);
        written += 1;
        bytes += file_size as u64;
    }

    println!("bench-scan");
    println!("  binary   : {}", binary.display());
    println!(
        "  junk files: {} files, {} bytes under {}",
        written,
        bytes,
        bench_root.display()
    );
    println!("  runs     : {runs}");
    println!();

    let resources = root.join("resources");
    let mut timings = Vec::with_capacity(runs);
    for run in 1..=runs {
        let mut command = Command::new(&binary);
        command.arg("scan");
        command.arg("--json");
        if options.deep {
            command.arg("--deep");
        }
        command
            .current_dir(root)
            .env("ASC_ROOT", &asc_root)
            .env("ASC_INSTALL_DIR", &resources)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("TMPDIR", &temp_dir)
            .env("TEMP", &temp_dir)
            .env("TMP", &temp_dir)
            .env("RUST_BACKTRACE", "1");
        let started = Instant::now();
        let output = command
            .output()
            .with_context(|| format!("running {}", binary.display()))?;
        let elapsed = started.elapsed();
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            eprintln!(
                "scan run {run} failed with {}:\n{}",
                output.status,
                tail(&stderr, 4000)
            );
            bail!("`asc scan --json` failed; see the scanner output above");
        }
        timings.push(elapsed);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let summary = parse_scan_summary(&stdout);
        println!(
            "  run {run}/{runs}: {:.3}s{}",
            elapsed.as_secs_f64(),
            summary
                .map(|summary| format!("  ({summary})"))
                .unwrap_or_default()
        );
    }

    let total: Duration = timings.iter().sum();
    let average = total.as_secs_f64() / timings.len() as f64;
    let fastest = timings.iter().min().copied().unwrap_or_default();
    let slowest = timings.iter().max().copied().unwrap_or_default();
    println!();
    println!(
        "  min {:.3}s  avg {:.3}s  max {:.3}s  over {} run(s)",
        fastest.as_secs_f64(),
        average,
        slowest.as_secs_f64(),
        timings.len()
    );

    if options.keep {
        println!("  kept temp tree: {}", bench_root.display());
        std::mem::forget(temp);
    } else {
        drop(temp);
    }
    Ok(())
}

/// Backdate benchmark files so scanners with age thresholds (the original
/// product defaults to 1-14 days) actually report them.
fn make_old(path: &Path, days: u64) {
    let Ok(file) = fs::OpenOptions::new().write(true).open(path) else {
        return;
    };
    let when = SystemTime::now()
        .checked_sub(Duration::from_secs(days.saturating_mul(86_400)))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let times = fs::FileTimes::new().set_modified(when).set_accessed(when);
    let _ = file.set_times(times);
}

fn find_binary(root: &Path, explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    if let Some(path) = explicit {
        let path = resolve(root, path);
        if !path.is_file() {
            bail!(
                "--binary path does not exist or is not a file: {}",
                path.display()
            );
        }
        return Ok(Some(path));
    }

    let mut candidates = Vec::new();
    for profile in ["release", "debug"] {
        for name in ["asc", "asc.exe"] {
            candidates.push(root.join("target").join(profile).join(name));
        }
        if let Some(host) = crate::util::host_triple() {
            for name in ["asc", "asc.exe"] {
                candidates.push(root.join("target").join(&host).join(profile).join(name));
            }
        }
    }
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(Some(candidate));
        }
    }
    for name in ["asc", "asc.exe"] {
        if command_exists(name) {
            if let Some(path) = crate::util::find_in_path(name) {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
}

fn parse_scan_summary(stdout: &str) -> Option<String> {
    let start = stdout.find('{')?;
    let end = stdout.rfind('}')?;
    let value: serde_json::Value = serde_json::from_str(&stdout[start..=end]).ok()?;
    let problems = ["total_problems", "problems", "problem_count"]
        .iter()
        .find_map(|key| value.get(*key).and_then(|item| item.as_u64()));
    let bytes = ["total_bytes", "bytes", "bytes_found"]
        .iter()
        .find_map(|key| value.get(*key).and_then(|item| item.as_u64()));
    match (problems, bytes) {
        (Some(problems), Some(bytes)) => Some(format!("{problems} problems, {bytes} bytes")),
        (Some(problems), None) => Some(format!("{problems} problems")),
        (None, Some(bytes)) => Some(format!("{bytes} bytes")),
        (None, None) => Some("scan completed".to_string()),
    }
}

fn tail(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut start = text.len() - limit;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_summary_from_noisy_output() {
        let output = "info: starting\n{\"module\":\"JunkFilesClean\",\"total_problems\":7,\"total_bytes\":1234}\nbye";
        assert_eq!(
            parse_scan_summary(output).as_deref(),
            Some("7 problems, 1234 bytes")
        );
        assert_eq!(parse_scan_summary("not json"), None);
    }

    #[test]
    fn tail_is_utf8_safe() {
        let text = "ééééé";
        assert_eq!(tail(text, 2), "é");
        assert_eq!(tail(text, 100), text);
    }
}
