//! `xtask check`: formatting, optional clippy and the full test suite.

use std::path::Path;

use anyhow::{Context, Result};

use crate::util::run_inherit;

#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    pub clippy: bool,
    pub no_test: bool,
}

pub fn run_check(root: &Path, options: &CheckOptions) -> Result<()> {
    println!("==> cargo fmt --all -- --check");
    run_inherit("cargo", &["fmt", "--all", "--", "--check"], root)
        .context(
            "formatting check failed; run `cargo fmt --all` (install rustfmt with              `rustup component add rustfmt` if it is missing)",
        )?;

    if options.clippy {
        println!("==> cargo clippy --workspace --all-targets -- -D warnings");
        run_inherit(
            "cargo",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
            root,
        )
        .context("clippy failed (install it with `rustup component add clippy`)")?;
    }

    if !options.no_test {
        println!("==> cargo test --workspace");
        run_inherit("cargo", &["test", "--workspace"], root).context("workspace tests failed")?;
    }

    println!("check passed");
    Ok(())
}
