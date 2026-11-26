## Summary
<!-- Describe what this PR changes and why. -->

## Related Issue
<!-- Closes #... -->

## Type of Change
- [ ] Bug fix
- [ ] New feature / module enhancement
- [ ] Cleaner rule / update provider / localization
- [ ] GUI / UX improvement (please attach Dark & Light screenshots)
- [ ] Documentation / CI

## Safety & Verification Checklist
- [ ] Dry-run mode and Rescue Center backups are preserved for any mutating action
- [ ] No proprietary third-party binaries, assets, telemetry, or network calls without explicit opt-in
- [ ] `cargo run -p xtask -- check` passes (`cargo fmt --all -- --check` + `cargo test --workspace`)
- [ ] `cargo clippy --no-deps --all-targets -- -D warnings` passes on touched crates
- [ ] `cargo run -p asc-gui -- --headless` passes (if `asc-gui` was touched)
