# Contributing & Adding Rules

We welcome contributions across rule packs, provider adapters, platform optimizers, UI polish, and tests!

---

## Good First Issues (JSON Rule Packs)

You do not need to learn the full 20-crate codebase to ship useful improvements:

| Rule File | What to Add |
|---|---|
| [`resources/rules/junk.json`](https://github.com/vivekjaiswal-ai/aegiscare/blob/main/resources/rules/junk.json) | IDE caches, package managers, dev toolchains, Linux/macOS/Windows temp paths |
| [`resources/rules/privacy.json`](https://github.com/vivekjaiswal-ai/aegiscare/blob/main/resources/rules/privacy.json) | Browser trace targets and additional browser profile locations |
| [`resources/rules/startup_known.json`](https://github.com/vivekjaiswal-ai/aegiscare/blob/main/resources/rules/startup_known.json) | Known startup app classifications and descriptions |
| [`resources/rules/malware_heuristics.json`](https://github.com/vivekjaiswal-ai/aegiscare/blob/main/resources/rules/malware_heuristics.json) | Clean-room suspicious path/pattern heuristics (with unit tests) |

After editing files in `resources/`, regenerate and verify the resource manifest:

```bash
cargo run -p xtask -- stage-resources
bash scripts/stage-resources.sh --check
```

---

## Verification Checklist Before Opening a PR

Run these checks locally before submitting a pull request:

```bash
# Formatting + full 20-crate test suite
cargo run -p xtask -- check

# Strict Clippy lints across all workspace targets
cargo clippy --workspace --all-targets -- -D warnings

# Deterministic 12-page headless GUI check
cargo run -p asc-gui -- --headless
```

### Non-Negotiable Guidelines
1. **Dry-run by default** on all mutating CLI commands and destructive routines.
2. **Rescue backups** required before removing files, editing registry keys, disabling startup items, or modifying system config.
3. **Never weaken** `DeleteGuard`, `SafetyPolicy`, or `asc-process` critical OS denylists.
4. **Original MIT code & assets only** — never add proprietary third-party code, icons, language packs, or telemetry SDKs.
5. **GUI PRs**: Verify both **Dark** and **Light** modes (`--headless` or screenshots).
