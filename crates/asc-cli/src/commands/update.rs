//! `aegis update check|download`: offline manifest check and verified download.
//!
//! The updater crate has networking disabled by default, so `download --yes`
//! reports the feature gate instead of attempting an unverified transfer.
//! Dry-run (the default) always prints the exact destination and manifest.

use asc_core::util::{format_duration_ms, human_size};
use asc_updater::{download, read_update_manifest, UpdateManifest};
use serde_json::json;

use crate::cli::{DryRunArgs, UpdateCommand};
use crate::commands::{err_unavailable, AppContext, CommandResult};
use crate::output::render_fields;

pub fn run(app: &AppContext, command: &UpdateCommand) -> anyhow::Result<CommandResult> {
    match command {
        UpdateCommand::Check(args) => check(app, args),
        UpdateCommand::Download(args) => download_patch(app, args),
    }
}

fn check(app: &AppContext, args: &DryRunArgs) -> anyhow::Result<CommandResult> {
    let check = asc_updater::check_for_update(&app.paths, asc_core::APP_VERSION)
        .map_err(|error| anyhow::anyhow!("cannot check for updates: {error}"))?;
    let manifest = &check.manifest;
    let human = render_fields(
        &format!(
            "{} {} - update check\n{}",
            asc_core::APP_NAME,
            asc_core::APP_VERSION,
            asc_core::APP_TAGLINE
        ),
        &[
            ("current", asc_core::APP_VERSION.to_string()),
            ("published", manifest.version.clone()),
            (
                "available",
                if check.available { "yes" } else { "no" }.to_string(),
            ),
            ("display name", manifest.display_name.clone()),
            ("url", manifest.url.clone()),
            ("size", human_size(manifest.size)),
            ("md5", manifest.md5.clone()),
            ("reason", check.reason.clone()),
        ],
    );
    let json = json!({
        "summary": {
            "command": "update check",
            "status": "ok",
            "available": check.available,
            "current": asc_core::APP_VERSION,
            "published": manifest.version,
            "dry_run": args.dry_run,
            "reason": check.reason,
        },
        "manifest": manifest,
        "update": {
            "available": check.available,
            "download_url": manifest.url,
            "size": manifest.size,
            "md5": manifest.md5,
        },
    });
    Ok(CommandResult::ok(human, json))
}

fn download_patch(app: &AppContext, args: &DryRunArgs) -> anyhow::Result<CommandResult> {
    let manifest = read_update_manifest(&app.paths)
        .map_err(|error| anyhow::anyhow!("cannot read Update/Update.ini: {error}"))?;
    let dry_run = args.dry_run || !app.yes;
    let file_name = manifest
        .url_file_name()
        .unwrap_or_else(|| "asc-update.patch".into());
    let destination = app.paths.update_cache_dir().join(&file_name);

    if dry_run {
        let human = render_fields(
            &format!(
                "{} {} - update download (dry run)\n{}",
                asc_core::APP_NAME,
                asc_core::APP_VERSION,
                asc_core::APP_TAGLINE
            ),
            &[
                ("version", manifest.version.clone()),
                ("url", manifest.url.clone()),
                ("destination", destination.display().to_string()),
                ("size", human_size(manifest.size)),
                ("md5", manifest.md5.clone()),
                (
                    "note",
                    "pass --yes to download and verify the MD5".to_string(),
                ),
            ],
        );
        let json = json!({
            "summary": {
                "command": "update download",
                "status": "dry_run",
                "dry_run": true,
                "version": manifest.version,
                "url": manifest.url,
                "destination": destination.display().to_string(),
                "size": manifest.size,
                "md5": manifest.md5,
            },
            "download": null,
        });
        return Ok(CommandResult::ok(human, json));
    }

    app.guard_mutation()?;
    if app.verbose {
        eprintln!("downloading {} to {}", manifest.url, destination.display());
    }
    match download(&manifest, &destination, |progress| {
        if app.verbose {
            eprintln!(
                "  {} of {}",
                human_size(progress.downloaded),
                progress
                    .total
                    .map(human_size)
                    .unwrap_or_else(|| "?".to_string())
            );
        }
    }) {
        Ok(report) => {
            let human = render_fields(
                &format!(
                    "{} {} - update download\n{}",
                    asc_core::APP_NAME,
                    asc_core::APP_VERSION,
                    asc_core::APP_TAGLINE
                ),
                &[
                    ("file", report.path.display().to_string()),
                    ("bytes", human_size(report.bytes)),
                    ("md5", report.md5.clone()),
                    (
                        "verified",
                        if report.verified { "yes" } else { "no" }.to_string(),
                    ),
                    ("resumed from", report.resumed_from.to_string()),
                ],
            );
            let json = json!({
                "summary": {
                    "command": "update download",
                    "status": "downloaded",
                    "dry_run": false,
                    "path": report.path.display().to_string(),
                    "bytes": report.bytes,
                    "md5": report.md5,
                    "verified": report.verified,
                },
                "download": report,
            });
            Ok(CommandResult::ok(human, json))
        }
        Err(asc_updater::UpdaterError::HttpDisabled) => Ok(err_unavailable(
            "update download",
            "download is disabled in this build (asc-updater was built without the http feature)",
            json!({
                "provider": "asc-updater",
                "destination": destination.display().to_string(),
                "url": manifest.url,
                "size": manifest.size,
                "md5": manifest.md5,
            }),
        )),
        Err(error) => Err(anyhow::anyhow!("download failed: {error}")),
    }
}

/// Public helper used by tests and `report`: parse a manifest without
/// performing a network check.
pub fn read_manifest(app: &AppContext) -> anyhow::Result<UpdateManifest> {
    read_update_manifest(&app.paths)
        .map_err(|error| anyhow::anyhow!("cannot read Update/Update.ini: {error}"))
}

/// Format the patch timeout used by the updater UI.
pub fn timeout_label(seconds: u64) -> String {
    format_duration_ms(seconds.saturating_mul(1000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_uses_the_url_file_name() {
        let manifest = UpdateManifest {
            url: "https://example.invalid/downloads/asc-patch.exe".into(),
            ..UpdateManifest::default()
        };
        assert_eq!(manifest.url_file_name().as_deref(), Some("asc-patch.exe"));
    }
}
