//! `aegis surfing test <url>`: classify a URL with the Surfing Protection
//! adblock/phishing rule set.

use std::path::{Path, PathBuf};

use serde_json::json;

use crate::cli::SurfingCommand;
use crate::commands::{AppContext, CommandResult};
use crate::output::render_fields;

pub fn run(app: &AppContext, command: &SurfingCommand) -> anyhow::Result<CommandResult> {
    match command {
        SurfingCommand::Test(args) => {
            let classifier = match &args.rules {
                Some(path) => {
                    let engine = load_engine(path)?;
                    asc_surfing::UrlClassifier::with_engine(engine)
                }
                None => {
                    let root = app.paths.surfing_dir();
                    let engine = load_engine(&root.join("Adblock").join("db"))?;
                    let mut classifier =
                        asc_surfing::UrlClassifier::from_installation(&root).unwrap_or_default();
                    classifier.set_engine(engine);
                    classifier
                }
            };
            let decision = classifier.classify(&args.url);
            let rules = args
                .rules
                .clone()
                .unwrap_or_else(|| app.paths.surfing_dir().join("Adblock").join("db"));
            let matched_rule = decision.matched_rule.clone();
            let rule_id = decision.rule_id.map(|id| format!("{id:?}"));
            let category = decision.category.map(|category| format!("{category:?}"));
            let human = render_fields(
                &format!(
                    "{} {} - surfing test\n{}",
                    asc_core::APP_NAME,
                    asc_core::APP_VERSION,
                    asc_core::APP_TAGLINE
                ),
                &[
                    ("url", args.url.clone()),
                    ("host", decision.host.clone()),
                    (
                        "blocked",
                        if decision.blocked { "yes" } else { "no" }.to_string(),
                    ),
                    (
                        "allowed",
                        if decision.allowed { "yes" } else { "no" }.to_string(),
                    ),
                    ("reason", decision.reason.as_str().to_string()),
                    (
                        "matched rule",
                        matched_rule.clone().unwrap_or_else(|| "-".to_string()),
                    ),
                    (
                        "category",
                        category.clone().unwrap_or_else(|| "-".to_string()),
                    ),
                    (
                        "listed",
                        decision.listed.clone().unwrap_or_else(|| "-".to_string()),
                    ),
                    ("rules", rules.display().to_string()),
                ],
            );
            let json = json!({
                "summary": {
                    "command": "surfing test",
                    "status": "ok",
                    "url": args.url,
                    "host": decision.host,
                    "blocked": decision.blocked,
                    "allowed": decision.allowed,
                    "reason": decision.reason.as_str(),
                    "matched_rule": matched_rule,
                    "rule_id": rule_id,
                    "category": category,
                    "listed": decision.listed,
                    "rules": rules.display().to_string(),
                },
                "decision": {
                    "blocked": decision.blocked,
                    "allowed": decision.allowed,
                    "reason": decision.reason.as_str(),
                    "host": decision.host,
                },
            });
            Ok(CommandResult::ok(human, json))
        }
    }
}

/// Load every `.txt` list below `path` (or a single list file).
///
/// `AdblockEngine::load(dir)` only understands the reference file names
/// (`easylist.txt`, ...). The ASC-RS resource pack ships `asc-rs-rules.txt`
/// plus a whitelist, so the CLI loader is deliberately more permissive and
/// treats a file name containing "whitelist" as a whitelist.
fn load_engine(path: &Path) -> anyhow::Result<asc_surfing::AdblockEngine> {
    let mut engine = asc_surfing::AdblockEngine::new();
    if path.is_file() {
        let added = engine.load_file(path).map_err(|error| {
            anyhow::anyhow!("cannot load adblock list {}: {error}", path.display())
        })?;
        if added == 0 {
            anyhow::bail!("adblock list {} contained no usable rules", path.display());
        }
        return Ok(engine);
    }
    if !path.is_dir() {
        anyhow::bail!("adblock rule path not found: {}", path.display());
    }

    let mut files: Vec<PathBuf> = std::fs::read_dir(path)
        .map_err(|error| anyhow::anyhow!("cannot read {}: {error}", path.display()))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("txt"))
        })
        .collect();
    files.sort();
    if files.is_empty() {
        anyhow::bail!("no .txt adblock lists found in {}", path.display());
    }

    let mut rules = 0usize;
    for file in files {
        let name = file
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.contains("whitelist") {
            engine.load_whitelist_file(&file).map_err(|error| {
                anyhow::anyhow!("cannot load whitelist {}: {error}", file.display())
            })?;
        } else {
            rules += engine.load_file(&file).map_err(|error| {
                anyhow::anyhow!("cannot load adblock list {}: {error}", file.display())
            })?;
        }
    }
    if rules == 0 {
        anyhow::bail!(
            "adblock lists in {} contained no usable rules",
            path.display()
        );
    }
    Ok(engine)
}
