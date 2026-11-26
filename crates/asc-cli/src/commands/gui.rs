//! `aegis gui [--page ...]`: launch the desktop UI.
//!
//! `aegis-gui` is still a stub, so the binary cannot open a window in this
//! build. The command keeps the page argument stable for the day the GUI lands.

use crate::cli::GuiArgs;
use crate::commands::{err_unavailable, AppContext, CommandResult};

pub fn run(_app: &AppContext, args: &GuiArgs) -> anyhow::Result<CommandResult> {
    let page = args.page.map(|page| page.as_str()).unwrap_or("dashboard");
    Ok(err_unavailable(
        "gui",
        format!(
            "gui is not available in this build (aegis-gui API pending); requested page: {page}"
        ),
        serde_json::json!({
            "provider": "aegis-gui",
            "page": page,
            "available": false,
        }),
    ))
}
