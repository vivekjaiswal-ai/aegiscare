//! `asc-surfing` — the clean-room rebuild of IObit Advanced SystemCare's
//! Surfing Protection component.
//!
//! The shipped component consists of four observable pieces:
//!
//! * `Adblock/db/*.txt` — an EasyList/Adblock Plus filter subset plus a
//!   vendor whitelist. [`AdblockEngine`] parses and matches those rules.
//! * `NativeMsg.json`, `NativeMsg_Edge.json`, `AppManifest.json` — Chromium and
//!   Firefox native-messaging manifests. [`native`] frames stdio messages
//!   (4-byte little-endian length + UTF-8 JSON), serves the browser bridge and
//!   generates manifests.
//! * `Database/ASCPhishList.db`, `ASCSpecialUrl.db`, `SPSpecialUrl.db` — URL
//!   reputation databases. The observed files are UTF-8 CSV obfuscated with a
//!   single-byte XOR (`0x27`); installations with SQLite variants are handled
//!   through the optional `sqlite` feature. [`phish`] implements both, and
//!   [`url`] combines them with the adblock engine.
//! * `Adblock/db/settings.ini` (UTF-16LE) and `prefs.json` — Surfing
//!   Protection settings. [`SPSettings`] parses them.
//!
//! The public API is deliberately independent of Windows: the native host can
//! be exercised over any [`std::io::Read`]/[`std::io::Write`] pair, which keeps
//! the behaviour testable on Linux.

pub mod adblock;
pub mod native;
pub mod phish;
pub mod settings;
pub mod url;

pub use adblock::{AdblockEngine, AdblockRule, AdblockStats, DomainConstraint, RuleId, RuleKind};
pub use native::{
    generate_manifest, generate_manifest_json, load_browser_manifest, read_message,
    run_native_messaging_host, write_message, Browser, NativeManifest, NativeMessagingHost,
    NativeReport, NativeRequest, NativeResponse, NativeResponseBody, MAX_MESSAGE_SIZE,
};
pub use phish::{
    decode_xor27, is_sqlite, is_sqlite_file, JsonPhishList, PhishCategory, PhishDatabase,
    PhishEntry, PhishList, PhishMatch, PhishStats, PhishVerdict, SQLITE_MAGIC, XOR_OBFUSCATION_KEY,
};
pub use settings::{NotificationData, NotificationPayload, PrefsFile, SPSettings};
pub use url::{
    host_kind, host_of, is_private_host, normalize_host, registrable_domain, DecisionReason,
    HostKind, ParsedUrl, UrlClassifier, UrlDecision,
};

/// Native-messaging host name observed in `NativeMsg.json` and
/// `AppManifest.json`.
pub const NATIVE_HOST_NAME: &str = "com.ascplugin.protect";

/// Firefox extension id observed in `AppManifest.json` and the bundled XPI.
pub const FIREFOX_EXTENSION_ID: &str = "ascsurfingprotectionnew@iobit.com";

/// Alias for [`native::MAX_MESSAGE_SIZE`] (1 MiB) for callers that prefer an
/// explicit native-messaging name.
pub const MAX_NATIVE_MESSAGE_SIZE: usize = native::MAX_MESSAGE_SIZE;

/// Chromium extension ids observed in `NativeMsg.json`.
pub const CHROME_EXTENSION_IDS: [&str; 2] = [
    "bbmegnmpleoagolcnjnejdacakedpcgd",
    "imgpenhngnbnmhdkpdfnfhdpmfgmihdn",
];

/// Extra Edge extension id observed in `NativeMsg_Edge.json`.
pub const EDGE_EXTENSION_ID: &str = "ojakpbihgianncnalanimeamahdmkpie";

/// Display description observed in both Chromium manifests.
pub const NATIVE_HOST_DESCRIPTION: &str =
    "Protect your computer away from malicious website attack.";
