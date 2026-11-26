use std::fs;
use std::io::Cursor;
use std::path::Path;

use asc_surfing::{
    generate_manifest_json, read_message, write_message, AdblockEngine, Browser, NativeManifest,
    NativeMessagingHost, NativeRequest, NativeResponse, NativeResponseBody, CHROME_EXTENSION_IDS,
    NATIVE_HOST_NAME,
};

/// Load the shipped parser fixture line by line. It is a single EasyList-style
/// file, so `AdblockEngine::add_rule` is the public API that matches it.
fn fixture_engine() -> AdblockEngine {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources/rules/easylist_fixture.txt");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let mut engine = AdblockEngine::new();
    for line in text.lines() {
        engine.add_rule(line);
    }
    engine
}

#[test]
fn adblock_fixture_decisions_cover_anchors_wildcards_exceptions_and_options() {
    let engine = fixture_engine();
    let stats = engine.stats();
    assert!(
        (20..=30).contains(&stats.rules),
        "fixture should yield about 30 supported filters, got {stats:?}"
    );
    assert!(stats.domain_rules >= 10, "domain rules: {stats:?}");
    assert!(stats.exception_rules >= 3, "exceptions: {stats:?}");
    assert!(stats.regex_rules >= 1, "regex rule: {stats:?}");
    // Cosmetic filters are valid input but must not become network rules.
    assert!(!engine.rules().any(|rule| rule.raw.starts_with('#')));

    assert!(engine.should_block(
        "https://adserver.example.invalid/banner.js",
        "adserver.example.invalid"
    ));
    assert!(engine.should_block(
        "https://ads.example.invalid/pixel123/track",
        "ads.example.invalid"
    ));
    assert!(engine.should_block(
        "https://tracker.example.invalid/collect?x=1",
        "tracker.example.invalid"
    ));
    assert!(engine.should_block(
        "http://banner.example.invalid/image.png",
        "banner.example.invalid"
    ));
    assert!(engine.should_block(
        "https://shop.example.invalid/?x=1&ad_slot=top&y=2",
        "shop.example.invalid"
    ));
    assert!(engine.should_block("https://cdn.example.invalid/lib.js", "cdn.example.invalid"));
    assert!(engine.should_block(
        "https://strict.example.invalid/resource",
        "strict.example.invalid"
    ));
    assert!(engine.should_block(
        "https://metrics.example.invalid/v2/beacon",
        "metrics.example.invalid"
    ));
    assert!(!engine.should_block(
        "https://metrics.example.invalid/v2/beacon?extra=1",
        "metrics.example.invalid"
    ));

    // The exception for `/ads/.../allowed/` wins over the host anchor.
    assert!(engine.should_block(
        "https://ads.example.invalid/pixel99/track",
        "ads.example.invalid"
    ));
    assert!(!engine.should_block(
        "https://ads.example.invalid/allowed/pixel99/track",
        "ads.example.invalid"
    ));

    // `$domain=` include and exclude options use the originating page host.
    assert!(engine.should_block_with_page(
        "https://news.example.invalid/teaser",
        "news.example.invalid",
        "news.example.invalid"
    ));
    assert!(!engine.should_block_with_page(
        "https://news.example.invalid/teaser",
        "news.example.invalid",
        "other.example.invalid"
    ));
    assert!(!engine.should_block_with_page(
        "https://safe.example.invalid/promo",
        "safe.example.invalid",
        "shop.example.invalid"
    ));
    assert!(engine.should_block_with_page(
        "https://safe.example.invalid/promo",
        "safe.example.invalid",
        "other.example.invalid"
    ));

    // Unrelated hosts remain allowed.
    assert!(!engine.should_block("https://www.example.org/index.html", "www.example.org"));
}

#[test]
fn native_messaging_round_trips_framed_requests_and_manifests() {
    let engine = fixture_engine();
    let mut host = NativeMessagingHost::with_engine(engine);

    let mut input = Vec::new();
    let requests = vec![
        NativeRequest::CheckUrl {
            url: "https://ads.example.invalid/pixel123/track".into(),
            host: Some("ads.example.invalid".into()),
            page_host: Some("site.example.invalid".into()),
            id: Some(serde_json::json!(7)),
        },
        NativeRequest::GetSettings {
            id: Some(serde_json::json!(8)),
        },
        NativeRequest::SetEnabled {
            enabled: false,
            id: Some(serde_json::json!(9)),
        },
        NativeRequest::CheckUrl {
            url: "https://ads.example.invalid/pixel123/track".into(),
            host: Some("ads.example.invalid".into()),
            page_host: None,
            id: Some(serde_json::json!(10)),
        },
        NativeRequest::Report {
            url: "https://example.invalid/false-positive".into(),
            reason: Some("fixture false positive".into()),
            details: None,
            id: Some(serde_json::json!(11)),
        },
        NativeRequest::Ping {
            id: Some(serde_json::json!(12)),
        },
    ];
    for request in requests {
        let payload = serde_json::to_vec(&request).expect("encode request");
        write_message(&mut input, &payload).expect("frame request");
    }

    let mut output = Vec::new();
    host.run(Cursor::new(input), &mut output)
        .expect("serve native messages");

    let mut cursor = Cursor::new(output);
    let mut responses = Vec::new();
    while let Some(payload) = read_message(&mut cursor).expect("read response frame") {
        responses.push(
            serde_json::from_slice::<NativeResponse>(&payload).expect("decode native response"),
        );
    }
    assert_eq!(responses.len(), 6);
    assert_eq!(responses[0].id, Some(serde_json::json!(7)));
    match &responses[0].body {
        NativeResponseBody::CheckUrlResult {
            allowed,
            blocked,
            reason,
            ..
        } => {
            assert!(!allowed);
            assert!(blocked);
            assert_eq!(reason, "adblock");
        }
        other => panic!("unexpected first response: {other:?}"),
    }

    assert_eq!(responses[1].id, Some(serde_json::json!(8)));
    match &responses[1].body {
        NativeResponseBody::Settings { enabled, rules, .. } => {
            assert!(*enabled);
            assert!(*rules >= 20, "settings rules={rules}");
        }
        other => panic!("unexpected settings response: {other:?}"),
    }

    assert_eq!(responses[2].id, Some(serde_json::json!(9)));
    assert_eq!(
        responses[2].body,
        NativeResponseBody::SetEnabledResult {
            enabled: false,
            previous: true
        }
    );
    match &responses[3].body {
        NativeResponseBody::CheckUrlResult {
            allowed,
            blocked,
            reason,
            ..
        } => {
            assert!(allowed);
            assert!(!blocked);
            assert_eq!(reason, "disabled");
        }
        other => panic!("unexpected disabled response: {other:?}"),
    }
    assert_eq!(
        responses[4].body,
        NativeResponseBody::ReportResult {
            recorded: true,
            reports: 1
        }
    );
    assert_eq!(responses[5].body, NativeResponseBody::Pong);

    assert_eq!(host.checked(), 2);
    assert_eq!(host.blocked(), 1);
    assert_eq!(host.reports().len(), 1);
    assert!(!host.enabled());

    // Manifest generation matches the observed native-host contract.
    let manifest =
        NativeManifest::for_browser(Browser::Chrome, Some(Path::new("/opt/asc/SPNativeMessage")));
    manifest.validate().expect("valid manifest");
    assert_eq!(manifest.name, NATIVE_HOST_NAME);
    assert_eq!(manifest.manifest_type, "stdio");
    assert_eq!(manifest.allowed_origins.len(), CHROME_EXTENSION_IDS.len());
    assert!(manifest
        .allowed_origins
        .iter()
        .all(|origin| origin.starts_with("chrome-extension://")));
    let json = generate_manifest_json(Browser::Chrome, Some(Path::new("/opt/asc/SPNativeMessage")))
        .expect("manifest JSON");
    let reparsed = NativeManifest::from_json(json.as_bytes()).expect("reparse manifest");
    assert_eq!(reparsed, manifest);
}
