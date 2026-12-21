//! Unit tests for the browser module (mock bytes / synthetic tarballs — the
//! real-Obscura E2E lives in `e2e.rs`).

use super::cdp::{classify_cdp_frame, js_string, CdpFrame};
use super::install::{parse_libc_version, sha256_gate, version_gate};
use super::process::{
    build_launch_plan, cgroup_names_unit, check_sandbox_support, engine_stopped_message,
    filter_resolvers, listening_socket_inodes, loopback_from_random, network_filter_outcome,
    parse_max_rss_mb, parse_resolv_ips, pids_of_socket_inode, random_cdp_token,
    random_task_loopback, resolver_cidr, spawn_obscura_in, spawn_obscura_with_launch_timeout,
    unit_short_name, verify_network_filter, verify_network_filter_from, verify_port_ownership,
    ConnectError, EnvFile, HostEnvironment, SandboxSpec,
};
use super::steps::{key_spec, navigate_url_allowed, BrowserStep, ScreenshotFormat, ScrollTarget};
use super::{
    data_uri, ensure_obscura_installed, install_roots, installed_version, newest_binary,
    parse_steps, pdf_uri, truncate_chars, ObscuraProcess, ObscuraSpawn, ENV_MUTEX, MAX_SELECTOR,
    MAX_STEP_JS, MAX_TYPE_TEXT, MAX_URL_CHARS, OBSCURA_INSTALL_ROOT,
};

use serde_json::json;
use std::path::PathBuf;
use tar::EntryType;

fn payload(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
    v.as_object().cloned().unwrap_or_default()
}

// ---- CDP frame classification (mock bytes, no browser) ---------------------

#[test]
fn cdp_frames_classify_like_the_wire_protocol() {
    use CdpFrame::*;
    // A success response.
    assert_eq!(
        classify_cdp_frame(r#"{"id":7,"result":{"targetId":"page-1"}}"#),
        Response {
            id: 7,
            result: Some(json!({"targetId": "page-1"})),
            error: None,
        }
    );
    // An error response.
    assert_eq!(
        classify_cdp_frame(r#"{"id":8,"error":{"code":-32000,"message":"nope"}}"#),
        Response {
            id: 8,
            result: None,
            error: Some("nope".into()),
        }
    );
    // Events (with and without a session).
    assert_eq!(
        classify_cdp_frame(
            r#"{"method":"Page.loadEventFired","params":{"timestamp":1.0},"sessionId":"s"}"#
        ),
        Event {
            method: "Page.loadEventFired".into()
        }
    );
    assert_eq!(
        classify_cdp_frame(r#"{"method":"Target.targetCreated","params":{}}"#),
        Event {
            method: "Target.targetCreated".into()
        }
    );
    // Malformed frames never match an id or method.
    for bad in [
        "",
        "not json",
        r#"{"params":{}}"#,
        r#"{"foo":1}"#,
        r#"{"id":"x"}"#,
    ] {
        assert_eq!(classify_cdp_frame(bad), Malformed, "{bad:?}");
    }
}

#[test]
fn cdp_response_ids_are_matched_exactly() {
    // A response for another id must not be mistaken for ours.
    match classify_cdp_frame(r#"{"id":42,"result":{}}"#) {
        CdpFrame::Response { id, .. } => assert_eq!(id, 42),
        other => panic!("expected a response, got {other:?}"),
    }
}

// ---- URL gate ---------------------------------------------------------------

#[test]
fn navigate_urls_must_be_http_and_bounded() {
    for url in [
        "https://example.com",
        "http://example.com/a?b=c#d",
        "https://example.com/~user",
    ] {
        assert!(navigate_url_allowed(url), "{url} must be allowed");
    }
    for url in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,x",
        "ftp://example.com",
        "https://",
        "http://a b.com",
        "",
    ] {
        assert!(!navigate_url_allowed(url), "{url} must be refused");
    }
    let long = format!("https://example.com/{}", "a".repeat(2100));
    assert!(
        !navigate_url_allowed(&long),
        "over-long URL must be refused"
    );
}

// ---- step parsing -----------------------------------------------------------

#[test]
fn steps_parse_with_defaults() {
    let (steps, timeout) =
        parse_steps(&payload(json!({ "steps": [{ "action": "get_text" }] }))).unwrap();
    assert_eq!(steps, vec![BrowserStep::GetText]);
    assert_eq!(timeout, std::time::Duration::from_secs(120));

    // screenshot defaults: jpeg, quality 80, viewport only.
    let (steps, _) =
        parse_steps(&payload(json!({ "steps": [{ "action": "screenshot" }] }))).unwrap();
    assert_eq!(
        steps,
        vec![BrowserStep::Screenshot {
            format: ScreenshotFormat::Jpeg,
            quality: 80,
            full_page: false,
        }]
    );
    // explicit png + quality 95 + full page.
    let (steps, _) = parse_steps(&payload(json!({
        "steps": [{ "action": "screenshot", "format": "png", "quality": 95, "full_page": true }]
    })))
    .unwrap();
    assert_eq!(
        steps,
        vec![BrowserStep::Screenshot {
            format: ScreenshotFormat::Png,
            quality: 95,
            full_page: true,
        }]
    );
    // pdf defaults: portrait, background on, A4.
    let (steps, _) = parse_steps(&payload(json!({ "steps": [{ "action": "pdf" }] }))).unwrap();
    assert_eq!(
        steps,
        vec![BrowserStep::Pdf {
            options: super::steps::PdfOptions::default()
        }]
    );
    let (steps, _) = parse_steps(&payload(json!({
        "steps": [{ "action": "pdf", "landscape": true, "paper_width": 11, "paper_height": 8.5 }]
    })))
    .unwrap();
    assert_eq!(
        steps,
        vec![BrowserStep::Pdf {
            options: super::steps::PdfOptions {
                landscape: true,
                paper_width: 11.0,
                paper_height: 8.5,
                ..super::steps::PdfOptions::default()
            }
        }]
    );
    // wait_for default timeout 5000ms.
    let (steps, _) = parse_steps(&payload(json!({
        "steps": [{ "action": "wait_for", "selector": "#x" }]
    })))
    .unwrap();
    assert_eq!(
        steps,
        vec![BrowserStep::WaitFor {
            selector: "#x".into(),
            timeout_ms: 5_000,
        }]
    );
}

#[test]
fn browser_step_cases_are_shared_with_hub() {
    let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../hub-rs/src/models/browser_steps_cases.json"
    ))
    .expect("cases");
    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let valid = case["valid"].as_bool().expect("case expectation");
        let result = parse_steps(&payload(json!({
            "steps": case["steps"],
            "timeout": 120
        })));
        assert_eq!(result.is_ok(), valid, "{name}: {result:?}");
    }
    // The selector cap counts characters, not UTF-8 bytes.
    let selector = "é".repeat(MAX_SELECTOR);
    let result = parse_steps(&payload(json!({
        "steps": [{ "action": "click", "selector": selector }]
    })));
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn step_count_is_capped_at_50() {
    let steps: Vec<serde_json::Value> = (0..51).map(|_| json!({ "action": "get_text" })).collect();
    let err = parse_steps(&payload(json!({ "steps": steps }))).unwrap_err();
    assert_eq!(err, "steps must have at most 50 items");
}

#[test]
fn oversized_step_fields_are_refused() {
    // 10 KiB+1 of typed text.
    let big = "x".repeat(MAX_TYPE_TEXT + 1);
    let err = parse_steps(&payload(json!({
        "steps": [{ "action": "type", "selector": "#q", "text": big }]
    })))
    .unwrap_err();
    assert!(err.contains("text exceeds"), "{err}");

    // 512+1 char selector.
    let sel = "#".repeat(MAX_SELECTOR + 1);
    let err = parse_steps(&payload(json!({
        "steps": [{ "action": "click", "selector": sel }]
    })))
    .unwrap_err();
    assert!(err.contains("selector exceeds"), "{err}");

    // 64 KiB+1 script.
    let js = "1".repeat(MAX_STEP_JS + 1);
    let err = parse_steps(&payload(json!({
        "steps": [{ "action": "eval", "js": js }]
    })))
    .unwrap_err();
    assert!(err.contains("js exceeds"), "{err}");

    // 2048+1 char URL.
    let url = format!("https://e.com/{}", "a".repeat(MAX_URL_CHARS));
    let err = parse_steps(&payload(json!({
        "steps": [{ "action": "navigate", "url": url }]
    })))
    .unwrap_err();
    assert!(err.contains("http(s)://"), "{err}");

    // Unknown action.
    let err = parse_steps(&payload(json!({ "steps": [{ "action": "teleport" }] }))).unwrap_err();
    assert!(err.contains("unknown action"), "{err}");
}

#[test]
fn global_timeout_is_validated() {
    for timeout in [0, 301, 86_400] {
        let err = parse_steps(&payload(json!({
            "steps": [{ "action": "get_text" }],
            "timeout": timeout
        })))
        .unwrap_err();
        assert!(err.contains("between 1 and 300"), "{err}");
    }
    for timeout in [1, 120, 300] {
        let (_, t) = parse_steps(&payload(json!({
            "steps": [{ "action": "get_text" }],
            "timeout": timeout
        })))
        .unwrap();
        assert_eq!(t, std::time::Duration::from_secs(timeout));
    }
}

#[test]
fn empty_or_missing_steps_are_refused() {
    let err = parse_steps(&payload(json!({}))).unwrap_err();
    assert_eq!(err, "browser task has no steps");
    let err = parse_steps(&payload(json!({ "steps": [] }))).unwrap_err();
    assert_eq!(err, "steps must contain at least one step");
    let err = parse_steps(&payload(json!({ "steps": "x" }))).unwrap_err();
    assert_eq!(err, "steps must be a JSON array");
}

// ---- the Obscura capability steps -------------------------------------------

#[test]
fn press_key_specs_normalize_to_chrome_keys() {
    assert_eq!(
        key_spec("enter"),
        Some(("enter".into(), "Enter".into(), 13))
    );
    assert_eq!(
        key_spec("ARROWDOWN"),
        Some(("arrowdown".into(), "ArrowDown".into(), 40))
    );
    assert_eq!(
        key_spec("pageup"),
        Some(("pageup".into(), "PageUp".into(), 33))
    );
    // A single printable char: itself + its upper-case vk code.
    assert_eq!(key_spec("a"), Some(("a".into(), "a".into(), 65)));
    assert_eq!(key_spec(" "), Some((" ".into(), " ".into(), 32)));
    // Refused: multi-char names, unknown names, empty, control chars.
    for bad in ["", "ctrl", "enter-shift", "ab", "é", "\n"] {
        assert!(key_spec(bad).is_none(), "{bad:?} must be refused");
    }
}

#[test]
fn press_key_steps_validate() {
    let (steps, _) = parse_steps(&payload(json!({
        "steps": [{ "action": "press_key", "key": "enter" }]
    })))
    .unwrap();
    assert_eq!(
        steps,
        vec![BrowserStep::PressKey {
            key: "enter".into()
        }]
    );
    // Unknown keys are refused at parse time (never reach the engine).
    let err = parse_steps(&payload(json!({
        "steps": [{ "action": "press_key", "key": "ctrl+a" }]
    })))
    .unwrap_err();
    assert!(err.contains("named key"), "{err}");
    let err = parse_steps(&payload(json!({
        "steps": [{ "action": "press_key" }]
    })))
    .unwrap_err();
    assert!(err.contains("requires key"), "{err}");
}

#[tokio::test]
async fn invalid_press_key_error_does_not_echo_the_key() {
    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake cdp");
    let port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(stream)
            .await
            .expect("ws accept");
        while let Some(Ok(Message::Text(text))) = ws.next().await {
            let request: serde_json::Value = serde_json::from_str(&text).expect("request");
            let id = request["id"].as_u64().expect("id");
            let result = match request["method"].as_str().unwrap_or("") {
                "Target.createTarget" => json!({ "targetId": "target-1" }),
                "Target.attachToTarget" => json!({ "sessionId": "session-1" }),
                _ => json!({}),
            };
            let response = json!({ "id": id, "result": result });
            ws.send(Message::Text(response.to_string()))
                .await
                .expect("response");
        }
    });

    let url = format!("ws://127.0.0.1:{port}/devtools/browser");
    let mut client = super::CdpClient::connect(&url, "tok", "127.0.0.1".parse().unwrap())
        .await
        .expect("connect fake cdp");
    let steps = vec![BrowserStep::PressKey {
        key: "s3cret".into(),
    }];
    let mut stdout = String::new();
    let err = super::drive_steps(&mut client, &steps, &mut stdout)
        .await
        .expect_err("an invalid press_key must fail");
    server.abort();

    assert!(err.contains("step 1"), "{err}");
    assert!(
        !err.contains("s3cret"),
        "the error must not echo the key: {err}"
    );
}

#[test]
fn scroll_steps_require_exactly_one_target() {
    let (steps, _) = parse_steps(&payload(json!({
        "steps": [
            { "action": "scroll", "to": "bottom" },
            { "action": "scroll", "to": "top" },
            { "action": "scroll", "selector": "#footer" }
        ]
    })))
    .unwrap();
    assert_eq!(
        steps,
        vec![
            BrowserStep::Scroll {
                selector: None,
                to: Some(ScrollTarget::Bottom)
            },
            BrowserStep::Scroll {
                selector: None,
                to: Some(ScrollTarget::Top)
            },
            BrowserStep::Scroll {
                selector: Some("#footer".into()),
                to: None
            },
        ]
    );
    for bad in [
        json!({ "action": "scroll" }),               // neither
        json!({ "action": "scroll", "to": "side" }), // bad target
        json!({ "action": "scroll", "selector": "#a", "to": "bottom" }), // both
    ] {
        let err = parse_steps(&payload(json!({ "steps": [bad] }))).unwrap_err();
        assert!(err.contains("scroll"), "{err}");
    }
}

#[test]
fn wait_for_text_and_title_steps_validate() {
    let (steps, _) = parse_steps(&payload(json!({
        "steps": [
            { "action": "wait_for_text", "text": "deployed", "timeout_ms": 8000 },
            { "action": "title" }
        ]
    })))
    .unwrap();
    assert_eq!(
        steps,
        vec![
            BrowserStep::WaitForText {
                text: "deployed".into(),
                timeout_ms: 8000
            },
            BrowserStep::Title,
        ]
    );
    // Missing text / oversized text are refused.
    let err = parse_steps(&payload(json!({
        "steps": [{ "action": "wait_for_text" }]
    })))
    .unwrap_err();
    assert!(err.contains("requires text"), "{err}");
    let err = parse_steps(&payload(json!({
        "steps": [{ "action": "wait_for_text", "text": "x".repeat(513) }]
    })))
    .unwrap_err();
    assert!(err.contains("exceeds"), "{err}");
}

#[test]
fn cookie_steps_validate() {
    let (steps, _) = parse_steps(&payload(json!({
        "steps": [
            { "action": "get_cookies" },
            { "action": "set_cookies", "cookies": [
                { "name": "session", "value": "abc", "url": "https://example.com/" }
            ]}
        ]
    })))
    .unwrap();
    assert_eq!(steps[0], BrowserStep::GetCookies);
    assert_eq!(
        steps[1],
        BrowserStep::SetCookies {
            cookies: vec![super::steps::CookieSpec {
                name: "session".into(),
                value: "abc".into(),
                url: "https://example.com/".into(),
            }]
        }
    );
    // Bad URL, empty name, oversized value, too many cookies, missing array.
    for bad in [
        json!({ "action": "set_cookies", "cookies": [
            { "name": "s", "value": "v", "url": "file:///etc" }
        ]}),
        json!({ "action": "set_cookies", "cookies": [{ "name": "", "value": "v", "url": "https://x/" }] }),
        json!({ "action": "set_cookies", "cookies": [
            { "name": "s", "value": "x".repeat(4097), "url": "https://x/" }
        ]}),
        json!({ "action": "set_cookies" }),
    ] {
        let err = parse_steps(&payload(json!({ "steps": [bad] }))).unwrap_err();
        assert!(!err.is_empty());
    }
    // Over the cookie-count cap.
    let many: Vec<serde_json::Value> = (0..21)
        .map(|i| json!({ "name": format!("c{i}"), "value": "v", "url": "https://x/" }))
        .collect();
    let err = parse_steps(&payload(json!({ "steps": [
        { "action": "set_cookies", "cookies": many }
    ] })))
    .unwrap_err();
    assert!(err.contains("cookies"), "{err}");
}

#[test]
fn viewport_and_pdf_bounds_hold() {
    let (steps, _) = parse_steps(&payload(json!({
        "steps": [{ "action": "set_viewport", "width": 1280, "height": 800 }]
    })))
    .unwrap();
    assert_eq!(
        steps,
        vec![BrowserStep::SetViewport {
            width: 1280,
            height: 800
        }]
    );
    for bad in [
        json!({ "action": "set_viewport", "width": 10, "height": 800 }),
        json!({ "action": "set_viewport", "width": 1280, "height": 99999 }),
        json!({ "action": "set_viewport", "width": 1280 }),
        json!({ "action": "pdf", "paper_width": 0.5 }),
        json!({ "action": "pdf", "paper_height": 500 }),
    ] {
        let err = parse_steps(&payload(json!({ "steps": [bad] }))).unwrap_err();
        assert!(!err.is_empty(), "{bad} must be refused");
    }
}

#[test]
fn pdf_uri_tags_the_right_mime() {
    assert_eq!(pdf_uri("QUJD"), "data:application/pdf;base64,QUJD");
}

// ---- helpers -----------------------------------------------------------------

#[test]
fn js_string_escapes_selector_content() {
    // A selector that would break out of a naive JS string literal.
    let hostile = r#"#a");window.x="pwn"#;
    let encoded = js_string(hostile);
    assert_eq!(encoded, serde_json::to_string(hostile).unwrap());
    // Round-trips: the selector stays ONE string, escapes and all.
    assert_eq!(
        serde_json::from_str::<String>(&encoded).unwrap(),
        hostile,
        "the selector must survive a JSON-literal round trip"
    );
    // No unescaped double quote remains inside the literal — a break-out
    // would need one.
    let interior = &encoded[1..encoded.len() - 1];
    assert!(
        !interior.replace("\\\"", "").contains('"'),
        "unescaped quote in {encoded:?}"
    );
}

#[test]
fn truncate_chars_is_char_safe() {
    let s = "é".repeat(600);
    let cut = truncate_chars(&s, 100);
    assert_eq!(cut.chars().count(), 103);
    assert!(cut.ends_with("..."));
    assert_eq!(truncate_chars("abc", 100), "abc");
}

#[test]
fn data_uri_tags_the_right_mime() {
    assert_eq!(
        data_uri(ScreenshotFormat::Jpeg, "QUJD"),
        "data:image/jpeg;base64,QUJD"
    );
    assert_eq!(
        data_uri(ScreenshotFormat::Png, "QUJD"),
        "data:image/png;base64,QUJD"
    );
}

// ---- install discovery ---------------------------------------------------------

#[test]
fn version_directories_are_picked_newest() {
    let dir = crate::config::testutil::temp_dir("obscura-versions");
    for version in [
        "v0.2.3",
        "v0.2.4",
        "v0.10.0",
        "v1.0.0-rc1",
        "not-a-version",
        "v0.2",
    ] {
        let _ = std::fs::create_dir_all(dir.join(version));
        std::fs::write(dir.join(version).join("obscura"), b"#!/bin/sh\n").unwrap();
    }
    let bin = newest_binary(&dir).expect("a binary");
    assert_eq!(bin, dir.join("v1.0.0-rc1").join("obscura"));
    // An empty root yields nothing.
    let empty = crate::config::testutil::temp_dir("obscura-empty");
    std::fs::create_dir_all(&empty).unwrap();
    assert!(newest_binary(&empty).is_none());
}

#[test]
fn prerelease_version_directory_is_discovered_and_reported() {
    let dir = crate::config::testutil::temp_dir("obscura-prerelease");
    let version = dir.join("v0.3.0-rc1");
    std::fs::create_dir_all(&version).unwrap();
    std::fs::write(version.join("obscura"), b"#!/bin/sh\n").unwrap();
    assert_eq!(newest_binary(&dir), Some(version.join("obscura")));

    let _guard = ENV_MUTEX.blocking_lock();
    std::env::set_var("HUGINN_OBSCURA_DIR", &dir);
    let reported = installed_version("/tmp/state-prerelease");
    std::env::remove_var("HUGINN_OBSCURA_DIR");
    assert_eq!(reported.as_deref(), Some("v0.3.0-rc1"));
}

#[test]
fn short_and_non_semver_names_accepted_by_version_gate_are_discovered() {
    // `v0.2` is a path-safe name accepted by the install gate: it must be
    // discovered (completed to 0.2.0) and still rank below a real semver.
    let dir = crate::config::testutil::temp_dir("obscura-short-version");
    for version in ["v0.2", "v0.3.0"] {
        let v = dir.join(version);
        std::fs::create_dir_all(&v).unwrap();
        std::fs::write(v.join("obscura"), b"#!/bin/sh\n").unwrap();
    }
    assert_eq!(
        newest_binary(&dir),
        Some(dir.join("v0.3.0").join("obscura"))
    );

    let only_short = crate::config::testutil::temp_dir("obscura-only-short");
    let short = only_short.join("v0.2");
    std::fs::create_dir_all(&short).unwrap();
    std::fs::write(short.join("obscura"), b"#!/bin/sh\n").unwrap();
    assert_eq!(
        newest_binary(&only_short),
        Some(short.join("obscura")),
        "v0.2/obscura must be found"
    );

    // Prereleases still order below the release.
    let prerelease = crate::config::testutil::temp_dir("obscura-prerelease-order");
    for version in ["v1.0.0-rc.1", "v1.0.0"] {
        let v = prerelease.join(version);
        std::fs::create_dir_all(&v).unwrap();
        std::fs::write(v.join("obscura"), b"#!/bin/sh\n").unwrap();
    }
    assert_eq!(
        newest_binary(&prerelease),
        Some(prerelease.join("v1.0.0").join("obscura"))
    );

    // A name that stays non-semver (four numbers) is still discovered, but
    // ranks below every semver name.
    let four = crate::config::testutil::temp_dir("obscura-four-numbers");
    let four_dir = four.join("v0.2.4.1");
    std::fs::create_dir_all(&four_dir).unwrap();
    std::fs::write(four_dir.join("obscura"), b"#!/bin/sh\n").unwrap();
    assert_eq!(
        newest_binary(&four),
        Some(four_dir.join("obscura")),
        "v0.2.4.1/obscura must be found when it is alone"
    );
    let with_semver = crate::config::testutil::temp_dir("obscura-four-with-semver");
    for version in ["v0.2.4.1", "v0.1.0"] {
        let v = with_semver.join(version);
        std::fs::create_dir_all(&v).unwrap();
        std::fs::write(v.join("obscura"), b"#!/bin/sh\n").unwrap();
    }
    assert_eq!(
        newest_binary(&with_semver),
        Some(with_semver.join("v0.1.0").join("obscura")),
        "a non-semver name must rank below any semver version"
    );
}

#[test]
fn the_installed_engine_version_is_reported() {
    // The heartbeat reports the installed engine version so the dashboard
    // can show whether a node can run browser steps.
    let dir = crate::config::testutil::temp_dir("obscura-report");
    for version in ["v0.2.4", "v0.2.5"] {
        std::fs::create_dir_all(dir.join(version)).unwrap();
        std::fs::write(dir.join(version).join("obscura"), b"#!/bin/sh\n").unwrap();
    }
    let _guard = ENV_MUTEX.blocking_lock();
    std::env::set_var("HUGINN_OBSCURA_DIR", &dir);
    let reported = installed_version("/tmp/state-report");
    std::env::remove_var("HUGINN_OBSCURA_DIR");
    assert_eq!(reported.as_deref(), Some("v0.2.5"));

    // No engine installed -> no version reported (the hub shows "not
    // installed").
    let empty = crate::config::testutil::temp_dir("obscura-report-empty");
    std::fs::create_dir_all(&empty).unwrap();
    std::env::set_var("HUGINN_OBSCURA_DIR", &empty);
    let reported = installed_version("/tmp/state-report");
    std::env::remove_var("HUGINN_OBSCURA_DIR");
    assert!(reported.is_none());
}

#[test]
fn missing_install_is_a_clear_error() {
    let dir = crate::config::testutil::temp_dir("obscura-missing");
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = ENV_MUTEX.blocking_lock();
    std::env::set_var("HUGINN_OBSCURA_DIR", &dir);
    let err = ensure_obscura_installed("").unwrap_err();
    std::env::remove_var("HUGINN_OBSCURA_DIR");
    assert!(err.contains("obscura is not installed"), "{err}");
    assert!(err.contains("browser_install"), "{err}");
}

#[test]
fn state_local_root_is_in_the_search_path() {
    let _guard = ENV_MUTEX.blocking_lock();
    std::env::remove_var("HUGINN_OBSCURA_DIR");
    let roots = install_roots("/tmp/state-x");
    assert_eq!(roots.first(), Some(&PathBuf::from(OBSCURA_INSTALL_ROOT)));
    assert!(roots.contains(&PathBuf::from("/tmp/state-x/obscura")));
    // The env override replaces the whole search path.
    std::env::set_var("HUGINN_OBSCURA_DIR", "/custom");
    assert_eq!(
        install_roots("/tmp/state-x"),
        vec![PathBuf::from("/custom")]
    );
    std::env::remove_var("HUGINN_OBSCURA_DIR");
}

#[test]
fn tokens_are_64_hex_chars() {
    let token = random_cdp_token().unwrap();
    assert_eq!(token.len(), 64);
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    // Two draws differ.
    assert_ne!(token, random_cdp_token().unwrap());
}

#[tokio::test]
async fn token_never_reaches_debug_output() {
    let token = random_cdp_token().unwrap();
    let fake = ObscuraProcess {
        unit_short: "huginn-obscura-test".into(),
        unit_full: "huginn-obscura-test.service".into(),
        address: std::net::Ipv4Addr::new(127, 64, 1, 2),
        port: 12345,
        token: token.clone(),
        stopped: true,
    };
    let debug = format!("{fake:?}");
    assert!(
        !debug.contains(&token),
        "Debug must redact the token: {debug}"
    );
    assert!(debug.contains("12345"));
}

// ---- CDP port ownership ---------------------------------------------------------

/// The CDP port must belong to OUR unit: the port is picked by binding an
/// ephemeral socket and closing it, so a local attacker can take it (or
/// share it with SO_REUSEPORT) and impersonate the CDP server.
#[tokio::test]
async fn cdp_port_ownership_is_verifiable() {
    let address = loopback_from_random([0, 0, 7]);
    let listener = tokio::net::TcpListener::bind((address, 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();

    // The listening socket shows up in /proc/net/tcp.
    let inodes = listening_socket_inodes(address, port).expect("/proc/net/tcp");
    assert!(
        !inodes.is_empty(),
        "the listener must be visible in /proc/net/tcp"
    );

    // And it resolves to the process holding it.
    let owners = pids_of_socket_inode(inodes[0]).expect("owners");
    assert!(
        owners.contains(&std::process::id()),
        "owners {owners:?} must contain our pid {}",
        std::process::id()
    );

    // Ownership by the unit's MainPID is accepted; a foreign/unknown pid is
    // refused (and an absent ControlGroup fails closed).
    assert!(verify_port_ownership(
        address,
        port,
        "huginn-obscura-test.service",
        Some(std::process::id()),
        None,
    )
    .is_ok());
    let foreign_pid = std::process::id().wrapping_add(1);
    let err = verify_port_ownership(
        address,
        port,
        "huginn-obscura-test.service",
        Some(foreign_pid),
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("foreign") || err.contains("cannot verify") || err.contains("unknown"),
        "{err}"
    );

    // A port nobody listens on cannot be verified: the check fails closed.
    let free = tokio::net::TcpListener::bind((address, 0))
        .await
        .expect("bind");
    let free_port = free.local_addr().expect("addr").port();
    drop(free);
    let err = verify_port_ownership(
        address,
        free_port,
        "huginn-obscura-test.service",
        None,
        None,
    )
    .unwrap_err();
    assert!(err.contains("cannot verify"), "{err}");
}

#[test]
fn cgroup_ownership_requires_the_exact_control_group_path() {
    let control_group = "/system.slice/huginn-obscura-test.service";
    // Exact unified-cgroup path is accepted.
    assert!(cgroup_names_unit(
        "0::/system.slice/huginn-obscura-test.service\n",
        control_group
    ));
    // A same-named unit in a user manager (user.slice) is refused.
    assert!(!cgroup_names_unit(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/huginn-obscura-test.service\n",
        control_group
    ));
    // Different prefixes or nested paths are refused.
    assert!(!cgroup_names_unit(
        "0::/system.slice/other.slice/huginn-obscura-test.service\n",
        control_group
    ));
    assert!(!cgroup_names_unit(
        "0::/system.slice/huginn-obscura-test.service\n",
        "/other.slice/huginn-obscura-test.service"
    ));
    // Empty or missing ControlGroup fails closed.
    assert!(!cgroup_names_unit(
        "0::/system.slice/huginn-obscura-test.service\n",
        ""
    ));
    assert!(!cgroup_names_unit("", control_group));
    // Only the unified (`0::`) line counts.
    assert!(!cgroup_names_unit(
        "1:name=systemd:/system.slice/huginn-obscura-test.service\n",
        control_group
    ));
}

#[tokio::test]
async fn network_filter_probe_distinguishes_timeout_success_and_local_errors() {
    // A timeout proves packets are dropped: the filter is active.
    network_filter_outcome(Err(ConnectError::Timeout))
        .expect("a timeout must count as an active filter");

    let address = std::net::Ipv4Addr::new(127, 64, 3, 9);
    let listener = tokio::net::TcpListener::bind((address, 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();

    // A successful connection means the filter is not active.
    let err = verify_network_filter_from(
        std::net::Ipv4Addr::LOCALHOST,
        address,
        port,
        std::time::Duration::from_millis(300),
    )
    .await
    .expect_err("an unfiltered listener must be refused");
    assert!(
        err.contains("browser sandbox network filter is not active on this host"),
        "{err}"
    );

    // A closed port (connection refused) is a distinct probe failure. Bind
    // without listening and keep the socket alive: the bound port stays
    // reserved for the whole check, so a parallel test cannot steal it by
    // listening on 0.0.0.0 and turn the refuse into a success.
    let closed = tokio::net::TcpSocket::new_v4().expect("tcp socket");
    closed
        .bind(std::net::SocketAddr::from((address, 0)))
        .expect("bind");
    let closed_port = closed.local_addr().expect("addr").port();
    let err = verify_network_filter_from(
        std::net::Ipv4Addr::LOCALHOST,
        address,
        closed_port,
        std::time::Duration::from_millis(300),
    )
    .await
    .expect_err("connection refused must not prove the filter is active");
    assert!(
        err.starts_with("could not check the network filter:"),
        "{err}"
    );

    // A bind failure (source is not a local address) is a distinct probe
    // failure too. Classify it directly: with `ip_nonlocal_bind=1` the bind
    // would succeed on hosts that route 192.0.2.1.
    let cause = "bind source 192.0.2.1: cannot assign requested address";
    let err = network_filter_outcome(Err(ConnectError::Other(cause.to_owned())))
        .expect_err("bind failure must not prove the filter is active");
    assert!(
        err.starts_with("could not check the network filter:"),
        "{err}"
    );
    assert!(err.contains(cause), "{err}");
}

#[tokio::test]
async fn network_filter_probe_treats_refused_connection_as_an_error() {
    let address = std::net::Ipv4Addr::new(127, 64, 3, 10);
    let listener = tokio::net::TcpListener::bind((address, 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    let err = verify_network_filter(address, port)
        .await
        .expect_err("a refused connection must not prove the filter is active");
    assert!(
        err.starts_with("could not check the network filter:"),
        "{err}"
    );
}

/// Without the unit's BPF filter, a connection from 127.0.0.1 to an ordinary
/// listener on 127.64.x.x succeeds, so the probe must fail closed.
#[tokio::test]
async fn network_filter_probe_refuses_when_packets_are_not_dropped() {
    let address = std::net::Ipv4Addr::new(127, 64, 3, 7);
    let listener = tokio::net::TcpListener::bind((address, 0))
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let err = verify_network_filter(address, port)
        .await
        .expect_err("an unfiltered listener must be refused");
    assert!(
        err.contains("browser sandbox network filter is not active on this host"),
        "{err}"
    );
    assert!(err.contains("refusing"), "{err}");
}

/// Dropping the startup future while it waits for the port must stop the
/// transient unit (created before `systemd-run` so `Drop` is armed).
#[tokio::test]
async fn cancelled_startup_stops_the_unit() {
    use std::os::unix::fs::PermissionsExt;
    let _guard = ENV_MUTEX.lock().await;
    let dir = crate::config::testutil::temp_dir("cancel-spawn");
    let log = dir.join("log");
    fake_systemctl(&dir, &log, false);
    let sdrun = dir.join("systemd-run");
    std::fs::write(&sdrun, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&sdrun, std::fs::Permissions::from_mode(0o755)).unwrap();
    let root = crate::config::testutil::temp_dir("cancel-obscura");
    let version = root.join("v0.2.4");
    std::fs::create_dir_all(&version).unwrap();
    std::fs::write(version.join("obscura"), b"#!/bin/sh\n").unwrap();
    let env_parent = crate::config::testutil::temp_dir("cancel-env");
    let resolv_conf = dir.join("resolv.conf");
    std::fs::write(&resolv_conf, "nameserver 1.1.1.1\n").unwrap();
    let systemd_dir = dir.join("systemd");
    std::fs::create_dir_all(&systemd_dir).unwrap();
    let host = HostEnvironment {
        env_parent: env_parent.clone(),
        resolv_conf: resolv_conf.clone(),
        systemd_system_dir: systemd_dir,
        cgroup_v2: true,
    };
    let old_path = with_fake_systemctl_path(&dir);
    std::env::set_var("HUGINN_OBSCURA_DIR", &root);
    let opts = ObscuraSpawn {
        allow_private_network: false,
        max_rss_mb: 512,
        timeout: std::time::Duration::from_secs(30),
        task_id: "cancel-test".into(),
    };
    let result = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        spawn_obscura_in(opts, "", &host),
    )
    .await;
    assert!(
        result.is_err(),
        "spawn_obscura_in must still be waiting for the port: {:?}",
        result.map(|r| r.err())
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut lines = String::new();
    while std::time::Instant::now() < deadline {
        lines = std::fs::read_to_string(&log).unwrap_or_default();
        if lines
            .lines()
            .any(|l| l == "stop huginn-obscura-cancel-test.service")
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    std::env::remove_var("HUGINN_OBSCURA_DIR");
    restore_path(old_path);
    assert!(
        lines
            .lines()
            .any(|l| l == "stop huginn-obscura-cancel-test.service"),
        "dropping the future during startup must call systemctl stop: {lines:?}"
    );
}

/// Build a fake `systemctl` in `dir` that records its argv to `log`.
fn fake_systemctl(dir: &std::path::Path, log: &std::path::Path, sleep: bool) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join("systemctl");
    let body = if sleep {
        format!(
            "#!/bin/sh\nsleep 0.3\nprintf '%s\\n' \"$*\" >> '{}'\n",
            log.display()
        )
    } else {
        format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n", log.display())
    };
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn with_fake_systemctl_path(dir: &std::path::Path) -> Option<std::ffi::OsString> {
    let old = std::env::var_os("PATH");
    let mut new_path = dir.as_os_str().to_os_string();
    if let Some(old) = &old {
        new_path.push(":");
        new_path.push(old);
    }
    std::env::set_var("PATH", new_path);
    old
}

fn restore_path(old: Option<std::ffi::OsString>) {
    match old {
        Some(path) => std::env::set_var("PATH", path),
        None => std::env::remove_var("PATH"),
    }
}

/// `kill()` stops the systemd unit through `systemctl stop`.
#[tokio::test]
async fn kill_terminates_the_systemd_unit() {
    let _guard = ENV_MUTEX.lock().await;
    let dir = crate::config::testutil::temp_dir("fake-systemctl-kill");
    let log = dir.join("log");
    fake_systemctl(&dir, &log, false);
    let old = with_fake_systemctl_path(&dir);
    let proc = ObscuraProcess {
        unit_short: "huginn-obscura-test".into(),
        unit_full: "huginn-obscura-test.service".into(),
        address: std::net::Ipv4Addr::new(127, 64, 1, 2),
        port: 0,
        token: "t".into(),
        stopped: false,
    };
    proc.kill().await;
    restore_path(old);
    let lines = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        lines
            .lines()
            .any(|l| l == "stop huginn-obscura-test.service"),
        "kill() must call systemctl stop on the unit: {lines:?}"
    );
}

/// `Drop` stops the unit from a background thread and does not block.
#[tokio::test]
async fn drop_terminates_the_unit_without_blocking() {
    let _guard = ENV_MUTEX.lock().await;
    let dir = crate::config::testutil::temp_dir("fake-systemctl-drop");
    let log = dir.join("log");
    fake_systemctl(&dir, &log, true);
    let old = with_fake_systemctl_path(&dir);
    let proc = ObscuraProcess {
        unit_short: "huginn-obscura-drop".into(),
        unit_full: "huginn-obscura-drop.service".into(),
        address: std::net::Ipv4Addr::new(127, 64, 1, 2),
        port: 0,
        token: "t".into(),
        stopped: false,
    };
    let started = std::time::Instant::now();
    drop(proc);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_millis(200),
        "Drop must not block the thread/runtime (took {elapsed:?})"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut lines = String::new();
    while std::time::Instant::now() < deadline {
        lines = std::fs::read_to_string(&log).unwrap_or_default();
        if lines.contains("stop huginn-obscura-drop.service") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    restore_path(old);
    assert!(
        lines
            .lines()
            .any(|l| l == "stop huginn-obscura-drop.service"),
        "Drop must call systemctl stop on the unit: {lines:?}"
    );
}

// ---- install gates --------------------------------------------------------------

#[test]
fn engine_versions_must_be_path_safe() {
    for ok in ["v0.2.4", "v1.0.0", "v0.3.0-rc1", "v10.20.30"] {
        assert!(version_gate(ok).is_ok(), "{ok} must be accepted");
    }
    for bad in [
        "0.2.4",                             // no v prefix
        "",                                  // empty
        "v",                                 // v alone
        "v0.2.4\n",                          // control char
        "v0.2.4/evil",                       // path separator
        "v..",                               // dot-dot
        "v../..",                            // traversal
        "v.0.2",                             // leading dot
        "v0.2.4;rm -rf",                     // shell metachars (should never be built anyway)
        "v0.2.4 extra",                      // space
        &format!("v{}.2.4", "0".repeat(40)), // over-long
    ] {
        assert!(version_gate(bad).is_err(), "{bad:?} must be refused");
    }
}

#[test]
fn pinned_sha256_must_be_64_hex_chars() {
    let good = "d9ba3719c2442a227567d7664b5505b38ab68236f3f5388884eee2e27f55db28";
    assert!(sha256_gate(good).is_ok());
    for bad in [
        "",
        "abc",
        &"a".repeat(63),
        &"z".repeat(64),
        &format!("{}g", "a".repeat(63)),
    ] {
        assert!(sha256_gate(bad).is_err(), "{bad:?} must be refused");
    }
}

#[test]
fn libc_versions_parse_from_tool_output() {
    assert_eq!(parse_libc_version("glibc 2.35"), Some((2, 35)));
    assert_eq!(
        parse_libc_version("ldd (Ubuntu GLIBC 2.31-0ubuntu3) 2.31"),
        Some((2, 31))
    );
    assert_eq!(
        parse_libc_version(
            "GNU C Library (Ubuntu GLIBC 2.39-0ubuntu8) stable release version 2.39."
        ),
        Some((2, 39))
    );
    assert_eq!(
        parse_libc_version("musl libc (x86_64) Version 1.2.5"),
        None,
        "musl output has no glibc token"
    );
    assert_eq!(parse_libc_version(""), None);
}

#[test]
fn max_rss_env_is_clamped() {
    assert_eq!(parse_max_rss_mb(None), 512);
    assert_eq!(parse_max_rss_mb(Some("1024")), 1024);
    assert_eq!(parse_max_rss_mb(Some("  256 ")), 256);
    assert_eq!(parse_max_rss_mb(Some("not-a-number")), 512);
    assert_eq!(parse_max_rss_mb(Some("0")), 64, "below-range clamps up");
    assert_eq!(parse_max_rss_mb(Some("10")), 64);
    assert_eq!(
        parse_max_rss_mb(Some("999999")),
        8192,
        "above-range clamps down"
    );
}

// ---- strict extraction -----------------------------------------------------------

/// Build a synthetic gzip-compressed tarball in memory.
fn tar_gz(entries: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for (name, ty, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(*ty);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        builder.append_data(&mut header, name, *data).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

#[test]
fn strict_extraction_accepts_only_the_two_engine_binaries() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::config::testutil::temp_dir("obscura-extract");
    let tarball = tar_gz(&[
        ("./", EntryType::Directory, b""),
        ("obscura", EntryType::Regular, b"#!/bin/sh\nfake\n"),
        ("obscura-worker", EntryType::Regular, b"#!/bin/sh\nfake\n"),
        ("README.md", EntryType::Regular, b"ignorable asset"),
    ]);
    let installed = super::install::extract_strict(&tarball, &dir).unwrap();
    assert_eq!(installed, vec!["obscura", "obscura-worker"]);
    for name in ["obscura", "obscura-worker"] {
        let mode = std::fs::metadata(dir.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755, "{name} must be 0755");
    }
    assert!(!dir.join("README.md").exists(), "extra assets are skipped");
}

/// A member that claims (or streams) more than the cap is refused BEFORE it
/// can fill the disk: a gzip bomb in the release tarball must not be able to
/// exhaust the worker's filesystem.
#[test]
fn strict_extraction_caps_the_uncompressed_size() {
    let dir = crate::config::testutil::temp_dir("obscura-extract-cap");
    let tarball = tar_gz(&[("obscura", EntryType::Regular, b"0123456789abcdef")]);
    // The cap is far below the member size -> refused.
    let err = super::install::extract_strict_with_limit(&tarball, &dir, 8).unwrap_err();
    assert!(err.contains("exceeds the 8 byte cap"), "{err}");
    assert!(
        !dir.join("obscura").exists(),
        "the refused member must not leave a file behind"
    );
    // With a cap the member fits, the extraction succeeds.
    let dir2 = crate::config::testutil::temp_dir("obscura-extract-cap-ok");
    let installed = super::install::extract_strict_with_limit(&tarball, &dir2, 1024).unwrap();
    assert_eq!(installed, vec!["obscura"]);
}

/// The extracted file is created by us (O_NOFOLLOW, mode 0700 first): a
/// pre-placed symlink at the destination is refused, never written through.
#[cfg(unix)]
#[test]
fn strict_extraction_refuses_to_write_through_a_symlink() {
    let dir = crate::config::testutil::temp_dir("obscura-extract-symlink");
    let outside = dir.join("outside");
    std::fs::write(&outside, b"untouched").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("obscura")).unwrap();

    let tarball = tar_gz(&[("obscura", EntryType::Regular, b"payload")]);
    let err = super::install::extract_strict(&tarball, &dir).unwrap_err();
    assert!(err.contains("open "), "{err}");
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"untouched",
        "the symlink target must not be written through"
    );
}

/// The staged file is never group/other-writable, not even for the moment it
/// takes to write it.
#[cfg(unix)]
#[test]
fn strict_extraction_never_leaves_a_world_writable_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::config::testutil::temp_dir("obscura-extract-mode");
    let tarball = tar_gz(&[("obscura", EntryType::Regular, b"payload")]);
    super::install::extract_strict(&tarball, &dir).unwrap();
    let mode = std::fs::metadata(dir.join("obscura"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755, "the engine binary must be 0755");
    assert_eq!(
        mode & 0o022,
        0,
        "the engine binary must not be writable by others"
    );
}

#[test]
fn strict_extraction_refuses_hostile_members() {
    let dir = crate::config::testutil::temp_dir("obscura-extract-bad");
    // A symlink member — refused whatever its name.
    let tarball = tar_gz(&[("link", EntryType::Symlink, b"")]);
    let err = super::install::extract_strict(&tarball, &dir).unwrap_err();
    assert!(err.contains("refusing tar member"), "{err}");

    // A nested path — refused (a traversal "../x" is the same class: more
    // than one component, and the tar crate refuses it at unpack too).
    let dir2 = crate::config::testutil::temp_dir("obscura-extract-bad2");
    let tarball = tar_gz(&[("sub/obscura", EntryType::Regular, b"x")]);
    let err = super::install::extract_strict(&tarball, &dir2).unwrap_err();
    assert!(err.contains("refusing tar member with path"), "{err}");

    // No obscura binary at all — refused.
    let dir3 = crate::config::testutil::temp_dir("obscura-extract-bad3");
    let tarball = tar_gz(&[("obscura-worker", EntryType::Regular, b"x")]);
    let err = super::install::extract_strict(&tarball, &dir3).unwrap_err();
    assert_eq!(err, "tarball has no obscura binary");
}

// ---- systemd sandbox (unit construction, address, resolvers, refusals) -----

fn sandbox_spec(allow_private_network: bool) -> SandboxSpec {
    SandboxSpec {
        unit_short: "huginn-obscura-task1".into(),
        engine_dir: PathBuf::from("/opt/huginn/obscura/v0.2.6"),
        state_dir: "/etc/huginn".into(),
        address: std::net::Ipv4Addr::new(127, 64, 12, 34),
        port: 54321,
        env_file: PathBuf::from("/run/huginn-obscura-env-abc/env"),
        max_rss_mb: 512,
        runtime_max_secs: 150,
        allow_private_network,
        resolvers: vec!["1.1.1.1/32".into(), "2606:4700:4700::1111/128".into()],
    }
}

#[test]
fn sandbox_args_default_and_private_network_modes() {
    let common = [
        "--quiet",
        "--collect",
        "--service-type=exec",
        "--unit=huginn-obscura-task1",
        "--property=DynamicUser=yes",
        "--property=NoNewPrivileges=yes",
        "--property=CapabilityBoundingSet=",
        "--property=AmbientCapabilities=",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=yes",
        "--property=PrivateTmp=yes",
        "--property=PrivateDevices=yes",
        "--property=ProtectKernelTunables=yes",
        "--property=ProtectKernelModules=yes",
        "--property=ProtectKernelLogs=yes",
        "--property=ProtectControlGroups=yes",
        "--property=ProtectProc=invisible",
        "--property=ProtectClock=yes",
        "--property=ProtectHostname=yes",
        "--property=RestrictNamespaces=yes",
        "--property=RestrictSUIDSGID=yes",
        "--property=RestrictRealtime=yes",
        "--property=LockPersonality=yes",
        "--property=SystemCallFilter=@system-service pkey_alloc pkey_free pkey_mprotect",
        "--property=SystemCallErrorNumber=EPERM",
        "--property=SystemCallArchitectures=native",
        "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "--property=InaccessiblePaths=-/etc/huginn -/etc/huginn/worker.json",
        "--property=BindReadOnlyPaths=/opt/huginn/obscura/v0.2.6:/run/huginn-obscura-engine",
        "--property=EnvironmentFile=/run/huginn-obscura-env-abc/env",
        "--property=MemoryMax=512M",
        "--property=MemorySwapMax=0",
        "--property=TasksMax=256",
        "--property=RuntimeMaxSec=150s",
        "--property=KillMode=control-group",
        "--property=IPAddressAllow=127.64.12.34/32 1.1.1.1/32 2606:4700:4700::1111/128",
    ];
    let engine = [
        "--",
        "/usr/bin/env",
        "/run/huginn-obscura-engine/obscura",
        "serve",
        "--host",
        "127.64.12.34",
        "--port",
        "54321",
        "--workers",
        "1",
        "--max-connections",
        "4",
    ];

    let default_args = build_launch_plan(&sandbox_spec(false));
    let mut expected_default: Vec<String> = common.iter().map(|s| s.to_string()).collect();
    expected_default.push(
        "--property=IPAddressDeny=127.0.0.0/8 ::1/128 0.0.0.0/8 10.0.0.0/8 172.16.0.0/12 \
         192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 fc00::/7 fe80::/10"
            .into(),
    );
    expected_default.extend(engine.iter().map(|s| s.to_string()));
    assert_eq!(default_args, expected_default, "default mode arguments");
    assert!(
        !default_args
            .iter()
            .any(|a| a.contains("MemoryDenyWriteExecute")),
        "V8 needs writable+executable memory: MemoryDenyWriteExecute must stay off"
    );
    assert!(
        !default_args.iter().any(|a| a.contains("--worker-max-rss")),
        "MemoryMax replaces --worker-max-rss"
    );

    let private_args = build_launch_plan(&sandbox_spec(true));
    let mut expected_private: Vec<String> = common.iter().map(|s| s.to_string()).collect();
    expected_private.push(
        "--property=IPAddressDeny=127.0.0.0/8 ::1/128 0.0.0.0/8 169.254.0.0/16 \
         100.100.100.200/32 fd00:ec2::254/128 fd20:ce::254/128"
            .into(),
    );
    expected_private.push("--setenv=OBSCURA_ALLOW_PRIVATE_NETWORK=1".into());
    expected_private.extend(engine.iter().map(|s| s.to_string()));
    assert_eq!(
        private_args, expected_private,
        "private-network-allowed arguments"
    );
}

#[test]
fn sandbox_properties_keep_dollar_and_percent_literals() {
    let mut spec = sandbox_spec(false);
    spec.state_dir = "/etc/kq$state".into();
    spec.engine_dir = PathBuf::from("/opt/kq%engine");
    spec.env_file = PathBuf::from("/run/env dir$%/env");
    let args = build_launch_plan(&spec);
    let prop = |name: &str| {
        args.iter()
            .find(|a| a.starts_with(&format!("--property={name}=")))
            .unwrap_or_else(|| panic!("missing property {name}"))
    };
    let inaccessible = prop("InaccessiblePaths");
    assert!(
        inaccessible.contains("-/etc/kq$state"),
        "the $ must be kept literally in a systemd-run property: {inaccessible}"
    );
    let bind = prop("BindReadOnlyPaths");
    assert!(
        bind.contains("/opt/kq%engine:/run/huginn-obscura-engine"),
        "the % must be kept literally in a systemd-run property: {bind}"
    );
    let env_file = prop("EnvironmentFile");
    assert_eq!(
        env_file, "--property=EnvironmentFile=\"/run/env dir$%/env\"",
        "spaces are quoted and $/% stay literal"
    );
    assert!(
        !args.iter().any(|a| a.contains("$$") || a.contains("%%")),
        "property paths must never double $ or %"
    );

    // A single quote also forces double quotes around the value.
    spec.env_file = PathBuf::from("/run/it's/env");
    let args = build_launch_plan(&spec);
    assert!(
        args.iter()
            .any(|a| a == "--property=EnvironmentFile=\"/run/it's/env\""),
        "a single quote must be wrapped in double quotes: {args:?}"
    );
}

#[test]
fn env_file_is_private_and_cleaned_up() {
    use std::os::unix::fs::PermissionsExt;
    let parent = crate::config::testutil::temp_dir("obscura-env");
    let mut env_file = EnvFile::create(&parent, "deadbeef").expect("create env file");
    let path = env_file.path().to_path_buf();
    let dir = path.parent().expect("env dir").to_path_buf();
    assert_eq!(dir.parent(), Some(parent.as_path()));
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "OBSCURA_CDP_TOKEN=deadbeef\n"
    );
    env_file.cleanup();
    assert!(!path.exists(), "cleanup removes the env file");
    assert!(!dir.exists(), "cleanup removes the env directory");

    let dropped = EnvFile::create(&parent, "cafebabe").expect("create second env file");
    let dropped_path = dropped.path().to_path_buf();
    let dropped_dir = dropped_path.parent().expect("env dir").to_path_buf();
    drop(dropped);
    assert!(!dropped_path.exists(), "Drop removes the env file");
    assert!(!dropped_dir.exists(), "Drop removes the env directory");
}

#[test]
fn dns_resolver_filter_refuses_forbidden_addresses_and_keeps_stubs() {
    use std::net::IpAddr;
    let refused = [
        ("127.0.0.1", "127.0.0.1", "loopback"),
        ("::1", "::1", "loopback"),
        ("0.0.0.0", "0.0.0.0", "unspecified"),
        ("::", "::", "unspecified"),
        ("169.254.0.1", "169.254.0.1", "link-local"),
        ("169.254.169.254", "169.254.169.254", "link-local"),
        ("fe80::1", "fe80::1", "link-local"),
        ("100.100.100.200", "100.100.100.200", "metadata"),
        ("fd00:ec2::254", "fd00:ec2::254", "metadata"),
        ("fd20:ce::254", "fd20:ce::254", "metadata"),
        ("::ffff:127.0.0.1", "127.0.0.1", "loopback"),
        ("::ffff:169.254.169.254", "169.254.169.254", "link-local"),
        ("::ffff:100.100.100.200", "100.100.100.200", "metadata"),
    ];
    for (raw, needle, reason) in refused {
        let ip: IpAddr = raw.parse().unwrap();
        let err = filter_resolvers(&[ip]).expect_err(&format!("{raw} must be refused"));
        assert!(err.contains(needle), "{err} must name {needle}");
        assert!(
            err.to_lowercase().contains(reason),
            "{err} must explain why {raw} is refused ({reason})"
        );
        assert!(err.contains("systemd-resolved"), "{err}");
        assert!(err.contains("network"), "{err}");
    }

    let kept = [
        ("127.0.0.53", "127.0.0.53"),
        ("127.0.0.54", "127.0.0.54"),
        ("127.0.0.2", "127.0.0.2"),
        ("10.0.0.2", "10.0.0.2"),
        ("172.16.0.1", "172.16.0.1"),
        ("192.168.1.1", "192.168.1.1"),
        ("8.8.8.8", "8.8.8.8"),
        ("1.1.1.1", "1.1.1.1"),
        ("2606:4700:4700::1111", "2606:4700:4700::1111"),
        ("fd00::1", "fd00::1"),
        ("::ffff:8.8.8.8", "8.8.8.8"),
        ("::ffff:127.0.0.53", "127.0.0.53"),
    ];
    for (raw, expected) in kept {
        let ip: IpAddr = raw.parse().unwrap();
        let out = filter_resolvers(&[ip]).unwrap_or_else(|e| panic!("{raw} must be kept: {e}"));
        assert_eq!(out, vec![expected.parse::<IpAddr>().unwrap()], "{raw}");
    }

    // A mix keeps only the allowed resolvers.
    let mixed: Vec<IpAddr> = ["127.0.0.53", "169.254.169.254", "8.8.8.8", "::1"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(
        filter_resolvers(&mixed).unwrap(),
        vec![
            "127.0.0.53".parse::<IpAddr>().unwrap(),
            "8.8.8.8".parse::<IpAddr>().unwrap()
        ]
    );

    // All refused is an error naming each one and what to do; no resolvers is fine.
    let all_refused: Vec<IpAddr> = ["127.0.0.1", "169.254.169.254"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    let err = filter_resolvers(&all_refused).unwrap_err();
    assert!(err.contains("127.0.0.1"), "{err}");
    assert!(err.contains("169.254.169.254"), "{err}");
    assert!(err.contains("systemd-resolved"), "{err}");
    assert!(err.contains("network"), "{err}");
    assert!(filter_resolvers(&[]).unwrap().is_empty());
}

#[test]
fn engine_stopped_diagnostic_is_built_from_unit_state() {
    let show = "Result=signal\nExecMainCode=2\nExecMainStatus=31\n";
    assert_eq!(
        engine_stopped_message(Some(show)),
        "engine stopped: result=signal status=31"
    );
    assert_eq!(engine_stopped_message(None), "engine unit is gone");
    assert_eq!(
        engine_stopped_message(Some(
            "LoadState=not-found\nResult=success\nExecMainCode=0\nExecMainStatus=0\n"
        )),
        "engine unit is gone"
    );
    assert_eq!(
        engine_stopped_message(Some("Result=signal\nExecMainStatus=31\n")),
        "engine unit is gone"
    );
    assert_eq!(
        engine_stopped_message(Some(
            "LoadState=loaded\nActiveState=active\nResult=success\nExecMainCode=0\nExecMainStatus=0\n"
        )),
        "engine is still running"
    );
    assert_eq!(
        engine_stopped_message(Some(
            "LoadState=loaded\nActiveState=activating\nResult=success\nExecMainCode=0\nExecMainStatus=0\n"
        )),
        "engine is still running"
    );
}

/// Startup and steps share the task deadline: a slow-starting engine must not
/// push the task past its declared timeout. The unit is still stopped.
#[tokio::test]
async fn slow_start_is_inside_the_task_deadline() {
    use std::os::unix::fs::PermissionsExt;
    let _guard = ENV_MUTEX.lock().await;
    let dir = crate::config::testutil::temp_dir("slow-start");
    let log = dir.join("log");
    fake_systemctl(&dir, &log, false);
    let sdrun = dir.join("systemd-run");
    std::fs::write(&sdrun, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&sdrun, std::fs::Permissions::from_mode(0o755)).unwrap();
    let root = crate::config::testutil::temp_dir("slow-start-obscura");
    let version = root.join("v0.2.4");
    std::fs::create_dir_all(&version).unwrap();
    std::fs::write(version.join("obscura"), b"#!/bin/sh\n").unwrap();
    let env_parent = crate::config::testutil::temp_dir("slow-start-env");
    let resolv_conf = dir.join("resolv.conf");
    std::fs::write(&resolv_conf, "nameserver 1.1.1.1\n").unwrap();
    let systemd_dir = dir.join("systemd");
    std::fs::create_dir_all(&systemd_dir).unwrap();
    let host = HostEnvironment {
        env_parent: env_parent.clone(),
        resolv_conf,
        systemd_system_dir: systemd_dir,
        cgroup_v2: true,
    };
    let old_path = with_fake_systemctl_path(&dir);
    std::env::set_var("HUGINN_OBSCURA_DIR", &root);

    let task = crate::hubclient::Task {
        id: "slow-start".into(),
        task_type: "browser".into(),
        action_name: String::new(),
        payload: payload(json!({
            "steps": [{ "action": "get_text" }],
            "timeout": 1
        })),
        attempt: None,
    };
    let started = std::time::Instant::now();
    let result = super::run_browser_task_in(&task, "", &host).await;
    let elapsed = started.elapsed();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut lines = String::new();
    while std::time::Instant::now() < deadline {
        lines = std::fs::read_to_string(&log).unwrap_or_default();
        if lines
            .lines()
            .any(|l| l == "stop huginn-obscura-slow-start.service")
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    std::env::remove_var("HUGINN_OBSCURA_DIR");
    restore_path(old_path);

    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "the task must end within its 1s deadline (took {elapsed:?}, status {})",
        result.status
    );
    assert_eq!(result.status, "timeout", "error: {}", result.error);
    assert!(result.error.contains("timeout"), "{}", result.error);
    assert!(
        lines
            .lines()
            .any(|l| l == "stop huginn-obscura-slow-start.service"),
        "the unit must be stopped after the timeout: {lines:?}"
    );
}

/// A blocked `systemd-run` must not freeze the worker: the injected timeout
/// stops the unit and removes the token file, then returns a clear error.
#[tokio::test]
async fn systemd_run_timeout_stops_unit_and_removes_token() {
    use std::os::unix::fs::PermissionsExt;
    let _guard = ENV_MUTEX.lock().await;
    let dir = crate::config::testutil::temp_dir("timeout-systemd-run");
    let log = dir.join("log");
    fake_systemctl(&dir, &log, false);
    let sdrun = dir.join("systemd-run");
    std::fs::write(&sdrun, "#!/bin/sh\nexec sleep 5\n").unwrap();
    std::fs::set_permissions(&sdrun, std::fs::Permissions::from_mode(0o755)).unwrap();
    let root = crate::config::testutil::temp_dir("timeout-obscura");
    let version = root.join("v0.2.4");
    std::fs::create_dir_all(&version).unwrap();
    std::fs::write(version.join("obscura"), b"#!/bin/sh\n").unwrap();
    let env_parent = crate::config::testutil::temp_dir("timeout-env");
    let resolv_conf = dir.join("resolv.conf");
    std::fs::write(&resolv_conf, "nameserver 1.1.1.1\n").unwrap();
    let systemd_dir = dir.join("systemd");
    std::fs::create_dir_all(&systemd_dir).unwrap();
    let host = HostEnvironment {
        env_parent: env_parent.clone(),
        resolv_conf: resolv_conf.clone(),
        systemd_system_dir: systemd_dir,
        cgroup_v2: true,
    };
    let old_path = with_fake_systemctl_path(&dir);
    std::env::set_var("HUGINN_OBSCURA_DIR", &root);
    let opts = ObscuraSpawn {
        allow_private_network: false,
        max_rss_mb: 512,
        timeout: std::time::Duration::from_secs(30),
        task_id: "timeout-test".into(),
    };
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        spawn_obscura_with_launch_timeout(opts, "", &host, std::time::Duration::from_millis(150)),
    )
    .await;
    let elapsed = started.elapsed();
    std::env::remove_var("HUGINN_OBSCURA_DIR");
    restore_path(old_path);
    let inner = result.expect("launch must not block past the injected timeout");
    let err = inner.expect_err("a blocked systemd-run must time out");
    assert!(err.contains("timed out"), "{err}");
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "the injected timeout must bound the launch (took {elapsed:?})"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&env_parent).unwrap().flatten().collect();
    assert!(
        leftovers.is_empty(),
        "the token env directory must be removed: {leftovers:?}"
    );
    let lines = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        lines
            .lines()
            .any(|l| l == "stop huginn-obscura-timeout-test.service"),
        "the unit must be stopped on timeout: {lines:?}"
    );
}

#[test]
fn resolv_conf_resolvers_ipv4_ipv6_and_empty() {
    let text = "# comment\n\
                nameserver 1.1.1.1\n\
                nameserver 2606:4700:4700::1111 ; trailing\n\
                search example.com\n\
                nameserver not-an-ip\n\
                nameserver 1.1.1.1\n";
    let parsed: Vec<String> = filter_resolvers(&parse_resolv_ips(text))
        .unwrap()
        .into_iter()
        .map(resolver_cidr)
        .collect();
    assert_eq!(
        parsed,
        vec![
            "1.1.1.1/32".to_string(),
            "2606:4700:4700::1111/128".to_string()
        ]
    );
    assert!(parse_resolv_ips("").is_empty());
    assert!(filter_resolvers(&parse_resolv_ips("")).unwrap().is_empty());
    assert!(parse_resolv_ips("# only comments\nsearch lan\n").is_empty());
    assert!(
        filter_resolvers(&parse_resolv_ips("# only comments\nsearch lan\n"))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn task_loopback_address_is_drawn_in_127_64_0_0_10() {
    // Deterministic boundaries of the 22-bit draw.
    assert_eq!(
        loopback_from_random([0, 0, 0]),
        std::net::Ipv4Addr::new(127, 64, 0, 0)
    );
    assert_eq!(
        loopback_from_random([0xFF, 0xFF, 0xFF]),
        std::net::Ipv4Addr::new(127, 127, 255, 255)
    );
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let ip = random_task_loopback().expect("random loopback address");
        let octets = ip.octets();
        assert_eq!(octets[0], 127, "{ip}");
        assert!(
            (64..=127).contains(&octets[1]),
            "{ip} must be inside 127.64.0.0/10"
        );
        assert!(
            !(octets[1] == 0 && octets[2] == 0),
            "{ip} must never be 127.0.0.x"
        );
        seen.insert(ip);
    }
    assert!(seen.len() > 1, "draws must vary");
}

#[test]
fn unit_name_validates_hub_task_id() {
    assert_eq!(
        unit_short_name("task-1_A").unwrap(),
        "huginn-obscura-task-1_A"
    );
    let long = "a".repeat(129);
    for bad in ["", "../evil", "a b", "a/b", "task.service", "a:b", &long] {
        assert!(
            unit_short_name(bad).is_err(),
            "{bad:?} must not become a unit name"
        );
    }
}

#[test]
fn sandbox_refuses_without_systemd_run_or_cgroup_v2() {
    let present = PathBuf::from("/run/systemd/system");
    let run = PathBuf::from("/usr/bin/systemd-run");
    // Missing systemd (/run/systemd/system absent).
    let err = check_sandbox_support(&PathBuf::from("/nonexistent/systemd"), Some(&run), true)
        .unwrap_err();
    assert!(err.contains("systemd"), "{err}");
    assert!(err.contains("sandbox"), "{err}");
    // Missing systemd-run.
    let err = check_sandbox_support(&present, None, true).unwrap_err();
    assert!(err.contains("systemd-run"), "{err}");
    // Missing cgroup v2.
    let err = check_sandbox_support(&present, Some(&run), false).unwrap_err();
    assert!(err.contains("cgroup v2"), "{err}");
    // All present.
    assert!(check_sandbox_support(&present, Some(&run), true).is_ok());
}

#[tokio::test]
async fn spawn_obscura_refuses_missing_injected_systemd_dir_or_cgroup_v2() {
    use std::os::unix::fs::PermissionsExt;
    let _guard = ENV_MUTEX.lock().await;
    let dir = crate::config::testutil::temp_dir("spawn-host-refusal");
    let log = dir.join("log");
    fake_systemctl(&dir, &log, false);
    let sdrun = dir.join("systemd-run");
    std::fs::write(&sdrun, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&sdrun, std::fs::Permissions::from_mode(0o755)).unwrap();
    let old_path = with_fake_systemctl_path(&dir);

    let missing_systemd = dir.join("missing-systemd");
    let host_missing = HostEnvironment {
        env_parent: dir.clone(),
        resolv_conf: dir.join("resolv.conf"),
        systemd_system_dir: missing_systemd.clone(),
        cgroup_v2: true,
    };
    let opts = ObscuraSpawn {
        allow_private_network: false,
        max_rss_mb: 512,
        timeout: std::time::Duration::from_secs(30),
        task_id: "host-check".into(),
    };
    let missing_result = spawn_obscura_in(opts.clone(), "", &host_missing).await;

    let systemd_dir = dir.join("systemd");
    std::fs::create_dir_all(&systemd_dir).unwrap();
    let host_no_cgroup = HostEnvironment {
        env_parent: dir.clone(),
        resolv_conf: dir.join("resolv.conf"),
        systemd_system_dir: systemd_dir,
        cgroup_v2: false,
    };
    let opts = ObscuraSpawn {
        task_id: "host-check-2".into(),
        ..opts
    };
    let no_cgroup_result = spawn_obscura_with_launch_timeout(
        opts,
        "",
        &host_no_cgroup,
        std::time::Duration::from_millis(50),
    )
    .await;
    restore_path(old_path);

    let err = missing_result.expect_err("missing injected systemd dir must be refused");
    assert!(err.contains("systemd"), "{err}");
    assert!(
        err.contains(&missing_systemd.display().to_string()),
        "the injected directory must be named: {err}"
    );
    assert!(
        !err.contains("/run/systemd/system"),
        "the real systemd directory must not be read: {err}"
    );

    let err = no_cgroup_result.expect_err("missing cgroup v2 must be refused");
    assert!(err.contains("cgroup v2"), "{err}");
}
