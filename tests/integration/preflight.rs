//! A scan must never look clean because the target could not be scanned.

use crate::common::*;
use assert_cmd::Command;
use msscan::Scanner;
use msscan::config::{ScanConfig, parse_target};
use msscan::events::EventSink;

/// A localhost port with nothing listening on it.
fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test]
async fn unreachable_target_is_an_error_not_a_clean_scan() {
    let mut c =
        ScanConfig::new(parse_target(&format!("http://127.0.0.1:{}/", closed_port())).unwrap());
    c.client.rate = 0.0;
    c.browser.enabled = false;
    let err = Scanner::new(c)
        .unwrap()
        .run(EventSink::none())
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("not reachable"), "{err:#}");
}

#[tokio::test]
async fn target_redirecting_out_of_scope_is_an_error_with_a_hint() {
    let lab = msscan_lab::spawn_safe().await;
    let mut c = config(&lab, &[]);
    c.target = parse_target(&lab.at("/moved-away")).unwrap();
    let err = Scanner::new(c)
        .unwrap()
        .run(EventSink::none())
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("outside the scope"), "{msg}");
    assert!(msg.contains("--scope msscan-canary.example"), "{msg}");
}

#[test]
fn cli_exits_2_when_the_target_is_unreachable() {
    let out = Command::cargo_bin("msscan")
        .unwrap()
        .args([
            &format!("http://127.0.0.1:{}/", closed_port()),
            "--no-browser",
            "--no-tui",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not reachable"));
}
