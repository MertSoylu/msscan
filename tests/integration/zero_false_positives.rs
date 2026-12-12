//! The headline claim: a full scan with every check on the safe lab
//! reports nothing at all.
use crate::common::*;

#[tokio::test]
async fn full_scan_of_safe_lab_reports_nothing() {
    let lab = msscan_lab::spawn_safe().await;
    let r = scan(config(&lab, &[])).await;
    assert!(r.pages_crawled > 3);
    assert_no_vulnerabilities(&r);
    assert!(
        r.findings.is_empty(),
        "{:?}",
        r.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn scan_never_leaves_scope() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &[])).await;
    // Redirect payloads point at msscan-canary.example; it must never be requested.
    assert_eq!(r.external_requests, 0);
    assert!(r.requests > 0);
}
