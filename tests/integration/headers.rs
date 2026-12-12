use crate::common::*;
use msscan::Category;

#[tokio::test]
async fn reports_missing_headers_as_informational() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["headers"])).await;
    let rules: Vec<&str> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();
    for want in [
        "headers.csp-missing",
        "headers.framing",
        "headers.cookie-flags",
        "headers.version-disclosure",
    ] {
        assert!(rules.contains(&want), "{want} not in {rules:?}");
    }
    assert!(r.findings.iter().all(|f| f.category == Category::Hardening));
    assert_eq!(
        r.proven().count(),
        0,
        "headers never count as proven vulnerabilities"
    );
}

#[tokio::test]
async fn hardened_app_has_no_header_notes() {
    let lab = msscan_lab::spawn_safe().await;
    let r = scan(config(&lab, &["headers"])).await;
    assert!(
        r.findings.is_empty(),
        "{:?}",
        r.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
    );
}
