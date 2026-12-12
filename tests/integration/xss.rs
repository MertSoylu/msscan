use crate::common::*;
use msscan::{Confidence, Severity};

fn path(f: &msscan::Finding) -> String {
    url::Url::parse(&f.location.url).unwrap().path().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn confirms_reflected_xss_by_execution_in_chrome() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(with_browser(config(&lab, &["xss"]))).await;
    if !browser_ran(&r, "confirms_reflected_xss_by_execution_in_chrome") {
        return;
    }
    let found = proven(&r, "xss.reflected");
    let paths: Vec<String> = found.iter().map(|f| path(f)).collect();
    for want in [
        "/search",
        "/profile",
        "/widget",
        "/title",
        "/guestbook",
        "/link",
        // Only reflects for msscan's User-Agent: proves Chrome sends it.
        "/agent",
    ] {
        assert!(
            paths.contains(&want.to_string()),
            "{want} not confirmed; got {paths:?}; all: {:#?}",
            r.findings
        );
    }
    for f in &found {
        assert_confirmed(f);
        assert!(f.evidence.summary.contains("executed in headless Chrome"));
    }
    let post = found.iter().find(|f| path(f) == "/guestbook").unwrap();
    assert_eq!(post.location.method, "POST");
    assert!(post.curl.contains("--data-raw"));
    let link = found.iter().find(|f| path(f) == "/link").unwrap();
    assert_eq!(
        link.severity,
        Severity::Medium,
        "javascript: link needs a click"
    );
    assert_eq!(r.unverified().count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_xss_on_safe_lab_with_chrome() {
    let lab = msscan_lab::spawn_safe().await;
    let r = scan(with_browser(config(&lab, &["xss"]))).await;
    assert_no_vulnerabilities(&r);
}

#[tokio::test(flavor = "multi_thread")]
async fn csp_blocked_reflection_is_not_reported_when_chrome_runs() {
    let lab = msscan_lab::spawn_csp_protected().await;
    let r = scan(with_browser(config(&lab, &["xss"]))).await;
    if !browser_ran(
        &r,
        "csp_blocked_reflection_is_not_reported_when_chrome_runs",
    ) {
        return;
    }
    // The payload is reflected raw, but the CSP stops it: nothing is claimed.
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
}

#[tokio::test]
async fn without_chrome_candidates_are_unverified_never_proven() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["xss"])).await;
    let xss = with_rule(&r, "xss.reflected");
    assert!(xss.len() >= 5, "{xss:#?}");
    assert!(xss.iter().all(|f| f.confidence == Confidence::Unverified));
    assert_eq!(r.proven().count(), 0);
}

#[tokio::test]
async fn csp_lab_without_chrome_is_only_a_candidate() {
    let lab = msscan_lab::spawn_csp_protected().await;
    let r = scan(config(&lab, &["xss"])).await;
    assert_eq!(r.proven().count(), 0);
    assert_eq!(r.unverified().count(), 1);
}
