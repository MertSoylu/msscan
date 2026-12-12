use msscan::config::{Endpoints, ScanConfig, parse_target};
use msscan::events::EventSink;
use msscan::{Confidence, Finding, ScanReport, Scanner};
use msscan_lab::Lab;

/// A fast config for the lab: no rate limit, no browser unless asked.
pub fn config(lab: &Lab, checks: &[&str]) -> ScanConfig {
    let mut c = ScanConfig::new(parse_target(&lab.url()).unwrap());
    c.client.rate = 0.0;
    c.client.concurrency = 8;
    c.browser.enabled = false;
    c.endpoints = Endpoints::all_at(&lab.url());
    if !checks.is_empty() {
        c.checks = Some(checks.iter().map(|s| s.to_string()).collect());
    }
    c
}

pub async fn scan(config: ScanConfig) -> ScanReport {
    Scanner::new(config)
        .unwrap()
        .run(EventSink::none())
        .await
        .unwrap()
}

pub fn proven<'a>(r: &'a ScanReport, rule: &str) -> Vec<&'a Finding> {
    r.findings
        .iter()
        .filter(|f| f.rule_id == rule && f.is_proven())
        .collect()
}

pub fn with_rule<'a>(r: &'a ScanReport, rule: &str) -> Vec<&'a Finding> {
    r.findings.iter().filter(|f| f.rule_id == rule).collect()
}

/// Panics with a readable list if the report has any vulnerability finding.
pub fn assert_no_vulnerabilities(r: &ScanReport) {
    let bad: Vec<String> = r
        .findings
        .iter()
        .filter(|f| f.category == msscan::Category::Vulnerability)
        .map(|f| {
            format!(
                "{} [{}] {} {}",
                f.rule_id, f.confidence, f.location.url, f.evidence.summary
            )
        })
        .collect();
    assert!(
        bad.is_empty(),
        "false positives on the safe lab:\n{}",
        bad.join("\n")
    );
}

pub fn assert_confirmed(f: &Finding) {
    assert_eq!(f.confidence, Confidence::Confirmed);
    assert!(!f.curl.is_empty(), "finding without curl: {f:?}");
    assert!(!f.evidence.summary.is_empty());
    assert!(!f.cwe.is_empty());
}

/// Config with headless Chrome enabled. Returns `None` (test skipped) when
/// Chrome is not installed, unless `MSSCAN_REQUIRE_CHROME` is set (CI).
pub fn chrome_required() -> bool {
    std::env::var_os("MSSCAN_REQUIRE_CHROME").is_some_and(|v| !v.is_empty() && v != "0")
}

pub fn with_browser(mut c: ScanConfig) -> ScanConfig {
    c.browser.enabled = true;
    c
}

/// Panics if Chrome was required but not started; returns false to skip.
pub fn browser_ran(r: &ScanReport, test: &str) -> bool {
    if r.browser_verification {
        return true;
    }
    assert!(
        !chrome_required(),
        "{test}: headless Chrome was required but did not start: {:?}",
        r.warnings
    );
    eprintln!("{test}: skipped, Chrome not available");
    false
}
