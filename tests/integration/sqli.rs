use crate::common::*;
use msscan::{Confidence, Severity};

fn by_path<'a>(r: &'a msscan::ScanReport, p: &str) -> Option<&'a msscan::Finding> {
    r.findings.iter().find(|f| {
        f.rule_id == "sqli.injection" && url::Url::parse(&f.location.url).unwrap().path() == p
    })
}

#[tokio::test]
async fn confirms_sqli_only_when_two_techniques_agree() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["sqli"])).await;

    for p in ["/product", "/user"] {
        let f = by_path(&r, p).unwrap_or_else(|| panic!("{p} not found: {:#?}", r.findings));
        assert_confirmed(f);
        assert_eq!(f.severity, Severity::Critical);
        let ev = f.evidence.observations.join("\n");
        assert!(ev.contains("error-based") && ev.contains("SQLite"), "{ev}");
        assert!(ev.contains("boolean-blind"), "{ev}");
    }
    // Errors are hidden on /article: boolean alone is not proof.
    let blind = by_path(&r, "/article").expect("blind candidate");
    assert_eq!(blind.confidence, Confidence::Unverified);
    assert!(blind.evidence.observations[0].starts_with("boolean-blind"));
    // Nothing else (XSS pages, redirects) is mistaken for SQL injection.
    assert_eq!(
        with_rule(&r, "sqli.injection").len(),
        3,
        "{:#?}",
        r.findings
    );
}

#[tokio::test]
async fn time_based_confirms_blind_injection() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let mut c = config(&lab, &["sqli"]);
    c.target = url::Url::parse(&lab.at("/article?id=1")).unwrap();
    c.max_depth = 0;
    c.time_based = true;
    let r = scan(c).await;
    let f = by_path(&r, "/article").expect("article finding");
    assert_confirmed(f);
    let ev = f.evidence.observations.join("\n");
    assert!(
        ev.contains("boolean-blind") && ev.contains("time-based"),
        "{ev}"
    );
}

#[tokio::test]
async fn no_sqli_on_safe_lab() {
    // Parameterised queries, a page that always shows SQL error text,
    // a page with random content and a strict numeric validator.
    let lab = msscan_lab::spawn_safe().await;
    let r = scan(config(&lab, &["sqli"])).await;
    assert!(r.injection_points >= 8);
    assert_no_vulnerabilities(&r);
}
