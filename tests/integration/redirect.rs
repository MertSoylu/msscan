use crate::common::*;

#[tokio::test]
async fn finds_open_redirects_on_vulnerable_lab() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["redirect"])).await;
    let found = proven(&r, "redirect.open");
    let paths: Vec<String> = found
        .iter()
        .map(|f| url::Url::parse(&f.location.url).unwrap().path().to_string())
        .collect();
    assert!(paths.contains(&"/redirect".to_string()), "{paths:?}");
    assert!(
        paths.contains(&"/go".to_string()),
        "meta refresh not found: {paths:?}"
    );
    assert!(
        paths.contains(&"/hop".to_string()),
        "redirect chain not followed: {paths:?}"
    );
    for f in &found {
        assert_confirmed(f);
        assert!(f.evidence.summary.contains("msscan-canary.example"));
        assert!(f.curl.starts_with("curl "));
    }
}

#[tokio::test]
async fn no_open_redirect_on_safe_lab() {
    let lab = msscan_lab::spawn_safe().await;
    let r = scan(config(&lab, &["redirect"])).await;
    assert!(r.injection_points > 0, "safe lab should still be tested");
    assert_no_vulnerabilities(&r);
}
