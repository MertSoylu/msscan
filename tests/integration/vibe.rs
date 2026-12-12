//! Vibe-code pack: Supabase, Firebase and leaked keys in JS bundles.
//! Every backend and key provider is a mock inside the lab.

use crate::common::*;
use msscan::{Category, Confidence, ScanReport, Severity};
use msscan_lab::vibe;

/// No full secret may appear in any output format.
fn assert_masked(r: &ScanReport) {
    let outputs = [
        msscan::report::json::render(r),
        msscan::report::sarif::render(r),
        msscan::report::markdown::render(r),
        msscan::report::console::render(r, false),
    ];
    for out in &outputs {
        for secret in [
            vibe::SERVICE_KEY,
            vibe::GITHUB_VALID,
            vibe::GITHUB_CI,
            vibe::AWS_SECRET,
        ] {
            assert!(!out.contains(secret), "unmasked secret in output");
        }
        for secret in vibe::valid_keys()
            .all()
            .into_iter()
            .chain(vibe::revoked_keys().all())
        {
            assert!(!out.contains(secret), "unmasked provider key in output");
        }
    }
}

#[tokio::test]
async fn supabase_missing_rls_and_service_key_are_proven() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["supabase"])).await;

    let rls = proven(&r, "supabase.rls");
    assert_eq!(rls.len(), 1, "{:#?}", r.findings);
    assert_confirmed(rls[0]);
    assert!(rls[0].title.contains("profiles"));
    assert!(rls[0].severity >= Severity::High);
    assert!(
        rls[0]
            .evidence
            .observations
            .iter()
            .any(|o| o.contains("email"))
    );

    // A world-readable table without sensitive columns is a hardening note.
    let posts: Vec<_> = with_rule(&r, "supabase.rls")
        .into_iter()
        .filter(|f| f.title.contains("posts"))
        .collect();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].category, Category::Hardening);
    // An empty table proves nothing.
    assert!(r.findings.iter().all(|f| !f.title.contains("orders")));

    let svc = proven(&r, "supabase.service-key");
    assert_eq!(svc.len(), 1);
    assert_confirmed(svc[0]);
    assert_eq!(svc[0].severity, Severity::Critical);
    assert_masked(&r);
}

#[tokio::test]
async fn firebase_open_databases_are_proven() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["firebase"])).await;

    let rtdb = proven(&r, "firebase.rtdb-open");
    assert_eq!(rtdb.len(), 1, "{:#?}", r.findings);
    assert_confirmed(rtdb[0]);

    let fs = proven(&r, "firebase.firestore-open");
    assert_eq!(fs.len(), 1, "{:#?}", r.findings);
    assert_confirmed(fs[0]);
    assert!(fs[0].title.contains("users"));
}

#[tokio::test]
async fn leaked_keys_are_verified_with_identity_endpoints() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["secrets"])).await;
    let found = proven(&r, "secrets.leaked");
    let titles: Vec<&str> = found.iter().map(|f| f.title.as_str()).collect();
    // 2 GitHub + AWS from app.js, 7 providers from vendor.js.
    assert_eq!(found.len(), 10, "{titles:?}\n{:#?}", r.findings);
    for f in &found {
        assert_confirmed(f);
    }
    assert_eq!(titles.iter().filter(|t| t.contains("GitHub")).count(), 2);
    assert!(titles.iter().any(|t| t.contains("AWS")));
    // Only present in the source map's sourcesContent.
    assert!(
        titles
            .iter()
            .any(|t| t.contains("GitHub") && t.contains("source map"))
    );
    assert!(found.iter().any(|f| f.evidence.summary.contains("lab-bot")));
    assert!(found.iter().any(|f| f.evidence.summary.contains("lab-ci")));
    assert!(
        found
            .iter()
            .any(|f| f.evidence.summary.contains("lab-deployer"))
    );
    // The revoked Stripe key next to the valid one was rejected by the
    // provider: only the valid one is reported.
    assert_eq!(
        with_rule(&r, "secrets.leaked")
            .iter()
            .filter(|f| f.title.contains("Stripe"))
            .count(),
        1
    );
    assert_masked(&r);
}

#[tokio::test]
async fn every_provider_is_verified_through_its_identity_endpoint() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["secrets"])).await;
    let found = proven(&r, "secrets.leaked");
    let expect = [
        ("GitLab token", "lab-ci"),
        ("Stripe live secret key", "acct_lab"),
        ("OpenAI API key", "model list returned"),
        ("Anthropic API key", "model list returned"),
        ("Slack token", "lab-team"),
        ("SendGrid API key", "scopes returned"),
        ("Hugging Face token", "lab-hf"),
    ];
    for (name, identity) in expect {
        let f = found
            .iter()
            .find(|f| f.title.starts_with(name) && f.location.url.ends_with("/assets/vendor.js"))
            .unwrap_or_else(|| panic!("{name} not proven: {:#?}", r.findings));
        assert_confirmed(f);
        assert!(
            f.evidence.summary.contains(identity),
            "{name}: {}",
            f.evidence.summary
        );
        // The reproduce command re-extracts the key instead of printing it.
        assert!(f.curl.contains("grep -oE"), "{}", f.curl);
        assert!(f.curl.contains("/mock/"), "{}", f.curl);
    }
    assert_masked(&r);
}

#[tokio::test]
async fn without_verification_keys_are_only_unverified() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let mut c = config(&lab, &["secrets"]);
    c.verify_keys = false;
    let r = scan(c).await;
    let all = with_rule(&r, "secrets.leaked");
    // 10 live keys + the revoked Stripe key: nothing can be told apart
    // without asking the provider, so all are candidates.
    assert_eq!(all.len(), 11, "{:#?}", r.findings);
    assert!(all.iter().all(|f| f.confidence == Confidence::Unverified));
    assert_eq!(r.external_requests, 0);
    assert_masked(&r);
}

#[tokio::test]
async fn locked_down_backends_and_dead_keys_are_silent() {
    let lab = msscan_lab::spawn_safe().await;
    let r = scan(config(&lab, &["supabase", "firebase", "secrets"])).await;
    assert_no_vulnerabilities(&r);
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
}
