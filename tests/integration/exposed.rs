use crate::common::*;
use msscan::Severity;

#[tokio::test]
async fn finds_exposed_git_and_env() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let r = scan(config(&lab, &["exposed-files"])).await;
    let git = proven(&r, "exposed.git");
    assert_eq!(git.len(), 1);
    assert_confirmed(git[0]);
    assert!(
        git[0]
            .evidence
            .observations
            .iter()
            .any(|o| o.contains("[core]"))
    );

    let env = proven(&r, "exposed.env");
    assert_eq!(env.len(), 1, "{:?}", r.findings);
    assert_eq!(env[0].severity, Severity::Critical);
    // Values are masked in the evidence.
    let all = env[0].evidence.observations.join("\n");
    assert!(all.contains("DB_PASSWORD="));
    assert!(!all.contains("correct-horse-battery"));
}

#[tokio::test]
async fn spa_catch_all_is_not_an_exposed_file() {
    let lab = msscan_lab::spawn_safe().await;
    let r = scan(config(&lab, &["exposed-files"])).await;
    assert_no_vulnerabilities(&r);
}
