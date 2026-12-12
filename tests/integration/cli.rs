//! End-to-end tests of the binary.
use assert_cmd::Command;

fn msscan() -> Command {
    Command::cargo_bin("msscan").unwrap()
}

/// The binary, with every third-party call pointed at the lab's mocks: tests
/// never talk to real providers.
fn msscan_at(lab: &str) -> Command {
    let mut c = msscan();
    c.args(["--provider-base", lab]);
    c
}

#[tokio::test(flavor = "multi_thread")]
async fn json_output_and_exit_code() {
    let lab = msscan_lab::spawn_vulnerable().await;
    let url = lab.url();
    let out = tokio::task::spawn_blocking(move || {
        msscan_at(&url)
            .args([
                &url,
                "--rate",
                "0",
                "--no-browser",
                "--checks",
                "redirect,exposed-files",
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout is JSON");
    assert!(v["findings"].as_array().unwrap().len() >= 3);
    assert!(String::from_utf8_lossy(&out.stderr).contains("PROVEN VULNERABILITIES"));
}

#[tokio::test(flavor = "multi_thread")]
async fn safe_target_exits_zero_and_writes_reports() {
    let lab = msscan_lab::spawn_safe().await;
    let url = lab.url();
    let dir = tempfile::tempdir().unwrap();
    let md = dir.path().join("report.md");
    let sarif = dir.path().join("out.sarif");
    let (md2, sarif2) = (md.clone(), sarif.clone());
    let out = tokio::task::spawn_blocking(move || {
        msscan_at(&url)
            .args([&url, "--rate", "0", "--no-browser", "--no-tui"])
            .arg("--report")
            .arg(&md2)
            .arg("--sarif")
            .arg(&sarif2)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let md = std::fs::read_to_string(md).unwrap();
    assert!(md.contains("No vulnerability could be proven."));
    let s: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(sarif).unwrap()).unwrap();
    assert_eq!(s["runs"][0]["results"].as_array().unwrap().len(), 0);
}

#[test]
fn list_checks_and_bad_args() {
    let out = msscan().arg("--list-checks").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("redirect"));
    let out = msscan()
        .args(["a.test", "--checks", "bogus"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
