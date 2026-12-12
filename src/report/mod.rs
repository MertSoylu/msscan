//! The scan report and its output formats.

pub mod console;
pub mod json;
pub mod markdown;
pub mod sarif;

use crate::finding::{Category, Confidence, Finding, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub scope: Vec<String>,
    pub started_at: String,
    pub finished_at: String,
    pub duration_secs: f64,
    pub requests: u64,
    pub external_requests: u64,
    pub pages_crawled: usize,
    pub scripts_analyzed: usize,
    pub injection_points: usize,
    pub checks: Vec<String>,
    /// True when headless Chrome was available to verify XSS.
    pub browser_verification: bool,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl ScanReport {
    /// Proven vulnerabilities.
    pub fn proven(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| {
            f.category == Category::Vulnerability && f.confidence == Confidence::Confirmed
        })
    }

    /// Candidates msscan could not verify.
    pub fn unverified(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| {
            f.category == Category::Vulnerability && f.confidence == Confidence::Unverified
        })
    }

    /// Informational hardening notes.
    pub fn hardening(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| f.category == Category::Hardening)
    }

    /// Count of proven findings at or above `min`.
    pub fn proven_at_least(&self, min: Severity) -> usize {
        self.proven().filter(|f| f.severity >= min).count()
    }

    pub fn severity_counts(&self) -> [(Severity, usize); 5] {
        let mut out = [
            (Severity::Critical, 0),
            (Severity::High, 0),
            (Severity::Medium, 0),
            (Severity::Low, 0),
            (Severity::Info, 0),
        ];
        for f in self.proven() {
            for (s, n) in out.iter_mut() {
                if *s == f.severity {
                    *n += 1;
                }
            }
        }
        out
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use crate::finding::Location;

    pub fn report() -> ScanReport {
        let loc = |u: &str, p: Option<&str>| Location {
            url: u.into(),
            method: "GET".into(),
            parameter: p.map(Into::into),
        };
        ScanReport {
            tool: "msscan".into(),
            version: "2.0.0".into(),
            target: "https://a.test/".into(),
            scope: vec!["a.test".into()],
            started_at: "2026-01-01T00:00:00Z".into(),
            finished_at: "2026-01-01T00:00:10Z".into(),
            duration_secs: 10.0,
            requests: 120,
            external_requests: 0,
            pages_crawled: 7,
            scripts_analyzed: 2,
            injection_points: 5,
            checks: vec!["xss".into(), "headers".into()],
            browser_verification: true,
            findings: vec![
                Finding::builder(
                    "xss.reflected",
                    "Reflected XSS in `q`",
                    loc("https://a.test/s?q=x", Some("q")),
                )
                .severity(Severity::High)
                .summary("payload executed")
                .observe("alert(123) fired in headless Chrome")
                .curl("curl -sS -i -g 'https://a.test/s?q=%3Csvg%3E'")
                .cwe(79)
                .remediation("Encode output.")
                .build(),
                Finding::builder(
                    "sqli.injection",
                    "Possible SQLi in `id`",
                    loc("https://a.test/p?id=1", Some("id")),
                )
                .severity(Severity::High)
                .confidence(Confidence::Unverified)
                .summary("only one technique matched")
                .curl("curl -sS -i -g 'https://a.test/p?id=1%27'")
                .cwe(89)
                .build(),
                Finding::builder(
                    "headers.csp-missing",
                    "CSP missing",
                    loc("https://a.test/", None),
                )
                .severity(Severity::Low)
                .hardening()
                .summary("no CSP")
                .curl("curl -sS -o /dev/null -D - https://a.test/")
                .build(),
            ],
            warnings: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sections() {
        let r = super::fixtures::report();
        assert_eq!(r.proven().count(), 1);
        assert_eq!(r.unverified().count(), 1);
        assert_eq!(r.hardening().count(), 1);
        assert_eq!(r.proven_at_least(crate::finding::Severity::Critical), 0);
        assert_eq!(r.proven_at_least(crate::finding::Severity::Low), 1);
    }
}
