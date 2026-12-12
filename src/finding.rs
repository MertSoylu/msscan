//! The finding model shared by every check and every output format.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// How bad a finding is if exploited.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// CVSS-like score used by GitHub code scanning (`security-severity`).
    pub fn score(self) -> f32 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 3.1,
            Severity::Medium => 5.4,
            Severity::High => 8.1,
            Severity::Critical => 9.6,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How sure msscan is that the finding is real.
///
/// `Confirmed` means the issue was harmlessly triggered and independently
/// observed (a payload executed in a real browser, two SQL injection
/// techniques agreed, a leaked key was accepted by its provider...).
/// `Unverified` findings are listed separately and never count as proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Confirmed,
    Unverified,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Confidence::Confirmed => "confirmed",
            Confidence::Unverified => "unverified",
        })
    }
}

/// Whether a finding is an exploitable vulnerability or a hardening note
/// (missing security headers and similar), which is informational only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Vulnerability,
    Hardening,
}

/// Where the issue lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub url: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
}

/// What was observed. `summary` is one sentence; `observations` are the
/// individual facts that make up the proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Evidence {
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_excerpt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identifier of this finding instance, e.g. `MSS-XSS-1a2b3c4d`.
    pub id: String,
    /// Identifier of the rule that produced it, e.g. `xss.reflected`.
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub location: Location,
    pub description: String,
    pub evidence: Evidence,
    /// Copy-paste command that reproduces the observation.
    pub curl: String,
    /// CWE identifiers.
    pub cwe: Vec<u32>,
    pub references: Vec<String>,
    pub remediation: String,
}

impl Finding {
    /// Start building a finding for `rule_id` at `location`.
    pub fn builder(rule_id: &str, title: impl Into<String>, location: Location) -> FindingBuilder {
        FindingBuilder {
            rule_id: rule_id.to_string(),
            title: title.into(),
            location,
            severity: Severity::Medium,
            confidence: Confidence::Confirmed,
            category: Category::Vulnerability,
            description: String::new(),
            evidence: Evidence::default(),
            curl: String::new(),
            cwe: Vec::new(),
            references: Vec::new(),
            remediation: String::new(),
            fingerprint_extra: String::new(),
        }
    }

    pub fn is_proven(&self) -> bool {
        self.confidence == Confidence::Confirmed && self.category == Category::Vulnerability
    }
}

pub struct FindingBuilder {
    rule_id: String,
    title: String,
    location: Location,
    severity: Severity,
    confidence: Confidence,
    category: Category,
    description: String,
    evidence: Evidence,
    curl: String,
    cwe: Vec<u32>,
    references: Vec<String>,
    remediation: String,
    fingerprint_extra: String,
}

impl FindingBuilder {
    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }
    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }
    pub fn hardening(mut self) -> Self {
        self.category = Category::Hardening;
        self
    }
    pub fn description(mut self, d: impl Into<String>) -> Self {
        self.description = d.into();
        self
    }
    pub fn summary(mut self, s: impl Into<String>) -> Self {
        self.evidence.summary = s.into();
        self
    }
    pub fn observe(mut self, o: impl Into<String>) -> Self {
        self.evidence.observations.push(o.into());
        self
    }
    pub fn excerpt(mut self, e: impl Into<String>) -> Self {
        let e = e.into();
        if !e.is_empty() {
            self.evidence.response_excerpt = Some(e);
        }
        self
    }
    pub fn curl(mut self, c: impl Into<String>) -> Self {
        self.curl = c.into();
        self
    }
    pub fn cwe(mut self, id: u32) -> Self {
        self.cwe.push(id);
        self.references
            .push(format!("https://cwe.mitre.org/data/definitions/{id}.html"));
        self
    }
    pub fn reference(mut self, r: impl Into<String>) -> Self {
        self.references.push(r.into());
        self
    }
    pub fn remediation(mut self, r: impl Into<String>) -> Self {
        self.remediation = r.into();
        self
    }
    /// Extra data mixed into the instance id, for rules that can fire
    /// several times on the same URL and parameter (e.g. different tables).
    pub fn fingerprint(mut self, extra: impl Into<String>) -> Self {
        self.fingerprint_extra = extra.into();
        self
    }

    pub fn build(self) -> Finding {
        let id = instance_id(
            &self.rule_id,
            &self.location,
            &self.fingerprint_extra,
            self.confidence,
        );
        Finding {
            id,
            rule_id: self.rule_id,
            title: self.title,
            severity: self.severity,
            confidence: self.confidence,
            category: self.category,
            location: self.location,
            description: self.description,
            evidence: self.evidence,
            curl: self.curl,
            cwe: self.cwe,
            references: self.references,
            remediation: self.remediation,
        }
    }
}

fn instance_id(rule_id: &str, loc: &Location, extra: &str, confidence: Confidence) -> String {
    // The query string values are payload-dependent, so only the path and
    // parameter name identify the instance.
    let stable_url = match url::Url::parse(&loc.url) {
        Ok(mut u) => {
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => loc.url.clone(),
    };
    let mut h = Sha256::new();
    for part in [
        rule_id,
        &loc.method,
        &stable_url,
        loc.parameter.as_deref().unwrap_or(""),
        extra,
        &confidence.to_string(),
    ] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    let digest = hex::encode(h.finalize());
    let prefix = rule_id
        .split('.')
        .next()
        .unwrap_or(rule_id)
        .to_ascii_uppercase();
    format!("MSS-{prefix}-{}", &digest[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc(url: &str) -> Location {
        Location {
            url: url.into(),
            method: "GET".into(),
            parameter: Some("q".into()),
        }
    }

    #[test]
    fn id_is_stable_across_payload_values() {
        let a = Finding::builder("xss.reflected", "t", loc("https://a.test/s?q=1")).build();
        let b = Finding::builder("xss.reflected", "t", loc("https://a.test/s?q=<svg>")).build();
        assert_eq!(a.id, b.id);
        assert!(a.id.starts_with("MSS-XSS-"));
    }

    #[test]
    fn id_differs_per_rule_and_fingerprint() {
        let a = Finding::builder("xss.reflected", "t", loc("https://a.test/s")).build();
        let b = Finding::builder("sqli.injection", "t", loc("https://a.test/s")).build();
        let c = Finding::builder("xss.reflected", "t", loc("https://a.test/s"))
            .fingerprint("x")
            .build();
        assert_ne!(a.id, b.id);
        assert_ne!(a.id, c.id);
    }

    #[test]
    fn severity_orders() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
    }

    #[test]
    fn cwe_adds_reference() {
        let f = Finding::builder("x.y", "t", loc("https://a.test/"))
            .cwe(79)
            .build();
        assert_eq!(f.cwe, vec![79]);
        assert!(f.references[0].ends_with("/79.html"));
    }
}
