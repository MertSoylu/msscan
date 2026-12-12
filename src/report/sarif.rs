//! `--sarif`: SARIF 2.1.0 for GitHub code scanning.
//!
//! Only confirmed findings are included (vulnerabilities as error/warning,
//! hardening notes as `note`). Unverified candidates stay out of code
//! scanning so the alerts tab never shows a false alarm.

use super::ScanReport;
use crate::finding::{Category, Confidence, Finding, Severity};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn level(f: &Finding) -> &'static str {
    if f.category == Category::Hardening {
        return "note";
    }
    match f.severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

pub fn render(report: &ScanReport) -> String {
    let included: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.confidence == Confidence::Confirmed)
        .collect();

    let mut rules: BTreeMap<&str, Value> = BTreeMap::new();
    for f in &included {
        rules.entry(f.rule_id.as_str()).or_insert_with(|| {
            let mut tags = vec!["security".to_string()];
            tags.extend(f.cwe.iter().map(|c| format!("external/cwe/cwe-{c}")));
            json!({
                "id": f.rule_id,
                "name": f.rule_id.replace(['.', '-'], "_"),
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": if f.description.is_empty() { &f.title } else { &f.description } },
                "help": {
                    "text": f.remediation,
                    "markdown": f.remediation,
                },
                "helpUri": f.references.first().cloned().unwrap_or_else(|| "https://github.com/MertSoylu/msscan".into()),
                "properties": {
                    "tags": tags,
                    "precision": "very-high",
                    "problem.severity": level(f),
                    "security-severity": format!("{:.1}", f.severity.score()),
                }
            })
        });
    }
    let rule_index: BTreeMap<&str, usize> =
        rules.keys().enumerate().map(|(i, k)| (*k, i)).collect();

    let results: Vec<Value> = included
        .iter()
        .map(|f| {
            let mut text = f.evidence.summary.clone();
            if !f.curl.is_empty() {
                text.push_str("\n\nReproduce:\n");
                text.push_str(&f.curl);
            }
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[f.rule_id.as_str()],
                "level": level(f),
                "message": { "text": format!("{}: {}", f.title, text) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.location.url },
                        "region": { "startLine": 1 }
                    }
                }],
                "partialFingerprints": { "msscanFindingId/v1": f.id },
                "properties": {
                    "confidence": f.confidence,
                    "severity": f.severity,
                    "method": f.location.method,
                    "parameter": f.location.parameter,
                    "evidence": f.evidence.observations,
                    "curl": f.curl,
                }
            })
        })
        .collect();

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "msscan",
                    "version": report.version,
                    "semanticVersion": report.version,
                    "informationUri": "https://github.com/MertSoylu/msscan",
                    "rules": rules.into_values().collect::<Vec<_>>(),
                }
            },
            "automationDetails": { "id": format!("msscan/{}", report.target) },
            "invocations": [{
                "executionSuccessful": true,
                "startTimeUtc": report.started_at,
                "endTimeUtc": report.finished_at,
            }],
            "properties": {
                "target": report.target,
                "requests": report.requests,
            },
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&doc).expect("sarif serializes")
}

#[cfg(test)]
mod tests {
    #[test]
    fn sarif_shape() {
        let r = super::super::fixtures::report();
        let v: serde_json::Value = serde_json::from_str(&super::render(&r)).unwrap();
        assert_eq!(v["version"], "2.1.0");
        let run = &v["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "msscan");
        // The unverified finding is excluded.
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["level"], "note");
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        for res in results {
            let idx = res["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(rules[idx]["id"], res["ruleId"]);
            assert!(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].is_string());
        }
        let xss = rules.iter().find(|r| r["id"] == "xss.reflected").unwrap();
        assert_eq!(xss["properties"]["security-severity"], "8.1");
        assert!(
            xss["properties"]["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "external/cwe/cwe-79")
        );
    }
}
