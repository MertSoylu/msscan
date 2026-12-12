//! `--report out.md`: a human-readable Markdown report.

use super::ScanReport;
use crate::finding::Finding;
use std::fmt::Write;

fn section(out: &mut String, f: &Finding) {
    let _ = writeln!(out, "### {} — {}\n", f.id, f.title);
    let _ = writeln!(out, "| | |\n|---|---|");
    let _ = writeln!(out, "| Severity | **{}** |", f.severity);
    let _ = writeln!(out, "| Confidence | {} |", f.confidence);
    let _ = writeln!(out, "| Rule | `{}` |", f.rule_id);
    let _ = writeln!(
        out,
        "| Location | `{} {}` |",
        f.location.method, f.location.url
    );
    if let Some(p) = &f.location.parameter {
        let _ = writeln!(out, "| Parameter | `{p}` |");
    }
    if !f.cwe.is_empty() {
        let cwes: Vec<String> = f
            .cwe
            .iter()
            .map(|c| format!("[CWE-{c}](https://cwe.mitre.org/data/definitions/{c}.html)"))
            .collect();
        let _ = writeln!(out, "| CWE | {} |", cwes.join(", "));
    }
    let _ = writeln!(out);
    if !f.description.is_empty() {
        let _ = writeln!(out, "{}\n", f.description);
    }
    let _ = writeln!(out, "**Evidence:** {}\n", f.evidence.summary);
    for o in &f.evidence.observations {
        let _ = writeln!(out, "- {}", o.replace('\n', " "));
    }
    if !f.evidence.observations.is_empty() {
        let _ = writeln!(out);
    }
    if let Some(e) = &f.evidence.response_excerpt {
        let _ = writeln!(out, "Response excerpt:\n\n```\n{e}\n```\n");
    }
    if !f.curl.is_empty() {
        let _ = writeln!(out, "**Reproduce:**\n\n```sh\n{}\n```\n", f.curl);
    }
    if !f.remediation.is_empty() {
        let _ = writeln!(out, "**Fix:** {}\n", f.remediation);
    }
    let extra: Vec<&String> = f
        .references
        .iter()
        .filter(|r| !r.contains("cwe.mitre.org"))
        .collect();
    if !extra.is_empty() {
        let _ = writeln!(out, "**References:**\n");
        for r in extra {
            let _ = writeln!(out, "- <{r}>");
        }
        let _ = writeln!(out);
    }
}

pub fn render(r: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# msscan report — {}\n", r.target);
    let _ = writeln!(
        out,
        "> Evidence-first scan: every finding in **Proven vulnerabilities** was harmlessly triggered and verified.\n"
    );
    let proven: Vec<&Finding> = r.proven().collect();
    let unverified: Vec<&Finding> = r.unverified().collect();
    let hardening: Vec<&Finding> = r.hardening().collect();

    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(
        out,
        "| Proven | Unverified | Informational | Requests | Pages | Duration |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|");
    let _ = writeln!(
        out,
        "| **{}** | {} | {} | {} | {} | {:.1}s |\n",
        proven.len(),
        unverified.len(),
        hardening.len(),
        r.requests,
        r.pages_crawled,
        r.duration_secs
    );
    if !proven.is_empty() {
        let counts: Vec<String> = r
            .severity_counts()
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(s, n)| format!("{n} {s}"))
            .collect();
        let _ = writeln!(out, "Proven by severity: {}\n", counts.join(", "));
    }

    let _ = writeln!(out, "## Proven vulnerabilities\n");
    if proven.is_empty() {
        let _ = writeln!(out, "No vulnerability could be proven.\n");
    }
    for f in proven {
        section(&mut out, f);
    }

    if !unverified.is_empty() {
        let _ = writeln!(out, "## Unverified candidates\n");
        let _ = writeln!(
            out,
            "These could not be proven (for example, headless Chrome was unavailable, or only one SQL injection technique matched). They are **not** counted as findings; review them manually.\n"
        );
        for f in unverified {
            section(&mut out, f);
        }
    }

    if !hardening.is_empty() {
        let _ = writeln!(out, "## Informational: hardening\n");
        let _ = writeln!(
            out,
            "| Severity | Issue | Evidence | URL |\n|---|---|---|---|"
        );
        for f in hardening {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                f.severity,
                f.title.replace('|', "\\|"),
                f.evidence.summary.replace('|', "\\|"),
                f.location.url
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Scan details\n");
    let _ = writeln!(out, "- Target: {}", r.target);
    let _ = writeln!(out, "- Scope: {}", r.scope.join(", "));
    let _ = writeln!(
        out,
        "- Started: {} — finished: {}",
        r.started_at, r.finished_at
    );
    let _ = writeln!(out, "- Checks: {}", r.checks.join(", "));
    let _ = writeln!(
        out,
        "- Pages crawled: {}, scripts analysed: {}, injection points: {}",
        r.pages_crawled, r.scripts_analyzed, r.injection_points
    );
    let _ = writeln!(
        out,
        "- Requests: {} ({} to third-party backends)",
        r.requests, r.external_requests
    );
    let _ = writeln!(
        out,
        "- Browser verification: {}",
        if r.browser_verification {
            "headless Chrome"
        } else {
            "unavailable"
        }
    );
    if !r.warnings.is_empty() {
        let _ = writeln!(out, "\n### Warnings\n");
        for w in &r.warnings {
            let _ = writeln!(out, "- {w}");
        }
    }
    let _ = writeln!(
        out,
        "\n---\nGenerated by msscan {}. Only scan systems you are authorized to test.",
        r.version
    );
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn markdown_sections() {
        let r = super::super::fixtures::report();
        let md = super::render(&r);
        assert!(md.contains("## Proven vulnerabilities"));
        assert!(md.contains("## Unverified candidates"));
        assert!(md.contains("## Informational: hardening"));
        assert!(md.contains("```sh\ncurl -sS -i -g 'https://a.test/s?q=%3Csvg%3E'\n```"));
        assert!(md.contains("[CWE-79]"));
        let proven = md.find("## Proven").unwrap();
        let unv = md.find("## Unverified").unwrap();
        assert!(md[proven..unv].contains("Reflected XSS"));
        assert!(!md[proven..unv].contains("Possible SQLi"));
    }
}
