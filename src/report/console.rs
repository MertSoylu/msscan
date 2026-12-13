//! Plain terminal output, used when there is no TTY (CI) or with `--no-tui`.

use super::ScanReport;
use crate::finding::{Finding, Severity};
use crossterm::style::{Color, Stylize};
use std::fmt::Write;

pub fn severity_color(s: Severity) -> Color {
    match s {
        Severity::Critical => Color::Magenta,
        Severity::High => Color::Red,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Blue,
        Severity::Info => Color::Grey,
    }
}

fn paint(s: &str, color: Color, enabled: bool, bold: bool) -> String {
    if !enabled {
        return s.to_string();
    }
    let styled = s.with(color);
    if bold {
        styled.bold().to_string()
    } else {
        styled.to_string()
    }
}

/// One line describing a finding, e.g. for live output.
pub fn finding_line(f: &Finding, color: bool) -> String {
    let sev = format!("{:<8}", f.severity.as_str().to_uppercase());
    let param = f
        .location
        .parameter
        .as_ref()
        .map(|p| format!(" [{p}]"))
        .unwrap_or_default();
    format!(
        "{} {} — {} {}{}",
        paint(&sev, severity_color(f.severity), color, true),
        f.title,
        f.location.method,
        f.location.url,
        param
    )
}

fn block(out: &mut String, f: &Finding, color: bool) {
    let _ = writeln!(out, "  {}", finding_line(f, color));
    let _ = writeln!(out, "    id: {}  confidence: {}", f.id, f.confidence);
    let _ = writeln!(out, "    evidence: {}", f.evidence.summary);
    for o in f.evidence.observations.iter().take(6) {
        let _ = writeln!(out, "      · {o}");
    }
    // Multi-command reproductions stay aligned under the first command.
    for (i, cmd) in f.curl.lines().enumerate() {
        let label = if i == 0 { "reproduce: " } else { "           " };
        let _ = writeln!(out, "    {label}{}", paint(cmd, Color::Cyan, color, false));
    }
    let _ = writeln!(out);
}

pub fn render(r: &ScanReport, color: bool) -> String {
    let mut out = String::new();
    let proven: Vec<&Finding> = r.proven().collect();
    let unverified: Vec<&Finding> = r.unverified().collect();
    let hardening: Vec<&Finding> = r.hardening().collect();

    let _ = writeln!(out);
    let title = format!("msscan {} — {}", r.version, r.target);
    let _ = writeln!(out, "{}", paint(&title, Color::White, color, true));
    let _ = writeln!(
        out,
        "{} pages · {} scripts · {} injection points · {} requests · {:.1}s · browser verification: {}",
        r.pages_crawled,
        r.scripts_analyzed,
        r.injection_points,
        r.requests,
        r.duration_secs,
        if r.browser_verification { "on" } else { "off" }
    );
    let _ = writeln!(out);

    let header = format!("PROVEN VULNERABILITIES ({})", proven.len());
    let _ = writeln!(out, "{}", paint(&header, Color::Red, color, true));
    if proven.is_empty() {
        let _ = writeln!(out, "  none — no vulnerability could be proven\n");
    }
    for f in &proven {
        block(&mut out, f, color);
    }
    if !unverified.is_empty() {
        let header = format!(
            "UNVERIFIED CANDIDATES ({}) — not counted, review manually",
            unverified.len()
        );
        let _ = writeln!(out, "{}", paint(&header, Color::Yellow, color, true));
        for f in &unverified {
            block(&mut out, f, color);
        }
    }
    if !hardening.is_empty() {
        let header = format!("INFORMATIONAL ({})", hardening.len());
        let _ = writeln!(out, "{}", paint(&header, Color::Blue, color, true));
        for f in &hardening {
            let _ = writeln!(out, "  {}", finding_line(f, color));
        }
        let _ = writeln!(out);
    }
    for w in &r.warnings {
        let _ = writeln!(out, "warning: {w}");
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn plain_render_has_sections_without_ansi() {
        let r = super::super::fixtures::report();
        let s = super::render(&r, false);
        assert!(s.contains("PROVEN VULNERABILITIES (1)"));
        assert!(s.contains("UNVERIFIED CANDIDATES (1)"));
        assert!(s.contains("INFORMATIONAL (1)"));
        assert!(!s.contains('\u{1b}'));
        assert!(super::render(&r, true).contains('\u{1b}'));
    }
}

#[cfg(test)]
mod reproduce_tests {
    use super::render;

    #[test]
    fn multi_line_reproduce_commands_are_aligned() {
        let mut r = crate::report::fixtures::report();
        r.findings[0].curl = "curl -sS 'https://a.test/1'\ncurl -sS 'https://a.test/2'".into();
        let out = render(&r, false);
        assert!(
            out.contains(
                "    reproduce: curl -sS 'https://a.test/1'\n               curl -sS 'https://a.test/2'\n"
            ),
            "{out}"
        );
    }
}
