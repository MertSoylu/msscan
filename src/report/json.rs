//! `--json`: the full report as JSON.

use super::ScanReport;

pub fn render(report: &ScanReport) -> String {
    serde_json::to_string_pretty(report).expect("report serializes")
}

#[cfg(test)]
mod tests {
    #[test]
    fn roundtrip() {
        let r = super::super::fixtures::report();
        let s = super::render(&r);
        let back: super::ScanReport = serde_json::from_str(&s).unwrap();
        assert_eq!(back.findings.len(), 3);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["findings"][0]["confidence"], "confirmed");
        assert_eq!(v["findings"][0]["severity"], "high");
        assert_eq!(v["findings"][2]["category"], "hardening");
    }
}
