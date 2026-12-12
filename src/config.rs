//! Scan configuration.

use crate::http::ClientOptions;
use crate::scope::Scope;
use std::path::PathBuf;
use url::Url;

/// Base URLs of the third-party services msscan talks to for read-only
/// verification. They are configurable so tests can point them at the
/// local lab instead of the real providers.
#[derive(Debug, Clone)]
pub struct Endpoints {
    pub firestore: String,
    pub github: String,
    pub gitlab: String,
    pub stripe: String,
    pub openai: String,
    pub anthropic: String,
    pub slack: String,
    pub sendgrid: String,
    pub huggingface: String,
    pub aws_sts: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Endpoints {
            firestore: "https://firestore.googleapis.com".into(),
            github: "https://api.github.com".into(),
            gitlab: "https://gitlab.com".into(),
            stripe: "https://api.stripe.com".into(),
            openai: "https://api.openai.com".into(),
            anthropic: "https://api.anthropic.com".into(),
            slack: "https://slack.com".into(),
            sendgrid: "https://api.sendgrid.com".into(),
            huggingface: "https://huggingface.co".into(),
            aws_sts: "https://sts.amazonaws.com".into(),
        }
    }
}

impl Endpoints {
    /// Point every provider at `base` (used by the test lab).
    pub fn all_at(base: &str) -> Self {
        let b = base.trim_end_matches('/');
        Endpoints {
            firestore: format!("{b}/firestore"),
            github: format!("{b}/mock/github"),
            gitlab: format!("{b}/mock/gitlab"),
            stripe: format!("{b}/mock/stripe"),
            openai: format!("{b}/mock/openai"),
            anthropic: format!("{b}/mock/anthropic"),
            slack: format!("{b}/mock/slack"),
            sendgrid: format!("{b}/mock/sendgrid"),
            huggingface: format!("{b}/mock/huggingface"),
            aws_sts: format!("{b}/mock/sts"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BrowserOptions {
    /// Use headless Chrome to confirm XSS. When Chrome cannot be found the
    /// scan continues and XSS candidates are reported as unverified.
    pub enabled: bool,
    pub chrome_path: Option<PathBuf>,
    pub no_sandbox: bool,
}

impl Default for BrowserOptions {
    fn default() -> Self {
        BrowserOptions {
            enabled: true,
            chrome_path: std::env::var_os("MSSCAN_CHROME").map(PathBuf::from),
            no_sandbox: std::env::var_os("MSSCAN_CHROME_NO_SANDBOX")
                .is_some_and(|v| !v.is_empty() && v != "0"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub target: Url,
    pub scope: Scope,
    pub max_depth: usize,
    pub max_pages: usize,
    pub respect_robots: bool,
    pub client: ClientOptions,
    /// Check ids to run (`None` = all).
    pub checks: Option<Vec<String>>,
    pub skip: Vec<String>,
    /// Submit POST forms with payloads.
    pub post_forms: bool,
    /// Enable time-based blind SQL injection (slow, off by default).
    pub time_based: bool,
    pub browser: BrowserOptions,
    /// Verify leaked keys against the provider's read-only identity endpoint.
    pub verify_keys: bool,
    /// Probe Supabase/Firebase backends found in the target's bundles.
    pub backend_probes: bool,
    pub endpoints: Endpoints,
}

impl ScanConfig {
    pub fn new(target: Url) -> Self {
        ScanConfig {
            scope: Scope::for_target(&target),
            target,
            max_depth: 3,
            max_pages: 200,
            respect_robots: false,
            client: ClientOptions::default(),
            checks: None,
            skip: Vec::new(),
            post_forms: true,
            time_based: false,
            browser: BrowserOptions::default(),
            verify_keys: true,
            backend_probes: true,
            endpoints: Endpoints::default(),
        }
    }

    pub fn check_enabled(&self, id: &str) -> bool {
        let selected = match &self.checks {
            Some(list) => list.iter().any(|c| c == id),
            None => true,
        };
        selected && !self.skip.iter().any(|c| c == id)
    }
}

/// Parse and normalise a target given on the command line. A missing
/// scheme defaults to `https://`.
pub fn parse_target(input: &str) -> Result<Url, String> {
    let input = input.trim();
    let with_scheme = if input.contains("://") {
        input.to_string()
    } else {
        format!("https://{input}")
    };
    let url = Url::parse(&with_scheme).map_err(|e| format!("invalid target {input:?}: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("target must be http(s), got {}", url.scheme()));
    }
    if url.host_str().is_none() {
        return Err(format!("target {input:?} has no host"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_parsing() {
        assert_eq!(
            parse_target("example.com").unwrap().as_str(),
            "https://example.com/"
        );
        assert_eq!(
            parse_target("http://127.0.0.1:8080/app").unwrap().as_str(),
            "http://127.0.0.1:8080/app"
        );
        assert!(parse_target("ftp://x.com").is_err());
        assert!(parse_target("http://").is_err());
    }

    #[test]
    fn check_selection() {
        let mut c = ScanConfig::new(parse_target("a.test").unwrap());
        assert!(c.check_enabled("xss"));
        c.checks = Some(vec!["xss".into(), "sqli".into()]);
        c.skip = vec!["sqli".into()];
        assert!(c.check_enabled("xss"));
        assert!(!c.check_enabled("sqli"));
        assert!(!c.check_enabled("headers"));
    }
}
