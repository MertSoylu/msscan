//! Orchestration: crawl, then run every enabled check concurrently.

use crate::checks::{self, ScanContext};
use crate::config::ScanConfig;
use crate::crawl::Crawler;
use crate::events::{EventSink, Phase, Progress, ScanEvent};
use crate::finding::{Category, Confidence, Finding};
use crate::http::{HttpClient, Stats};
use crate::report::ScanReport;
use futures::future::join_all;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

pub struct Scanner {
    config: Arc<ScanConfig>,
    client: HttpClient,
    progress: Arc<Progress>,
}

impl Scanner {
    pub fn new(config: ScanConfig) -> anyhow::Result<Self> {
        let client = HttpClient::new(config.scope.clone(), &config.client)?;
        Ok(Scanner {
            config: Arc::new(config),
            client,
            progress: Arc::new(Progress::default()),
        })
    }

    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.client.stats()
    }

    pub fn progress(&self) -> Arc<Progress> {
        self.progress.clone()
    }

    /// One GET of the target before anything else, following in-scope
    /// redirects. A target that cannot be reached, or that sends every
    /// visitor outside the scope, would otherwise produce an empty scan
    /// that looks like a clean bill of health.
    async fn preflight(&self) -> anyhow::Result<()> {
        let mut url = self.config.target.clone();
        for _ in 0..=5 {
            let resp = self
                .client
                .send(&crate::http::Request::get(url.clone()))
                .await
                .map_err(|e| {
                    let e = e.to_string();
                    anyhow::anyhow!(
                        "target {url} is not reachable: {e}{}",
                        reachability_hint(&url, &e)
                    )
                })?;
            if !resp.is_redirect() {
                return Ok(());
            }
            let Some(next) = resp.location() else {
                return Ok(());
            };
            if !self.client.in_scope(&next) {
                let host = next.host_str().unwrap_or_default();
                anyhow::bail!(
                    "target {url} redirects to {next}, which is outside the scope; \
                     scan {next} directly or add `--scope {host}`"
                );
            }
            if next == url {
                return Ok(());
            }
            url = next;
        }
        Ok(())
    }

    pub async fn run(self, events: EventSink) -> anyhow::Result<ScanReport> {
        let started = time::OffsetDateTime::now_utc();
        let clock = Instant::now();
        let checks: Vec<Box<dyn checks::Check>> = checks::registry()
            .into_iter()
            .filter(|c| self.config.check_enabled(c.id()))
            .collect();

        events.send(ScanEvent::Phase(Phase::Crawling));
        self.preflight().await?;
        events.info(format!("crawling {}", self.config.target));
        let site = Crawler::new(&self.client, &self.config, &self.progress, &events)
            .run()
            .await;
        let pages_crawled = site.pages.len();
        let scripts = site.all_scripts().count();

        events.send(ScanEvent::Phase(Phase::Checking));
        let ctx = ScanContext::new(
            self.config.clone(),
            self.client.clone(),
            Arc::new(site),
            events.clone(),
            self.progress.clone(),
        );
        let injection_points = ctx.injection_points().len();
        events.info(format!(
            "running {} checks on {injection_points} injection points",
            checks.len()
        ));
        let mut warnings = Vec::new();
        let results = join_all(checks.iter().map(|c| {
            let ctx = &ctx;
            let events = events.clone();
            async move {
                events.send(ScanEvent::CheckStarted(c.id()));
                let r = c.run(ctx).await;
                events.send(ScanEvent::CheckFinished(c.id()));
                (c.id(), r)
            }
        }))
        .await;
        for (id, r) in results {
            if let Err(e) = r {
                let msg = format!("check {id} failed: {e:#}");
                events.warn(msg.clone());
                warnings.push(msg);
            }
        }
        let extra = ctx.finish().await;
        let mut findings = ctx.take_findings();
        sort_findings(&mut findings);
        events.send(ScanEvent::Phase(Phase::Done));

        let stats = self.client.stats();
        Ok(ScanReport {
            tool: "msscan".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            target: self.config.target.to_string(),
            scope: self.config.scope.describe(),
            started_at: rfc3339(started),
            finished_at: rfc3339(time::OffsetDateTime::now_utc()),
            duration_secs: (clock.elapsed().as_secs_f64() * 10.0).round() / 10.0,
            requests: stats.requests.load(Ordering::Relaxed),
            external_requests: stats.external_requests.load(Ordering::Relaxed),
            pages_crawled,
            scripts_analyzed: scripts,
            injection_points,
            checks: checks.iter().map(|c| c.id().to_string()).collect(),
            browser_verification: extra.browser_used,
            findings,
            warnings,
        })
    }
}

fn rfc3339(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Proven vulnerabilities first (by severity), then unverified, then
/// hardening notes.
pub fn sort_findings(f: &mut [Finding]) {
    f.sort_by(|a, b| {
        let rank = |x: &Finding| match (x.category, x.confidence) {
            (Category::Vulnerability, Confidence::Confirmed) => 0,
            (Category::Vulnerability, Confidence::Unverified) => 1,
            (Category::Hardening, _) => 2,
        };
        rank(a)
            .cmp(&rank(b))
            .then(b.severity.cmp(&a.severity))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.location.url.cmp(&b.location.url))
    });
}

/// A short, actionable hint for common reasons a target cannot be reached.
fn reachability_hint(url: &url::Url, err: &str) -> String {
    let e = err.to_ascii_lowercase();
    let not_tls = [
        "corrupt message",
        "wrong version number",
        "invalidcontenttype",
        "http request to https",
    ];
    if url.scheme() == "https" && not_tls.iter().any(|p| e.contains(p)) {
        let mut plain = url.clone();
        let _ = plain.set_scheme("http");
        return format!(" (the server does not seem to speak TLS; try {plain})");
    }
    if e.contains("certificate") || e.contains("unknownissuer") {
        return " (its TLS certificate is not trusted; for a self-signed test server use -k/--insecure)"
            .into();
    }
    String::new()
}

#[cfg(test)]
mod preflight_tests {
    use super::reachability_hint;

    #[test]
    fn reachability_hints() {
        let https = url::Url::parse("https://127.0.0.1:8099/").unwrap();
        let h = reachability_hint(
            &https,
            "client error (Connect): received corrupt message of type InvalidContentType",
        );
        assert!(h.contains("try http://127.0.0.1:8099/"), "{h}");
        let h = reachability_hint(&https, "invalid peer certificate: UnknownIssuer");
        assert!(h.contains("--insecure"));
        assert_eq!(reachability_hint(&https, "Connection refused"), "");
        let http = url::Url::parse("http://127.0.0.1:8099/").unwrap();
        assert_eq!(reachability_hint(&http, "corrupt message"), "");
    }
}
