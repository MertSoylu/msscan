//! Checks. Every check implements [`Check`]; add new ones to [`registry`].
//!
//! The contract: a check reports a [`Confidence::Confirmed`] finding only
//! after it has harmlessly triggered the issue and observed the effect.
//! Anything weaker is reported as [`Confidence::Unverified`], which output
//! formats list separately and never count as proven.
//!
//! [`Confidence::Confirmed`]: crate::finding::Confidence::Confirmed
//! [`Confidence::Unverified`]: crate::finding::Confidence::Unverified

pub mod exposed;
pub mod firebase;
pub mod headers;
pub mod redirect;
pub mod secrets;
pub mod sqli;
pub mod supabase;
pub mod xss;

use crate::browser::BrowserSlot;
use crate::config::ScanConfig;
use crate::events::{EventSink, Progress, ScanEvent};
use crate::finding::{Confidence, Finding};
use crate::http::HttpClient;
use crate::sitemap::{InjectionPoint, SiteMap};
use async_trait::async_trait;
use std::sync::{Arc, Mutex};

/// Upper bound on injection points tested per scan.
pub const MAX_INJECTION_POINTS: usize = 400;

#[async_trait]
pub trait Check: Send + Sync {
    /// Short id used on the command line (`--checks xss,sqli`).
    fn id(&self) -> &'static str;
    /// Human-readable name.
    fn name(&self) -> &'static str;
    /// One-line description for `--list-checks`.
    fn description(&self) -> &'static str;
    /// Run against the crawled site. Report findings with [`ScanContext::report`].
    async fn run(&self, ctx: &ScanContext) -> anyhow::Result<()>;
}

/// Every built-in check, in the order they are listed.
pub fn registry() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(xss::ReflectedXss),
        Box::new(sqli::SqlInjection),
        Box::new(redirect::OpenRedirect),
        Box::new(supabase::Supabase),
        Box::new(firebase::Firebase),
        Box::new(secrets::LeakedSecrets),
        Box::new(exposed::ExposedFiles),
        Box::new(headers::SecurityHeaders),
    ]
}

/// Everything a check needs: config, the scoped HTTP client, the crawl
/// result and a place to report findings.
pub struct ScanContext {
    pub config: Arc<ScanConfig>,
    pub client: HttpClient,
    pub site: Arc<SiteMap>,
    pub events: EventSink,
    pub progress: Arc<Progress>,
    /// Headless Chrome, launched on first use.
    pub browser: BrowserSlot,
    injection_points: Vec<InjectionPoint>,
    findings: Mutex<Vec<Finding>>,
}

impl ScanContext {
    pub fn new(
        config: Arc<ScanConfig>,
        client: HttpClient,
        site: Arc<SiteMap>,
        events: EventSink,
        progress: Arc<Progress>,
    ) -> Self {
        let injection_points = site.injection_points(config.post_forms, MAX_INJECTION_POINTS);
        let browser = BrowserSlot::new(
            config.browser.clone(),
            client.clone(),
            config.client.proxy.clone(),
            config.client.insecure,
        );
        ScanContext {
            browser,
            config,
            client,
            site,
            events,
            progress,
            injection_points,
            findings: Mutex::new(Vec::new()),
        }
    }

    pub fn injection_points(&self) -> &[InjectionPoint] {
        &self.injection_points
    }

    /// Every piece of client-side text: bundles, inline scripts, source-map
    /// sources and HTML pages.
    pub fn sources(&self) -> Vec<Source<'_>> {
        let mut out: Vec<Source<'_>> = Vec::new();
        for s in &self.site.scripts {
            out.push(Source {
                url: &s.url,
                kind: if s.inline {
                    "inline script"
                } else {
                    "JavaScript bundle"
                },
                content: &s.content,
            });
        }
        for s in &self.site.source_maps {
            out.push(Source {
                url: &s.url,
                kind: "source map",
                content: &s.content,
            });
        }
        for p in &self.site.pages {
            if p.content_type.is_empty() || p.content_type.contains("html") {
                out.push(Source {
                    url: &p.url,
                    kind: "HTML page",
                    content: &p.body,
                });
            }
        }
        out
    }

    /// Report a finding. Duplicates (same id) are dropped, and an
    /// unverified finding is dropped when the same issue is already confirmed.
    pub fn report(&self, finding: Finding) {
        let mut all = self.findings.lock().expect("findings lock");
        let same_issue = |f: &Finding| {
            f.rule_id == finding.rule_id
                && f.location.method == finding.location.method
                && strip_query(&f.location.url) == strip_query(&finding.location.url)
                && f.location.parameter == finding.location.parameter
        };
        if all.iter().any(|f| f.id == finding.id) {
            return;
        }
        if finding.confidence == Confidence::Unverified
            && all
                .iter()
                .any(|f| same_issue(f) && f.confidence == Confidence::Confirmed)
        {
            return;
        }
        if finding.confidence == Confidence::Confirmed {
            all.retain(|f| !(same_issue(f) && f.confidence == Confidence::Unverified));
        }
        self.events
            .send(ScanEvent::Finding(Box::new(finding.clone())));
        all.push(finding);
    }

    /// Release shared resources (the headless browser) once all checks ran.
    pub async fn finish(&self) -> FinishInfo {
        let browser_used = self.browser.launched();
        self.browser.shutdown().await;
        FinishInfo { browser_used }
    }

    pub fn take_findings(&self) -> Vec<Finding> {
        std::mem::take(&mut *self.findings.lock().expect("findings lock"))
    }
}

/// A piece of client-side text a check can search.
#[derive(Debug, Clone, Copy)]
pub struct Source<'a> {
    pub url: &'a url::Url,
    pub kind: &'static str,
    pub content: &'a str,
}

/// What [`ScanContext::finish`] learned about the run.
pub struct FinishInfo {
    /// Whether headless Chrome was started to verify findings.
    pub browser_used: bool,
}

fn strip_query(u: &str) -> &str {
    u.split(['?', '#']).next().unwrap_or(u)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Location;
    use crate::scope::Scope;

    fn ctx() -> ScanContext {
        let target = url::Url::parse("http://a.test/").unwrap();
        let config = ScanConfig::new(target.clone());
        let client = HttpClient::new(
            Scope::for_target(&target),
            &crate::http::ClientOptions::default(),
        )
        .unwrap();
        ScanContext::new(
            Arc::new(config),
            client,
            Arc::new(SiteMap::default()),
            EventSink::none(),
            Arc::new(Progress::default()),
        )
    }

    fn f(conf: Confidence, url: &str) -> Finding {
        Finding::builder(
            "xss.reflected",
            "t",
            Location {
                url: url.into(),
                method: "GET".into(),
                parameter: Some("q".into()),
            },
        )
        .confidence(conf)
        .build()
    }

    #[test]
    fn confirmed_supersedes_unverified() {
        let c = ctx();
        c.report(f(Confidence::Unverified, "http://a.test/s?q=1"));
        c.report(f(Confidence::Confirmed, "http://a.test/s?q=2"));
        c.report(f(Confidence::Unverified, "http://a.test/s?q=3"));
        c.report(f(Confidence::Confirmed, "http://a.test/s?q=4"));
        let all = c.take_findings();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].confidence, Confidence::Confirmed);
    }

    #[test]
    fn registry_ids_are_unique() {
        let ids: Vec<_> = registry().iter().map(|c| c.id()).collect();
        let mut dedup = ids.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(ids.len(), dedup.len());
    }
}
