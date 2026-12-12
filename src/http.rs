//! Rate-limited, scope-enforcing HTTP client and the request model used to
//! generate copy-paste `curl` commands.

use crate::scope::Scope;
use crate::util::shell_quote;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};
use url::Url;

/// Headers whose values never appear verbatim in generated `curl` commands.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "x-api-key",
    "proxy-authorization",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    pub content_type: String,
    pub data: String,
}

/// An HTTP request as msscan sends it (and as `curl` will replay it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Option<Body>,
}

impl Request {
    pub fn get(url: Url) -> Self {
        Request {
            method: "GET".into(),
            url,
            headers: Vec::new(),
            body: None,
        }
    }

    pub fn post_form(url: Url, pairs: &[(String, String)]) -> Self {
        let data = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .finish();
        Request {
            method: "POST".into(),
            url,
            headers: Vec::new(),
            body: Some(Body {
                content_type: "application/x-www-form-urlencoded".into(),
                data,
            }),
        }
    }

    pub fn post_raw(url: Url, content_type: &str, data: impl Into<String>) -> Self {
        Request {
            method: "POST".into(),
            url,
            headers: Vec::new(),
            body: Some(Body {
                content_type: content_type.into(),
                data: data.into(),
            }),
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// A copy-paste `curl` command that replays this request. Values of
    /// sensitive headers are replaced by shell variables
    /// (`$MSSCAN_AUTHORIZATION`) so reports never leak credentials.
    pub fn to_curl(&self) -> String {
        let mut parts = vec!["curl -sS -i -g".to_string()];
        if (self.method != "GET" || self.body.is_some())
            && (self.method != "POST" || self.body.is_none())
        {
            parts.push(format!("-X {}", self.method));
        }
        parts.push(shell_quote(self.url.as_str()));
        for (k, v) in &self.headers {
            let lk = k.to_ascii_lowercase();
            if SENSITIVE_HEADERS.contains(&lk.as_str()) {
                let var = format!("MSSCAN_{}", lk.replace('-', "_").to_ascii_uppercase());
                parts.push(format!("-H \"{k}: ${var}\""));
            } else {
                parts.push(format!("-H {}", shell_quote(&format!("{k}: {v}"))));
            }
        }
        if let Some(b) = &self.body {
            parts.push(format!(
                "-H {}",
                shell_quote(&format!("Content-Type: {}", b.content_type))
            ));
            parts.push(format!("--data-raw {}", shell_quote(&b.data)));
        }
        parts.join(" ")
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: String,
    pub url: Url,
    pub elapsed: Duration,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn header_all<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
    }

    pub fn content_type(&self) -> String {
        self.header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase()
    }

    /// True for responses a browser would render as HTML.
    pub fn is_html(&self) -> bool {
        let ct = self.content_type();
        ct.is_empty() || ct.contains("text/html") || ct.contains("application/xhtml")
    }

    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status) && self.header("location").is_some()
    }

    /// The `Location` header resolved against the request URL.
    pub fn location(&self) -> Option<Url> {
        self.header("location").and_then(|l| self.url.join(l).ok())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("refusing out-of-scope request to {0}")]
    OutOfScope(String),
    #[error("{0}")]
    Transport(String),
}

/// Counters shown in the TUI and the final report.
#[derive(Debug, Default)]
pub struct Stats {
    pub requests: AtomicU64,
    pub external_requests: AtomicU64,
    pub errors: AtomicU64,
}

impl Stats {
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }
}

/// A simple async rate limiter that spaces requests evenly.
#[derive(Debug)]
pub struct RateLimiter {
    interval: Option<Duration>,
    next: Mutex<Instant>,
}

impl RateLimiter {
    /// `rate` is in requests per second; `0` disables limiting.
    pub fn new(rate: f64) -> Self {
        let interval = (rate > 0.0).then(|| Duration::from_secs_f64(1.0 / rate));
        RateLimiter {
            interval,
            next: Mutex::new(Instant::now()),
        }
    }

    pub async fn acquire(&self) {
        let Some(interval) = self.interval else {
            return;
        };
        let slot = {
            let mut next = self.next.lock().await;
            let now = Instant::now();
            let slot = (*next).max(now);
            *next = slot + interval;
            slot
        };
        tokio::time::sleep_until(slot.into()).await;
    }
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub rate: f64,
    pub concurrency: usize,
    pub timeout: Duration,
    pub user_agent: String,
    pub headers: Vec<(String, String)>,
    pub proxy: Option<String>,
    pub insecure: bool,
    pub max_body_bytes: usize,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            rate: 10.0,
            concurrency: 8,
            timeout: Duration::from_secs(10),
            user_agent: default_user_agent(),
            headers: Vec::new(),
            proxy: None,
            insecure: false,
            max_body_bytes: 8 * 1024 * 1024,
        }
    }
}

pub fn default_user_agent() -> String {
    format!(
        "msscan/{} (+https://github.com/MertSoylu/msscan)",
        env!("CARGO_PKG_VERSION")
    )
}

/// The only way checks talk to the network.
#[derive(Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
    scope: Arc<Scope>,
    limiter: Arc<RateLimiter>,
    semaphore: Arc<Semaphore>,
    stats: Arc<Stats>,
    headers: Vec<(String, String)>,
    max_body: usize,
    user_agent: String,
}

impl HttpClient {
    pub fn new(scope: Scope, opts: &ClientOptions) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(opts.timeout)
            .connect_timeout(opts.timeout.min(Duration::from_secs(10)))
            .user_agent(opts.user_agent.clone())
            .danger_accept_invalid_certs(opts.insecure)
            .pool_max_idle_per_host(opts.concurrency.max(1));
        if let Some(p) = &opts.proxy {
            builder = builder.proxy(reqwest::Proxy::all(p)?);
        }
        Ok(HttpClient {
            inner: builder.build()?,
            scope: Arc::new(scope),
            limiter: Arc::new(RateLimiter::new(opts.rate)),
            semaphore: Arc::new(Semaphore::new(opts.concurrency.max(1))),
            stats: Arc::new(Stats::default()),
            headers: opts.headers.clone(),
            max_body: opts.max_body_bytes,
            user_agent: opts.user_agent.clone(),
        })
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    pub fn in_scope(&self, url: &Url) -> bool {
        self.scope.allows(url)
    }

    /// Wait for a rate-limit slot without sending anything (used by the
    /// headless browser so it shares the request budget).
    pub async fn throttle(&self) {
        self.limiter.acquire().await;
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// The `curl` command that replays an in-scope request, including the
    /// user's global headers (`-H`), with sensitive values redacted.
    pub fn curl(&self, req: &Request) -> String {
        let mut req = req.clone();
        for (k, v) in &self.headers {
            if !req.headers.iter().any(|(rk, _)| rk.eq_ignore_ascii_case(k)) {
                req.headers.push((k.clone(), v.clone()));
            }
        }
        req.to_curl()
    }

    /// Send an in-scope request. Out-of-scope URLs are refused.
    pub async fn send(&self, req: &Request) -> Result<Response, HttpError> {
        if !self.scope.allows(&req.url) {
            return Err(HttpError::OutOfScope(req.url.to_string()));
        }
        self.execute(req, false).await
    }

    /// Send a read-only request to a third-party backend that belongs to the
    /// target (its Supabase/Firebase project, or a key provider's identity
    /// endpoint). Only the vibe-code checks use this, and only for GETs and
    /// documented identity calls.
    pub async fn send_external(&self, req: &Request) -> Result<Response, HttpError> {
        self.execute(req, true).await
    }

    async fn execute(&self, req: &Request, external: bool) -> Result<Response, HttpError> {
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        self.limiter.acquire().await;
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        if external && !self.scope.allows(&req.url) {
            self.stats.external_requests.fetch_add(1, Ordering::Relaxed);
        }
        let result = self.execute_inner(req, external).await;
        if result.is_err() {
            self.stats.errors.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    async fn execute_inner(&self, req: &Request, external: bool) -> Result<Response, HttpError> {
        let method = reqwest::Method::from_bytes(req.method.as_bytes())
            .map_err(|e| HttpError::Transport(e.to_string()))?;
        let mut headers = HeaderMap::new();
        let global: &[(String, String)] = if external { &[] } else { &self.headers };
        for (k, v) in req.headers.iter().chain(global.iter()) {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| HttpError::Transport(format!("bad header {k}: {e}")))?;
            if headers.contains_key(&name) {
                continue;
            }
            let value = HeaderValue::from_str(v)
                .map_err(|e| HttpError::Transport(format!("bad header value for {k}: {e}")))?;
            headers.insert(name, value);
        }
        let mut builder = self.inner.request(method, req.url.clone()).headers(headers);
        if let Some(b) = &req.body {
            builder = builder
                .header("content-type", b.content_type.clone())
                .body(b.data.clone());
        }
        let start = Instant::now();
        let mut resp = builder
            .send()
            .await
            .map_err(|e| HttpError::Transport(describe_error(&e)))?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let url = resp.url().clone();
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let room = self.max_body.saturating_sub(buf.len());
                    buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
                    if buf.len() >= self.max_body {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => return Err(HttpError::Transport(describe_error(&e))),
            }
        }
        Ok(Response {
            status,
            headers,
            body: String::from_utf8_lossy(&buf).into_owned(),
            url,
            elapsed: start.elapsed(),
        })
    }
}

fn describe_error(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut msg = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_for_get() {
        let r = Request::get(Url::parse("https://a.test/s?q=%3Csvg%3E").unwrap());
        assert_eq!(r.to_curl(), "curl -sS -i -g 'https://a.test/s?q=%3Csvg%3E'");
    }

    #[test]
    fn curl_for_form_post_quotes_body() {
        let r = Request::post_form(
            Url::parse("https://a.test/c").unwrap(),
            &[("msg".into(), "it's <b>".into())],
        );
        let c = r.to_curl();
        assert!(c.contains("-H 'Content-Type: application/x-www-form-urlencoded'"));
        assert!(c.contains("--data-raw msg=it%27s+%3Cb%3E"));
        assert!(!c.contains("-X POST"));
    }

    #[test]
    fn curl_redacts_sensitive_headers() {
        let r = Request::get(Url::parse("https://a.test/").unwrap())
            .header("Authorization", "Bearer secret")
            .header("X-Trace", "1");
        let c = r.to_curl();
        assert!(!c.contains("secret"));
        assert!(c.contains("$MSSCAN_AUTHORIZATION"));
        assert!(c.contains("-H 'X-Trace: 1'"));
    }

    #[tokio::test]
    async fn rate_limiter_spaces_requests() {
        let rl = RateLimiter::new(20.0);
        let start = Instant::now();
        for _ in 0..5 {
            rl.acquire().await;
        }
        // 5 slots at 50ms spacing: the last one starts >= 200ms after the first.
        assert!(start.elapsed() >= Duration::from_millis(190));
    }

    #[tokio::test]
    async fn out_of_scope_is_refused() {
        let scope = Scope::for_target(&Url::parse("http://127.0.0.1:1/").unwrap());
        let c = HttpClient::new(scope, &ClientOptions::default()).unwrap();
        let err = c
            .send(&Request::get(Url::parse("http://example.com/").unwrap()))
            .await
            .unwrap_err();
        assert!(matches!(err, HttpError::OutOfScope(_)));
        assert_eq!(c.stats().requests(), 0);
    }
}
