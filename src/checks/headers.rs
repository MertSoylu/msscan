//! Informational: security headers and cookie flags. These are hardening
//! notes, not proven vulnerabilities, and are reported in their own section.

use super::{Check, ScanContext};
use crate::finding::{Finding, Location, Severity};
use crate::http::Request;
use crate::sitemap::Page;
use async_trait::async_trait;

pub struct SecurityHeaders;

const MDN: &str = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/";

#[async_trait]
impl Check for SecurityHeaders {
    fn id(&self) -> &'static str {
        "headers"
    }
    fn name(&self) -> &'static str {
        "Security headers (informational)"
    }
    fn description(&self) -> &'static str {
        "Missing or weak CSP, HSTS, frame protection, nosniff, referrer policy, cookie flags"
    }

    async fn run(&self, ctx: &ScanContext) -> anyhow::Result<()> {
        ctx.progress.add_work(1);
        let page = match main_page(ctx) {
            Some(p) => p.clone(),
            None => {
                let resp = ctx
                    .client
                    .send(&Request::get(ctx.config.target.clone()))
                    .await?;
                Page {
                    url: resp.url.clone(),
                    status: resp.status,
                    headers: resp
                        .headers
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.to_string(),
                                String::from_utf8_lossy(v.as_bytes()).into_owned(),
                            )
                        })
                        .collect(),
                    content_type: resp.content_type(),
                    body: String::new(),
                }
            }
        };
        for f in analyze(&page) {
            ctx.report(f);
        }
        // Cookies can be set by any page.
        let mut seen = std::collections::BTreeSet::new();
        for p in &ctx.site.pages {
            for f in analyze_cookies(p) {
                if seen.insert(f.id.clone()) {
                    ctx.report(f);
                }
            }
        }
        ctx.progress.done(1);
        Ok(())
    }
}

fn main_page(ctx: &ScanContext) -> Option<&Page> {
    let pages = &ctx.site.pages;
    pages
        .iter()
        .find(|p| p.url == ctx.config.target && (200..300).contains(&p.status))
        .or_else(|| {
            pages
                .iter()
                .find(|p| (200..300).contains(&p.status) && p.content_type.contains("html"))
        })
}

fn curl(url: &str) -> String {
    format!(
        "curl -sS -o /dev/null -D - {}",
        crate::util::shell_quote(url)
    )
}

fn note(
    page: &Page,
    rule: &str,
    title: &str,
    sev: Severity,
    header: &str,
) -> crate::finding::FindingBuilder {
    Finding::builder(
        rule,
        title,
        Location {
            url: page.url.to_string(),
            method: "GET".into(),
            parameter: None,
        },
    )
    .hardening()
    .severity(sev)
    .curl(curl(page.url.as_str()))
    .reference(format!("{MDN}{header}"))
}

/// Header findings for one response.
pub fn analyze(page: &Page) -> Vec<Finding> {
    let mut out = Vec::new();
    let https = page.url.scheme() == "https";
    let html = page.content_type.is_empty() || page.content_type.contains("html");
    let csp = page.header("content-security-policy");

    if html {
        match csp {
            None => out.push(
                note(page, "headers.csp-missing", "Content-Security-Policy header is missing", Severity::Low, "Content-Security-Policy")
                    .summary("The response has no Content-Security-Policy header.")
                    .description("Without a CSP, any HTML injection can run script. A CSP is the main defence-in-depth layer against XSS.")
                    .remediation("Send a Content-Security-Policy, e.g. `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self'`.")
                    .cwe(1021)
                    .build(),
            ),
            Some(v) => {
                let script_src = directive(v, "script-src").or_else(|| directive(v, "default-src"));
                if let Some(s) = script_src
                    && s.contains("'unsafe-inline'") && !s.contains("'nonce-") && !s.contains("'sha") && !s.contains("'strict-dynamic'") {
                        out.push(
                            note(page, "headers.csp-unsafe-inline", "CSP allows inline scripts", Severity::Info, "Content-Security-Policy")
                                .summary(format!("script-src permits 'unsafe-inline': `{}`", crate::util::truncate(&s, 160)))
                                .description("'unsafe-inline' lets injected inline scripts run, which removes most of the protection a CSP gives against XSS.")
                                .remediation("Replace 'unsafe-inline' with nonces or hashes.")
                                .build(),
                        );
                    }
            }
        }
    }

    if https {
        match page.header("strict-transport-security") {
            None => out.push(
                note(page, "headers.hsts-missing", "Strict-Transport-Security header is missing", Severity::Low, "Strict-Transport-Security")
                    .summary("The HTTPS response has no Strict-Transport-Security header.")
                    .description("Without HSTS a network attacker can downgrade the first request to plain HTTP.")
                    .remediation("Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.")
                    .cwe(319)
                    .build(),
            ),
            Some(v) => {
                let max_age = v
                    .split(';')
                    .find_map(|p| p.trim().strip_prefix("max-age="))
                    .and_then(|n| n.trim_matches('"').parse::<u64>().ok())
                    .unwrap_or(0);
                if max_age < 15_552_000 {
                    out.push(
                        note(page, "headers.hsts-short", "HSTS max-age is shorter than 180 days", Severity::Info, "Strict-Transport-Security")
                            .summary(format!("Strict-Transport-Security: {v}"))
                            .description("A short max-age leaves a window in which the downgrade protection has expired.")
                            .remediation("Use max-age=31536000 or more.")
                            .build(),
                    );
                }
            }
        }
    }

    if html {
        let frame_ancestors = csp.and_then(|v| directive(v, "frame-ancestors")).is_some();
        if page.header("x-frame-options").is_none() && !frame_ancestors {
            out.push(
                note(page, "headers.framing", "Page can be framed by any site (no X-Frame-Options or frame-ancestors)", Severity::Low, "X-Frame-Options")
                    .summary("Neither X-Frame-Options nor CSP frame-ancestors is set.")
                    .description("Any site can embed this page in an iframe, which enables clickjacking.")
                    .remediation("Send `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: DENY`).")
                    .cwe(1021)
                    .build(),
            );
        }
    }

    if !page
        .header("x-content-type-options")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff"))
    {
        out.push(
            note(page, "headers.nosniff-missing", "X-Content-Type-Options: nosniff is missing", Severity::Info, "X-Content-Type-Options")
                .summary("X-Content-Type-Options is not `nosniff`.")
                .description("Browsers may MIME-sniff responses, which can turn uploaded or reflected content into script.")
                .remediation("Send `X-Content-Type-Options: nosniff`.")
                .build(),
        );
    }

    if html && page.header("referrer-policy").is_none() {
        out.push(
            note(page, "headers.referrer-policy-missing", "Referrer-Policy header is missing", Severity::Info, "Referrer-Policy")
                .summary("No Referrer-Policy header; the browser default applies.")
                .description("Full URLs, including tokens in query strings, may leak to third parties through the Referer header.")
                .remediation("Send `Referrer-Policy: strict-origin-when-cross-origin` or stricter.")
                .build(),
        );
    }

    let mut disclosed = Vec::new();
    if let Some(s) = page.header("server")
        && s.chars().any(|c| c.is_ascii_digit())
    {
        disclosed.push(format!("Server: {s}"));
    }
    for h in ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"] {
        if let Some(v) = page.header(h) {
            disclosed.push(format!("{h}: {v}"));
        }
    }
    if !disclosed.is_empty() {
        let mut b = note(
            page,
            "headers.version-disclosure",
            "Server software version is disclosed",
            Severity::Info,
            "Server",
        )
        .summary(disclosed.join("; "))
        .description("Version banners help attackers pick known exploits.")
        .remediation("Remove version information from Server and X-Powered-By headers.")
        .cwe(200);
        for d in disclosed {
            b = b.observe(d);
        }
        out.push(b.build());
    }
    out
}

/// Cookie flag findings for one response.
pub fn analyze_cookies(page: &Page) -> Vec<Finding> {
    let mut out = Vec::new();
    let https = page.url.scheme() == "https";
    for (k, v) in &page.headers {
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let name = v.split('=').next().unwrap_or("").trim().to_string();
        let attrs: Vec<String> = v
            .split(';')
            .skip(1)
            .map(|a| a.trim().to_ascii_lowercase())
            .collect();
        let has = |a: &str| {
            attrs
                .iter()
                .any(|x| x == a || x.starts_with(&format!("{a}=")))
        };
        let mut missing = Vec::new();
        if https && !has("secure") {
            missing.push("Secure");
        }
        if !has("httponly") {
            missing.push("HttpOnly");
        }
        if !has("samesite") {
            missing.push("SameSite");
        }
        if missing.is_empty() {
            continue;
        }
        let sev = if missing.contains(&"HttpOnly") || missing.contains(&"Secure") {
            Severity::Low
        } else {
            Severity::Info
        };
        out.push(
            note(page, "headers.cookie-flags", &format!("Cookie `{name}` is missing {}", missing.join(", ")), sev, "Set-Cookie")
                .summary(format!("Set-Cookie: {}", crate::util::truncate(&mask_cookie(v), 120)))
                .description("Cookies without HttpOnly can be read by injected script; without Secure they can travel over HTTP; without SameSite they are sent on cross-site requests.")
                .remediation("Set `Secure; HttpOnly; SameSite=Lax` (or Strict) on session cookies.")
                .cwe(1004)
                .fingerprint(name)
                .build(),
        );
    }
    out
}

fn mask_cookie(v: &str) -> String {
    match v.split_once('=') {
        Some((name, rest)) => {
            let (value, attrs) = rest.split_once(';').unwrap_or((rest, ""));
            let masked = crate::util::mask(value);
            if attrs.is_empty() {
                format!("{name}={masked}")
            } else {
                format!("{name}={masked};{attrs}")
            }
        }
        None => v.to_string(),
    }
}

fn directive(csp: &str, name: &str) -> Option<String> {
    csp.split(';').find_map(|d| {
        let d = d.trim();
        let (n, rest) = d.split_once(char::is_whitespace).unwrap_or((d, ""));
        n.eq_ignore_ascii_case(name)
            .then(|| rest.trim().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(url: &str, headers: &[(&str, &str)]) -> Page {
        Page {
            url: url::Url::parse(url).unwrap(),
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            content_type: "text/html".into(),
            body: String::new(),
        }
    }

    fn rules(fs: &[Finding]) -> Vec<&str> {
        fs.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn bare_https_page_gets_all_notes() {
        let p = page(
            "https://a.test/",
            &[("server", "nginx/1.18.0"), ("x-powered-by", "Express")],
        );
        let r = rules(&analyze(&p)).join(",");
        for want in [
            "csp-missing",
            "hsts-missing",
            "framing",
            "nosniff",
            "referrer",
            "version-disclosure",
        ] {
            assert!(r.contains(want), "{want} missing from {r}");
        }
        assert!(
            analyze(&p)
                .iter()
                .all(|f| f.category == crate::finding::Category::Hardening)
        );
    }

    #[test]
    fn hardened_page_is_clean() {
        let p = page(
            "https://a.test/",
            &[
                (
                    "content-security-policy",
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                (
                    "strict-transport-security",
                    "max-age=63072000; includeSubDomains",
                ),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("server", "nginx"),
                (
                    "set-cookie",
                    "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
                ),
            ],
        );
        assert!(analyze(&p).is_empty(), "{:?}", rules(&analyze(&p)));
        assert!(analyze_cookies(&p).is_empty());
    }

    #[test]
    fn weak_csp_and_cookie() {
        let p = page(
            "https://a.test/",
            &[
                (
                    "content-security-policy",
                    "script-src 'self' 'unsafe-inline'",
                ),
                ("set-cookie", "session=supersecretvalue123; Path=/"),
            ],
        );
        assert!(rules(&analyze(&p)).contains(&"headers.csp-unsafe-inline"));
        let c = analyze_cookies(&p);
        assert_eq!(c.len(), 1);
        assert!(c[0].title.contains("Secure, HttpOnly, SameSite"));
        assert!(!c[0].evidence.summary.contains("supersecretvalue123"));
    }

    #[test]
    fn http_page_has_no_hsts_note() {
        let p = page("http://a.test/", &[]);
        assert!(!rules(&analyze(&p)).contains(&"headers.hsts-missing"));
    }
}
