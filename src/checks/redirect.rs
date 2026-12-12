//! Open redirect: the redirect chain is followed (inside scope only) and the
//! finding is confirmed only when it leaves for msscan's canary host. The
//! canary uses the reserved `.example` TLD, so it is never actually contacted.

use super::{Check, ScanContext};
use crate::crawl::extract::meta_refresh_target;
use crate::finding::{Confidence, Finding, Location, Severity};
use crate::http::{Request, Response};
use crate::sitemap::InjectionPoint;
use async_trait::async_trait;
use regex::Regex;
use std::sync::LazyLock;
use url::Url;

pub struct OpenRedirect;

pub const CANARY_HOST: &str = "msscan-canary.example";
const MAX_HOPS: usize = 5;

static REDIRECT_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(url|uri|link|href|redirect[_-]?(url|uri|to)?|redir|next|nexturl|return([_-]?(url|to|path))?|returnto|goto|go|dest(ination)?|continue|target|to|out|forward|callback|cb|r|u|back|success[_-]?url|fail(ure)?[_-]?url|from|origin|path|location|site|ref)$",
    )
    .unwrap()
});

static META_REFRESH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']([^"']+)["']"#,
    )
    .unwrap()
});

#[async_trait]
impl Check for OpenRedirect {
    fn id(&self) -> &'static str {
        "redirect"
    }
    fn name(&self) -> &'static str {
        "Open redirect"
    }
    fn description(&self) -> &'static str {
        "Redirect parameters that send users to an external host, verified by following the chain"
    }

    async fn run(&self, ctx: &ScanContext) -> anyhow::Result<()> {
        let candidates: Vec<&InjectionPoint> = ctx
            .injection_points()
            .iter()
            .filter(|ip| is_candidate(ip))
            .collect();
        ctx.progress.add_work(candidates.len() as u64);
        for ip in candidates {
            for payload in payloads(&ctx.config.target) {
                if let Some(proof) = probe(ctx, ip, &payload).await {
                    ctx.report(proof);
                    break;
                }
            }
            ctx.progress.done(1);
        }
        Ok(())
    }
}

fn is_candidate(ip: &InjectionPoint) -> bool {
    let v = ip.original();
    REDIRECT_PARAM.is_match(ip.name())
        || v.starts_with("http://")
        || v.starts_with("https://")
        || (v.starts_with('/') && v.len() > 1)
}

/// Payloads, most direct first. Each uses a random path so the observed
/// Location can only come from this request.
pub fn payloads(target: &Url) -> Vec<String> {
    let host = target.host_str().unwrap_or("target");
    let tag = crate::util::token("r", 8);
    vec![
        format!("https://{CANARY_HOST}/{tag}"),
        format!("//{CANARY_HOST}/{tag}"),
        format!("/\\{CANARY_HOST}/{tag}"),
        format!("https://{host}.{CANARY_HOST}/{tag}"),
        format!("https://{host}@{CANARY_HOST}/{tag}"),
    ]
}

pub fn is_canary(url: &Url) -> bool {
    url.host_str().is_some_and(|h| {
        let h = h.to_ascii_lowercase();
        h == CANARY_HOST || h.ends_with(&format!(".{CANARY_HOST}"))
    })
}

fn meta_refresh(resp: &Response) -> Option<Url> {
    if !resp.is_html() {
        return None;
    }
    let caps = META_REFRESH.captures(&resp.body)?;
    let target = meta_refresh_target(&caps[1])?;
    let decoded = html_unescape(target);
    resp.url.join(&decoded).ok()
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

async fn probe(ctx: &ScanContext, ip: &InjectionPoint, payload: &str) -> Option<Finding> {
    let req = ip.request(payload);
    let mut resp = ctx.client.send(&req).await.ok()?;
    let mut chain = vec![format!("{} {}", req.method, req.url)];
    for _ in 0..MAX_HOPS {
        if resp.is_redirect() {
            let loc = resp.location()?;
            chain.push(format!(
                "→ {} Location: {}",
                resp.status,
                resp.header("location").unwrap_or_default()
            ));
            if is_canary(&loc) {
                return Some(finding(
                    ctx,
                    ip,
                    &req,
                    payload,
                    chain,
                    &loc,
                    "HTTP redirect",
                ));
            }
            if !ctx.client.in_scope(&loc) {
                return None;
            }
            resp = ctx.client.send(&Request::get(loc.clone())).await.ok()?;
            chain.push(format!("GET {loc}"));
            continue;
        }
        if let Some(dest) = meta_refresh(&resp)
            && is_canary(&dest)
        {
            chain.push(format!(
                "→ {} <meta http-equiv=refresh> to {dest}",
                resp.status
            ));
            return Some(finding(
                ctx,
                ip,
                &req,
                payload,
                chain,
                &dest,
                "meta refresh",
            ));
        }
        return None;
    }
    None
}

fn finding(
    ctx: &ScanContext,
    ip: &InjectionPoint,
    req: &Request,
    payload: &str,
    chain: Vec<String>,
    dest: &Url,
    how: &str,
) -> Finding {
    let hops = chain.iter().filter(|c| c.contains("Location:")).count();
    let mut b = Finding::builder(
        "redirect.open",
        format!("Open redirect via `{}` parameter", ip.name()),
        Location {
            url: req.url.to_string(),
            method: req.method.clone(),
            parameter: Some(ip.name().to_string()),
        },
    )
    .severity(Severity::Medium)
    .confidence(Confidence::Confirmed)
    .summary(format!(
        "Setting `{}` to `{payload}` sends the browser to the external host {} ({how}).",
        ip.name(),
        dest.host_str().unwrap_or_default()
    ))
    .description("The application redirects to a URL taken from user input without restricting it to its own origin. Attackers use this to make phishing links that start on a trusted domain.")
    .remediation("Only redirect to relative paths or to an allow-list of hosts; reject values starting with `//` or `/\\` and absolute URLs.")
    .curl(if hops > 1 {
        // Follow the in-scope hops; curl stops at the unresolvable canary host.
        ctx.client.curl(req).replacen("curl -sS -i -g", "curl -sS -i -g -L --max-redirs 5", 1)
    } else {
        ctx.client.curl(req)
    })
    .cwe(601)
    .reference("https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html");
    for c in chain {
        b = b.observe(c);
    }
    b.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_detection() {
        assert!(is_canary(
            &Url::parse("https://msscan-canary.example/x").unwrap()
        ));
        assert!(is_canary(
            &Url::parse("https://a.test.msscan-canary.example/").unwrap()
        ));
        assert!(!is_canary(
            &Url::parse("https://msscan-canary.example.evil.com/").unwrap()
        ));
        assert!(!is_canary(
            &Url::parse("https://a.test/?u=msscan-canary.example").unwrap()
        ));
    }

    #[test]
    fn payloads_resolve_to_canary() {
        let base = Url::parse("https://a.test/login").unwrap();
        for p in payloads(&base) {
            let resolved = base.join(&p).unwrap();
            assert!(is_canary(&resolved), "{p} resolved to {resolved}");
        }
    }

    #[test]
    fn param_names() {
        for n in [
            "next",
            "redirect_uri",
            "returnTo",
            "RedirectUrl",
            "url",
            "dest",
        ] {
            assert!(REDIRECT_PARAM.is_match(n), "{n}");
        }
        for n in ["q", "id", "username"] {
            assert!(!REDIRECT_PARAM.is_match(n), "{n}");
        }
    }
}
