//! Leaked API keys in JavaScript bundles, source maps and pages.
//!
//! A key is confirmed only when its provider accepts it on a harmless,
//! read-only identity endpoint ("whoami"): GitHub `/user`, Stripe
//! `/v1/account`, AWS STS `GetCallerIdentity`, and so on. Keys the provider
//! rejects are dropped; keys that could not be checked are reported as
//! unverified. Keys are always masked in reports.

pub mod aws;

use super::{Check, ScanContext, Source};
use crate::finding::{Confidence, Finding, Location, Severity};
use crate::http::{Request, Response};
use async_trait::async_trait;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;
use url::Url;

pub struct LeakedSecrets;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    GitHub,
    GitLab,
    Stripe,
    OpenAi,
    Anthropic,
    Slack,
    SendGrid,
    HuggingFace,
    Aws,
}

#[derive(Debug)]
pub struct Provider {
    pub kind: Kind,
    pub name: &'static str,
    /// Rust regex; the whole match is the secret.
    pub pattern: &'static str,
    /// POSIX ERE for the reproduce command (`grep -oE`).
    pub grep: &'static str,
    pub severity: Severity,
}

pub const PROVIDERS: &[Provider] = &[
    Provider {
        kind: Kind::GitHub,
        name: "GitHub token",
        pattern: r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b",
        grep: "(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})",
        severity: Severity::Critical,
    },
    Provider {
        kind: Kind::GitLab,
        name: "GitLab token",
        pattern: r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
        grep: "glpat-[A-Za-z0-9_-]{20,}",
        severity: Severity::Critical,
    },
    Provider {
        kind: Kind::Stripe,
        name: "Stripe live secret key",
        pattern: r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b",
        grep: "(sk|rk)_live_[A-Za-z0-9]{20,}",
        severity: Severity::Critical,
    },
    Provider {
        kind: Kind::Anthropic,
        name: "Anthropic API key",
        pattern: r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{80,}\b",
        grep: "sk-ant-(api03|admin01)-[A-Za-z0-9_-]{80,}",
        severity: Severity::Critical,
    },
    Provider {
        kind: Kind::OpenAi,
        name: "OpenAI API key",
        pattern: r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b|\bsk-(?:proj|svcacct)-[A-Za-z0-9_\-]{80,}\b",
        // Two alternatives so that `sk-ant-…` (Anthropic) never matches.
        grep: "sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}",
        severity: Severity::Critical,
    },
    Provider {
        kind: Kind::Slack,
        name: "Slack token",
        pattern: r"\bxox[bpae]-[0-9]{6,}-[A-Za-z0-9\-]{10,}\b",
        grep: "xox[bpae]-[0-9]{6,}-[A-Za-z0-9-]{10,}",
        severity: Severity::Critical,
    },
    Provider {
        kind: Kind::SendGrid,
        name: "SendGrid API key",
        pattern: r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
        grep: "SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}",
        severity: Severity::Critical,
    },
    Provider {
        kind: Kind::HuggingFace,
        name: "Hugging Face token",
        pattern: r"\bhf_[A-Za-z0-9]{34}\b",
        grep: "hf_[A-Za-z0-9]{34}",
        severity: Severity::High,
    },
    Provider {
        kind: Kind::Aws,
        name: "AWS access key",
        pattern: r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
        grep: "(AKIA|ASIA)[A-Z0-9]{16}",
        severity: Severity::Critical,
    },
];

static COMPILED: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    PROVIDERS
        .iter()
        .map(|p| Regex::new(p.pattern).expect("provider regex"))
        .collect()
});

static AWS_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:secret[_-]?access[_-]?key|secretAccessKey|aws[_-]?secret[_-]?key|secret)["']?\s*[:=]\s*["'`]([A-Za-z0-9/+]{40})["'`]"#).unwrap()
});

const PLACEHOLDERS: &[&str] = &[
    "example",
    "your",
    "xxxx",
    "placeholder",
    "dummy",
    "sample",
    "changeme",
    "redacted",
    "insert",
    "replace",
    "0000000000",
    "1234567890",
];

/// Shannon entropy in bits per character.
pub fn entropy(s: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    let n = s.chars().count() as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Rejects obvious placeholders and low-entropy strings.
pub fn plausible(secret: &str) -> bool {
    let lower = secret.to_ascii_lowercase();
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return false;
    }
    let body = secret
        .split_once(['_', '-', '.'])
        .map(|(_, b)| b)
        .unwrap_or(secret);
    entropy(body) >= 3.0
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub provider: &'static Provider,
    pub secret: String,
    /// AWS only: the secret access key found next to the key id.
    pub aws_secret: Option<String>,
    pub source: Url,
    pub source_kind: &'static str,
    pub line: usize,
}

/// Find key candidates in sources, deduplicated by value.
pub fn find_candidates(sources: &[Source<'_>]) -> Vec<Candidate> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for src in sources {
        for (provider, re) in PROVIDERS.iter().zip(COMPILED.iter()) {
            for m in re.find_iter(src.content) {
                let secret = m.as_str().to_string();
                if !plausible(&secret) || !seen.insert(secret.clone()) {
                    continue;
                }
                let aws_secret = if provider.kind == Kind::Aws {
                    let lo = crate::util::floor_char_boundary(
                        src.content,
                        m.start().saturating_sub(600),
                    );
                    let hi = crate::util::floor_char_boundary(src.content, m.end() + 600);
                    AWS_SECRET
                        .captures(&src.content[lo..hi])
                        .map(|c| c[1].to_string())
                        .filter(|s| plausible(s))
                } else {
                    None
                };
                // An AWS key id without its secret cannot be used or verified.
                if provider.kind == Kind::Aws && aws_secret.is_none() {
                    continue;
                }
                out.push(Candidate {
                    provider,
                    secret,
                    aws_secret,
                    source: src.url.clone(),
                    source_kind: src.kind,
                    line: crate::util::line_of(src.content, m.start()),
                });
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Valid(String),
    Invalid,
    Unknown(String),
}

fn json(resp: &Response) -> serde_json::Value {
    serde_json::from_str(&resp.body).unwrap_or(serde_json::Value::Null)
}

fn field(v: &serde_json::Value, path: &[&str]) -> Option<String> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
        .map(str::to_string)
        .or_else(|| (!cur.is_null()).then(|| cur.to_string()))
}

/// The read-only identity request for a candidate.
pub fn verification_request(c: &Candidate, ep: &crate::config::Endpoints) -> Option<Request> {
    let url =
        |base: &str, path: &str| Url::parse(&format!("{}{path}", base.trim_end_matches('/'))).ok();
    let key = &c.secret;
    Some(match c.provider.kind {
        Kind::GitHub => Request::get(url(&ep.github, "/user")?)
            .header("Authorization", format!("Bearer {key}"))
            .header("Accept", "application/vnd.github+json"),
        Kind::GitLab => Request::get(url(&ep.gitlab, "/api/v4/personal_access_tokens/self")?)
            .header("PRIVATE-TOKEN", key.clone()),
        Kind::Stripe => Request::get(url(&ep.stripe, "/v1/account")?)
            .header("Authorization", format!("Bearer {key}")),
        Kind::OpenAi => Request::get(url(&ep.openai, "/v1/models")?)
            .header("Authorization", format!("Bearer {key}")),
        Kind::Anthropic => Request::get(url(&ep.anthropic, "/v1/models")?)
            .header("x-api-key", key.clone())
            .header("anthropic-version", "2023-06-01"),
        Kind::Slack => Request::post_raw(
            url(&ep.slack, "/api/auth.test")?,
            "application/x-www-form-urlencoded",
            "",
        )
        .header("Authorization", format!("Bearer {key}")),
        Kind::SendGrid => Request::get(url(&ep.sendgrid, "/v3/scopes")?)
            .header("Authorization", format!("Bearer {key}")),
        Kind::HuggingFace => Request::get(url(&ep.huggingface, "/api/whoami-v2")?)
            .header("Authorization", format!("Bearer {key}")),
        Kind::Aws => aws::get_caller_identity(
            &url(&ep.aws_sts, "/")?,
            key,
            c.aws_secret.as_deref()?,
            &aws::amz_date_now(),
        ),
    })
}

/// Interpret the provider's answer.
pub fn verdict(kind: Kind, resp: &Response) -> Verdict {
    let v = json(resp);
    // A 200 only counts when it looks like the provider's API answered: a
    // catch-all page in front of the endpoint (proxy, SPA fallback) must not
    // turn into a "valid key".
    if resp.status == 200 {
        let api_shaped = match kind {
            Kind::Aws => resp.body.contains("<Arn>"),
            _ => v.is_object() || v.is_array(),
        };
        if !api_shaped {
            return Verdict::Unknown("HTTP 200 without an API-shaped body".into());
        }
    }
    match (kind, resp.status) {
        (Kind::Slack, 200) => {
            if v.get("ok").and_then(|o| o.as_bool()) == Some(true) {
                Verdict::Valid(format!(
                    "Slack workspace `{}`, user `{}`",
                    field(&v, &["team"]).unwrap_or_default(),
                    field(&v, &["user"]).unwrap_or_default()
                ))
            } else if v
                .get("error")
                .and_then(|e| e.as_str())
                .is_some_and(|e| e.contains("auth") || e.contains("token"))
            {
                Verdict::Invalid
            } else {
                Verdict::Unknown(format!(
                    "Slack said {}",
                    crate::util::truncate(&resp.body, 80)
                ))
            }
        }
        (Kind::Aws, 200) => {
            let arn = resp
                .body
                .split("<Arn>")
                .nth(1)
                .and_then(|s| s.split("</Arn>").next())
                .unwrap_or("unknown ARN");
            Verdict::Valid(format!("AWS identity `{arn}`"))
        }
        (_, 200) => Verdict::Valid(match kind {
            Kind::GitHub => format!(
                "GitHub user `{}`",
                field(&v, &["login"]).unwrap_or_default()
            ),
            Kind::GitLab => format!(
                "GitLab token `{}` with scopes {}",
                field(&v, &["name"]).unwrap_or_default(),
                field(&v, &["scopes"]).unwrap_or_default()
            ),
            Kind::Stripe => format!(
                "Stripe account `{}`",
                field(&v, &["id"]).unwrap_or_default()
            ),
            Kind::HuggingFace => format!(
                "Hugging Face user `{}`",
                field(&v, &["name"]).unwrap_or_default()
            ),
            Kind::OpenAi => "OpenAI API accepted the key (model list returned)".into(),
            Kind::Anthropic => "Anthropic API accepted the key (model list returned)".into(),
            Kind::SendGrid => "SendGrid API accepted the key (scopes returned)".into(),
            _ => "provider accepted the key".into(),
        }),
        // Restricted Stripe keys are valid but may lack this permission.
        (Kind::Stripe, 403) if resp.body.contains("does not have the required permissions") => {
            Verdict::Valid(
                "Stripe accepted the restricted key (permission error, not an auth error)".into(),
            )
        }
        (Kind::OpenAi, 429) if resp.body.contains("insufficient_quota") => {
            Verdict::Valid("OpenAI accepted the key (account out of quota)".into())
        }
        (_, 401) | (_, 403) => Verdict::Invalid,
        (Kind::Aws, 400)
            if resp.body.contains("InvalidClientTokenId")
                || resp.body.contains("SignatureDoesNotMatch") =>
        {
            Verdict::Invalid
        }
        (_, s) => Verdict::Unknown(format!("provider answered HTTP {s}")),
    }
}

/// The two `grep -E` patterns of the reproduce command: the provider's key
/// format, then a filter on the start and end that the masked key already
/// shows, so that the command picks this exact key even when the file holds
/// several keys of the same kind.
fn reproduce_patterns(c: &Candidate) -> (&'static str, Option<String>) {
    let select = crate::util::mask_parts(&c.secret).map(|(start, end)| {
        format!(
            "^{}.*{}$",
            crate::util::ere_escape(&start),
            crate::util::ere_escape(&end)
        )
    });
    (c.provider.grep, select)
}

fn verify_command(c: &Candidate, ep: &crate::config::Endpoints) -> String {
    let (grep, select) = reproduce_patterns(c);
    let select = select
        .map(|s| format!(" | grep -E {}", crate::util::shell_quote(&s)))
        .unwrap_or_default();
    let extract = format!(
        "KEY=$(curl -s {} | grep -oE {}{select} | head -1)",
        crate::util::shell_quote(c.source.as_str()),
        crate::util::shell_quote(grep)
    );
    let verify = match c.provider.kind {
        Kind::GitHub => format!("curl -s {}/user -H \"Authorization: Bearer $KEY\"", ep.github),
        Kind::GitLab => format!("curl -s {}/api/v4/personal_access_tokens/self -H \"PRIVATE-TOKEN: $KEY\"", ep.gitlab),
        Kind::Stripe => format!("curl -s {}/v1/account -H \"Authorization: Bearer $KEY\"", ep.stripe),
        Kind::OpenAi => format!("curl -s {}/v1/models -H \"Authorization: Bearer $KEY\"", ep.openai),
        Kind::Anthropic => format!("curl -s {}/v1/models -H \"x-api-key: $KEY\" -H 'anthropic-version: 2023-06-01'", ep.anthropic),
        Kind::Slack => format!("curl -s -X POST {}/api/auth.test -H \"Authorization: Bearer $KEY\"", ep.slack),
        Kind::SendGrid => format!("curl -s {}/v3/scopes -H \"Authorization: Bearer $KEY\"", ep.sendgrid),
        Kind::HuggingFace => format!("curl -s {}/api/whoami-v2 -H \"Authorization: Bearer $KEY\"", ep.huggingface),
        Kind::Aws => "AWS_ACCESS_KEY_ID=$KEY AWS_SECRET_ACCESS_KEY=<secret next to it in the same file> aws sts get-caller-identity".into(),
    };
    format!("{extract}; {verify}")
}

#[async_trait]
impl Check for LeakedSecrets {
    fn id(&self) -> &'static str {
        "secrets"
    }
    fn name(&self) -> &'static str {
        "Leaked API keys"
    }
    fn description(&self) -> &'static str {
        "API keys in JS bundles and source maps, verified with the provider's read-only whoami endpoint"
    }

    async fn run(&self, ctx: &ScanContext) -> anyhow::Result<()> {
        let sources = ctx.sources();
        let candidates = find_candidates(&sources);
        ctx.progress.add_work(candidates.len() as u64);
        let ep = &ctx.config.endpoints;
        for c in candidates {
            let verdict = if ctx.config.verify_keys {
                match verification_request(&c, ep) {
                    Some(req) => match ctx.client.send_external(&req).await {
                        Ok(resp) => verdict(c.provider.kind, &resp),
                        Err(e) => Verdict::Unknown(e.to_string()),
                    },
                    None => Verdict::Unknown("could not build the verification request".into()),
                }
            } else {
                Verdict::Unknown("verification disabled with --no-verify-keys".into())
            };
            ctx.progress.done(1);
            if verdict == Verdict::Invalid {
                continue; // revoked or fake: nothing to report
            }
            ctx.report(build(ctx, &c, &verdict));
        }
        Ok(())
    }
}

fn build(ctx: &ScanContext, c: &Candidate, verdict: &Verdict) -> Finding {
    let masked = crate::util::mask(&c.secret);
    let loc = Location {
        url: c.source.to_string(),
        method: "GET".into(),
        parameter: None,
    };
    let where_ = format!("{} {} (line {})", c.source_kind, c.source, c.line);
    let mut b = Finding::builder("secrets.leaked", format!("{} exposed in {}", c.provider.name, c.source_kind), loc)
        .severity(c.provider.severity)
        .fingerprint(c.secret.clone())
        .observe(format!("found `{masked}` in {where_}"))
        .description("A secret credential is shipped to every visitor's browser. Anyone can extract it from the bundle and use it with the provider.")
        .remediation("Revoke and rotate the key now, then move the call that needs it to a server-side function; never put secret keys in client code or VITE_/NEXT_PUBLIC_ variables.")
        .curl(verify_command(c, &ctx.config.endpoints))
        .cwe(798)
        .reference("https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/");
    if c.aws_secret.is_some() {
        b = b.observe("the matching AWS secret access key is in the same file");
    }
    match verdict {
        Verdict::Valid(identity) => b
            .confidence(Confidence::Confirmed)
            .summary(format!(
                "{} `{masked}` is live: the provider's read-only identity endpoint accepted it ({identity}).",
                c.provider.name
            ))
            .observe(format!("verification: {identity}"))
            .build(),
        Verdict::Unknown(why) => b
            .confidence(Confidence::Unverified)
            .summary(format!(
                "{} `{masked}` matches the key format but could not be verified ({why}).",
                c.provider.name
            ))
            .build(),
        Verdict::Invalid => unreachable!("invalid keys are not reported"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Random key bodies built at runtime: the source holds no
    /// provider-format string.
    fn rnd(n: usize) -> String {
        const A: &[u8] = b"BCDFGHJKLMNPQRSTVWZbcdfghjkmnpqrstvwz23456789";
        (0..n)
            .map(|_| A[fastrand::usize(..A.len())] as char)
            .collect()
    }

    /// Emulates `grep -oE <format> | grep -E <select> | head -1`.
    fn reproduce(c: &Candidate, content: &str) -> Option<String> {
        let (grep, select) = reproduce_patterns(c);
        let format = Regex::new(grep).unwrap();
        let select = select.map(|s| Regex::new(&s).unwrap());
        format
            .find_iter(content)
            .map(|m| m.as_str().to_string())
            .find(|k| select.as_ref().is_none_or(|s| s.is_match(k)))
    }

    #[test]
    fn reproduce_command_extracts_exactly_the_reported_key() {
        let u = Url::parse("https://a.test/app.js").unwrap();
        // Two keys per provider, and Anthropic keys before OpenAI ones:
        // the OpenAI format must not pick up `sk-ant-…`.
        let mut keys = Vec::new();
        for _ in 0..2 {
            keys.push(format!("ghp_{}", rnd(36)));
            keys.push(format!("glpat-{}", rnd(20)));
            keys.push(format!("sk_live_{}", rnd(30)));
            keys.push(format!("sk-ant-api03-{}", rnd(93)));
            keys.push(format!("sk-proj-{}", rnd(100)));
            keys.push(format!(
                "xoxb-{}-{}",
                fastrand::u64(100_000_000_000..999_999_999_999),
                rnd(24)
            ));
            keys.push(format!("SG.{}.{}", rnd(22), rnd(43)));
            keys.push(format!("hf_{}", rnd(34)));
        }
        let content: String = keys
            .iter()
            .enumerate()
            .map(|(i, k)| format!("const k{i} = \"{k}\";\n"))
            .collect();
        let found = find_candidates(&[src(&u, &content)]);
        assert_eq!(found.len(), keys.len(), "{found:?}");
        for c in &found {
            assert_eq!(
                reproduce(c, &content).as_deref(),
                Some(c.secret.as_str()),
                "{:?}",
                c.provider.kind
            );
            let cmd = verify_command(c, &crate::config::Endpoints::default());
            assert!(
                !cmd.contains(&c.secret),
                "the command must not print the key"
            );
        }
    }

    #[test]
    fn ere_patterns_compile_as_rust_regexes() {
        // The reproduce command's ERE patterns are also valid Rust regexes,
        // which is what the test above relies on.
        for p in PROVIDERS {
            Regex::new(p.grep).unwrap_or_else(|e| panic!("{}: {e}", p.name));
        }
    }

    fn src<'a>(url: &'a Url, content: &'a str) -> Source<'a> {
        Source {
            url,
            kind: "script",
            content,
        }
    }

    #[test]
    fn finds_and_filters() {
        let u = Url::parse("https://a.test/app.js").unwrap();
        let js = r#"
            const gh = "ghp_R4nd0mLook1ngT0kenAbCdEfGh9a8b7c6d5e";
            const stripe = "sk_live_YOUR_KEY_HERE_xxxxxxxxxxxxxxxx";
            const aws = { accessKeyId: "AKIAQ7LABTESTKEY1234", secretAccessKey: "kq8Zp3mV9xL2nR7tW4yB6cD1fG5hJ0sA3eU8iO2u" };
            /* ............................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................. */
            const lonely = "AKIAQ7LABTESTKEY5678";
            const hf = "hf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        "#;
        let c = find_candidates(&[src(&u, js)]);
        let kinds: Vec<Kind> = c.iter().map(|c| c.provider.kind).collect();
        assert_eq!(kinds, vec![Kind::GitHub, Kind::Aws], "{c:?}");
        assert_eq!(c[0].line, 2);
        assert!(c[1].aws_secret.is_some());
    }

    #[test]
    fn plausibility() {
        assert!(plausible("ghp_R4nd0mLook1ngT0kenAbCdEfGh9a8b7c6d5e"));
        assert!(!plausible("sk_live_YOUR_KEY_HERE_xxxxxxxxxxxxxxxx"));
        assert!(!plausible("hf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(entropy("abcd") > entropy("aaaa"));
    }

    fn resp(status: u16, body: &str) -> Response {
        Response {
            status,
            headers: Default::default(),
            body: body.into(),
            url: Url::parse("https://x.test/").unwrap(),
            elapsed: Default::default(),
        }
    }

    #[test]
    fn verdicts() {
        assert_eq!(
            verdict(Kind::GitHub, &resp(200, r#"{"login":"octo"}"#)),
            Verdict::Valid("GitHub user `octo`".into())
        );
        assert_eq!(
            verdict(Kind::GitHub, &resp(401, "Bad credentials")),
            Verdict::Invalid
        );
        assert!(matches!(
            verdict(Kind::GitHub, &resp(500, "")),
            Verdict::Unknown(_)
        ));
        assert_eq!(
            verdict(
                Kind::Slack,
                &resp(200, r#"{"ok":false,"error":"invalid_auth"}"#)
            ),
            Verdict::Invalid
        );
        assert!(matches!(
            verdict(
                Kind::Slack,
                &resp(200, r#"{"ok":true,"team":"T","user":"u"}"#)
            ),
            Verdict::Valid(_)
        ));
        assert!(matches!(
            verdict(Kind::Aws, &resp(200, "<GetCallerIdentityResult><Arn>arn:aws:iam::1:user/x</Arn></GetCallerIdentityResult>")),
            Verdict::Valid(s) if s.contains("arn:aws:iam::1:user/x")
        ));
        assert!(matches!(
            verdict(
                Kind::Stripe,
                &resp(403, "does not have the required permissions")
            ),
            Verdict::Valid(_)
        ));
        assert!(matches!(
            verdict(Kind::GitHub, &resp(200, "<html>app shell</html>")),
            Verdict::Unknown(_)
        ));
        assert!(matches!(
            verdict(Kind::Aws, &resp(200, "<html></html>")),
            Verdict::Unknown(_)
        ));
    }
}
