//! Supabase: Row Level Security, tested for real.
//!
//! The project URL and anon key are taken from the target's own bundle. The
//! tables come from the PostgREST schema and from `.from("table")` calls.
//! Each table is read with `select=*&limit=1` using the anon key, exactly as
//! any visitor could. Rows coming back prove that RLS does not protect the
//! table. Nothing is ever written. A `service_role` key in the bundle is
//! verified with a read-only admin listing.

use super::{Check, ScanContext, Source};
use crate::finding::{Confidence, Finding, Location, Severity};
use crate::http::Request;
use async_trait::async_trait;
use base64::Engine;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use url::Url;

pub struct Supabase;

const MAX_TABLES: usize = 40;

static PROJECT_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"https://[a-z0-9]{20}\.supabase\.(?:co|in)\b").unwrap());
static CREATE_CLIENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"createClient\s*\(\s*["'`](https?://[^"'`\s]+)["'`]\s*,\s*["'`]([A-Za-z0-9_\-.]{20,})["'`]"#).unwrap()
});
static URL_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:supabase_?url|supabaseUrl)["']?\s*[:=]\s*["'`](https?://[^"'`\s]+)["'`]"#)
        .unwrap()
});
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}").unwrap()
});
static PUBLISHABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsb_publishable_[A-Za-z0-9_-]{20,}").unwrap());
static SECRET_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsb_secret_[A-Za-z0-9_-]{20,}").unwrap());
static FROM_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\.from\(\s*["'`]([A-Za-z_][A-Za-z0-9_]{0,62})["'`]\s*\)"#).unwrap()
});

/// Column names that make readable rows a real data exposure.
pub const SENSITIVE: &[&str] = &[
    "email",
    "password",
    "pass_hash",
    "phone",
    "address",
    "token",
    "secret",
    "ssn",
    "birth",
    "dob",
    "salary",
    "iban",
    "card",
    "credit",
    "api_key",
    "apikey",
    "private",
    "passport",
    "tax",
    "national_id",
    "ip_address",
];

pub fn is_sensitive(column: &str) -> bool {
    let c = column.to_ascii_lowercase();
    SENSITIVE.iter().any(|s| c.contains(s))
}

/// Decoded claims of a Supabase JWT key.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims {
    pub role: String,
    pub project_ref: Option<String>,
    pub issuer: Option<String>,
}

pub fn decode_jwt(token: &str) -> Option<Claims> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    Some(Claims {
        role: v.get("role")?.as_str()?.to_string(),
        project_ref: v.get("ref").and_then(|r| r.as_str()).map(str::to_string),
        issuer: v.get("iss").and_then(|r| r.as_str()).map(str::to_string),
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum KeyKind {
    Anon,
    ServiceRole,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Key {
    pub value: String,
    pub kind: KeyKind,
    pub project_ref: Option<String>,
    pub jwt: bool,
    pub source: Url,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Project {
    pub url: Url,
    pub anon: Option<Key>,
    pub service: Option<Key>,
    pub tables: BTreeSet<String>,
}

fn keys_in(src: &Source<'_>) -> Vec<Key> {
    let mut out = Vec::new();
    for m in JWT.find_iter(src.content) {
        if let Some(c) = decode_jwt(m.as_str()) {
            let supabase = c.issuer.as_deref().is_some_and(|i| i.contains("supabase"))
                || c.project_ref.is_some();
            let kind = match c.role.as_str() {
                "anon" => KeyKind::Anon,
                "service_role" => KeyKind::ServiceRole,
                _ => continue,
            };
            if supabase {
                out.push(Key {
                    value: m.as_str().into(),
                    kind,
                    project_ref: c.project_ref,
                    jwt: true,
                    source: src.url.clone(),
                });
            }
        }
    }
    for m in PUBLISHABLE.find_iter(src.content) {
        out.push(Key {
            value: m.as_str().into(),
            kind: KeyKind::Anon,
            project_ref: None,
            jwt: false,
            source: src.url.clone(),
        });
    }
    for m in SECRET_KEY.find_iter(src.content) {
        out.push(Key {
            value: m.as_str().into(),
            kind: KeyKind::ServiceRole,
            project_ref: None,
            jwt: false,
            source: src.url.clone(),
        });
    }
    out
}

/// Supabase projects referenced by the sources, with their keys and tables.
pub fn discover(sources: &[Source<'_>]) -> Vec<Project> {
    let mut urls: Vec<Url> = Vec::new();
    let mut keys: Vec<Key> = Vec::new();
    let mut tables = BTreeSet::new();
    let mut explicit: Vec<(Url, String)> = Vec::new();
    for src in sources {
        for c in CREATE_CLIENT.captures_iter(src.content) {
            if let Ok(u) = Url::parse(&c[1]) {
                explicit.push((u.clone(), c[2].to_string()));
                urls.push(u);
            }
        }
        for m in PROJECT_URL.find_iter(src.content) {
            if let Ok(u) = Url::parse(m.as_str()) {
                urls.push(u);
            }
        }
        for c in URL_ASSIGN.captures_iter(src.content) {
            if let Ok(u) = Url::parse(&c[1]) {
                urls.push(u);
            }
        }
        keys.extend(keys_in(src));
        for c in FROM_TABLE.captures_iter(src.content) {
            tables.insert(c[1].to_string());
        }
    }
    let mut seen = BTreeSet::new();
    urls.retain(|u| seen.insert(u.as_str().trim_end_matches('/').to_string()));

    urls.into_iter()
        .map(|url| {
            let host_ref = url
                .host_str()
                .and_then(|h| {
                    h.strip_suffix(".supabase.co")
                        .or_else(|| h.strip_suffix(".supabase.in"))
                })
                .map(str::to_string);
            let matches = |k: &Key| match (&k.project_ref, &host_ref) {
                (Some(r), Some(h)) => r == h,
                _ => true,
            };
            let explicit_key = explicit
                .iter()
                .find(|(u, _)| u == &url)
                .and_then(|(_, k)| keys.iter().find(|x| &x.value == k).cloned());
            let anon = explicit_key
                .filter(|k| k.kind == KeyKind::Anon)
                .or_else(|| {
                    keys.iter()
                        .find(|k| k.kind == KeyKind::Anon && matches(k))
                        .cloned()
                });
            let service = keys
                .iter()
                .find(|k| k.kind == KeyKind::ServiceRole && matches(k))
                .cloned();
            Project {
                url,
                anon,
                service,
                tables: tables.clone(),
            }
        })
        .collect()
}

fn rest(project: &Url, path: &str) -> Option<Url> {
    Url::parse(&format!("{}{path}", project.as_str().trim_end_matches('/'))).ok()
}

fn with_key(req: Request, key: &Key) -> Request {
    let req = req.header("apikey", key.value.clone());
    if key.jwt {
        req.header("Authorization", format!("Bearer {}", key.value))
    } else {
        req
    }
}

/// Table names from the PostgREST OpenAPI document.
pub fn tables_from_openapi(body: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let mut out = BTreeSet::new();
    if let Some(defs) = v.get("definitions").and_then(|d| d.as_object()) {
        out.extend(defs.keys().cloned());
    }
    if let Some(paths) = v.get("paths").and_then(|p| p.as_object()) {
        for p in paths.keys() {
            let name = p.trim_start_matches('/');
            if !name.is_empty() && !name.starts_with("rpc/") && !name.contains('/') {
                out.insert(name.to_string());
            }
        }
    }
    out.into_iter().collect()
}

fn key_curl(key: &Key, project: &Url, path: &str) -> String {
    let grep = if key.jwt {
        "eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"
    } else if key.kind == KeyKind::Anon {
        "sb_publishable_[A-Za-z0-9_-]+"
    } else {
        "sb_secret_[A-Za-z0-9_-]+"
    };
    let auth = if key.jwt {
        " -H \"Authorization: Bearer $KEY\""
    } else {
        ""
    };
    format!(
        "KEY=$(curl -s {} | grep -oE '{grep}' | head -1); curl -s {} -H \"apikey: $KEY\"{auth}",
        crate::util::shell_quote(key.source.as_str()),
        crate::util::shell_quote(&format!("{}{path}", project.as_str().trim_end_matches('/'))),
    )
}

#[async_trait]
impl Check for Supabase {
    fn id(&self) -> &'static str {
        "supabase"
    }
    fn name(&self) -> &'static str {
        "Supabase RLS"
    }
    fn description(&self) -> &'static str {
        "Supabase tables readable with the public anon key (RLS tested with a read-only select), exposed service_role keys"
    }

    async fn run(&self, ctx: &ScanContext) -> anyhow::Result<()> {
        let projects = discover(&ctx.sources());
        for p in projects {
            ctx.events.info(format!(
                "Supabase project {} (anon key: {}, {} tables referenced in code)",
                p.url,
                if p.anon.is_some() {
                    "found"
                } else {
                    "not found"
                },
                p.tables.len()
            ));
            if let Some(service) = &p.service {
                check_service_key(ctx, &p, service).await;
            }
            if let Some(anon) = &p.anon
                && ctx.config.backend_probes
            {
                check_rls(ctx, &p, anon).await;
            }
        }
        Ok(())
    }
}

async fn check_service_key(ctx: &ScanContext, p: &Project, key: &Key) {
    let masked = crate::util::mask(&key.value);
    let path = "/auth/v1/admin/users?per_page=1";
    let verified = if ctx.config.backend_probes {
        match rest(&p.url, path) {
            Some(u) => match ctx
                .client
                .send_external(&with_key(Request::get(u), key))
                .await
            {
                Ok(r) if r.status == 200 && r.body.trim_start().starts_with('{') => Some(true),
                Ok(r) if r.status == 401 || r.status == 403 => Some(false),
                _ => None,
            },
            None => None,
        }
    } else {
        None
    };
    if verified == Some(false) {
        return;
    }
    let b = Finding::builder(
        "supabase.service-key",
        "Supabase service_role key exposed in client code",
        Location { url: key.source.to_string(), method: "GET".into(), parameter: None },
    )
    .severity(Severity::Critical)
    .fingerprint(key.value.clone())
    .observe(format!("service_role key `{masked}` found in {}", key.source))
    .description("The service_role key bypasses Row Level Security entirely. Anyone who opens the site can read, change and delete every row and every user.")
    .remediation("Rotate the service_role key in the Supabase dashboard immediately and only use it in server-side code.")
    .curl(key_curl(key, &p.url, path))
    .cwe(798)
    .reference("https://supabase.com/docs/guides/api/api-keys");
    ctx.report(match verified {
        Some(true) => b
            .confidence(Confidence::Confirmed)
            .summary(format!("The service_role key `{masked}` is live: the read-only admin user listing of {} accepted it.", p.url))
            .build(),
        _ => b
            .confidence(Confidence::Unverified)
            .summary(format!("A service_role key `{masked}` for {} is in the bundle; it was not verified.", p.url))
            .build(),
    });
}

async fn check_rls(ctx: &ScanContext, p: &Project, anon: &Key) {
    let mut tables: BTreeSet<String> = p.tables.clone();
    if let Some(u) = rest(&p.url, "/rest/v1/")
        && let Ok(r) = ctx
            .client
            .send_external(&with_key(Request::get(u), anon))
            .await
        && r.status == 200
    {
        tables.extend(tables_from_openapi(&r.body));
    }
    let tables: Vec<String> = tables.into_iter().take(MAX_TABLES).collect();
    ctx.progress.add_work(tables.len() as u64);
    for t in tables {
        let path = format!("/rest/v1/{t}?select=*&limit=1");
        let Some(u) = rest(&p.url, &path) else {
            continue;
        };
        let resp = ctx
            .client
            .send_external(&with_key(Request::get(u.clone()), anon))
            .await;
        ctx.progress.done(1);
        let Ok(resp) = resp else { continue };
        if resp.status != 200 {
            continue;
        }
        let Ok(serde_json::Value::Array(rows)) =
            serde_json::from_str::<serde_json::Value>(&resp.body)
        else {
            continue;
        };
        // An empty array may mean RLS works or the table is empty: no claim.
        let Some(first) = rows.first().and_then(|r| r.as_object()) else {
            continue;
        };
        let columns: Vec<String> = first.keys().cloned().collect();
        let sensitive: Vec<&String> = columns.iter().filter(|c| is_sensitive(c)).collect();
        let loc = Location {
            url: u.to_string(),
            method: "GET".into(),
            parameter: None,
        };
        let b = Finding::builder(
            "supabase.rls",
            if sensitive.is_empty() {
                format!("Supabase table `{t}` is readable by anyone")
            } else {
                format!("Supabase table `{t}` leaks sensitive data to anyone (RLS not enforced)")
            },
            loc,
        )
        .fingerprint(t.clone())
        .observe(format!(
            "GET {u} with the public anon key → 200 with {} row(s)",
            rows.len()
        ))
        .observe(format!("columns: {}", columns.join(", ")))
        .curl(key_curl(anon, &p.url, &path))
        .cwe(284)
        .reference("https://supabase.com/docs/guides/database/postgres/row-level-security");
        let f = if sensitive.is_empty() {
            // Might be intentionally public (e.g. blog posts): informational.
            b.hardening()
                .severity(Severity::Info)
                .summary(format!("The anon key can read rows of `{t}` (columns: {}). Make sure this table is meant to be public.", columns.join(", ")))
                .description("Rows are returned to unauthenticated visitors. That is fine for public content, and a data leak otherwise.")
                .remediation("If this table is not public, enable RLS (`alter table ... enable row level security`) and add policies that restrict reads.")
                .build()
        } else {
            let names: Vec<&str> = sensitive.iter().map(|s| s.as_str()).collect();
            b.severity(if names.iter().any(|n| n.contains("password") || n.contains("token") || n.contains("secret")) {
                Severity::Critical
            } else {
                Severity::High
            })
            .confidence(Confidence::Confirmed)
            .summary(format!(
                "Anyone with the public anon key can read `{t}`, including {}: a read-only `select … limit=1` returned a row.",
                names.join(", ")
            ))
            .description("Row Level Security is disabled or has a permissive policy, so every visitor can download this table through the Supabase REST API.")
            .remediation("Enable RLS on the table and add policies so users can only read their own rows (e.g. `using (auth.uid() = user_id)`).")
            .build()
        };
        ctx.report(f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwt(claims: &str) -> String {
        let e = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!(
            "{}.{}.{}",
            e(r#"{"alg":"HS256","typ":"JWT"}"#),
            e(claims),
            e("signature-bytes-here")
        )
    }

    #[test]
    fn decodes_keys() {
        let c = decode_jwt(&jwt(
            r#"{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon"}"#,
        ))
        .unwrap();
        assert_eq!(c.role, "anon");
        assert_eq!(c.project_ref.as_deref(), Some("abcdefghijklmnopqrst"));
        assert!(decode_jwt("not.a.jwt").is_none());
    }

    #[test]
    fn discovers_project_keys_and_tables() {
        let anon = jwt(r#"{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon"}"#);
        let service =
            jwt(r#"{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"service_role"}"#);
        let js = format!(
            r#"const s = createClient("https://abcdefghijklmnopqrst.supabase.co", "{anon}");
               s.from("profiles").select("*"); s.from('orders').select();
               const admin = "{service}";"#
        );
        let u = Url::parse("https://app.test/a.js").unwrap();
        let p = discover(&[Source {
            url: &u,
            kind: "script",
            content: &js,
        }]);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].anon.as_ref().unwrap().value, anon);
        assert_eq!(p[0].service.as_ref().unwrap().kind, KeyKind::ServiceRole);
        assert_eq!(
            p[0].tables.iter().cloned().collect::<Vec<_>>(),
            vec!["orders", "profiles"]
        );
    }

    #[test]
    fn openapi_tables() {
        let doc =
            r#"{"paths":{"/":{},"/profiles":{},"/rpc/do_thing":{}},"definitions":{"orders":{}}}"#;
        assert_eq!(tables_from_openapi(doc), vec!["orders", "profiles"]);
    }

    #[test]
    fn sensitivity() {
        assert!(is_sensitive("email"));
        assert!(is_sensitive("user_password_hash"));
        assert!(!is_sensitive("title"));
    }
}
