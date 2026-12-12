//! Firebase: open Realtime Database and Firestore reads.
//!
//! The project id and database URL come from the `firebaseConfig` object in
//! the target's bundle. Realtime Database is read with `/.json?shallow=true`
//! (top-level keys only) and Firestore collections with `pageSize=1`, both
//! unauthenticated, as any visitor could. Data coming back proves the
//! security rules allow public reads. Nothing is written.

use super::{Check, ScanContext, Source};
use crate::finding::{Confidence, Finding, Location, Severity};
use crate::http::Request;
use async_trait::async_trait;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use url::Url;

pub struct Firebase;

static DB_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"databaseURL["']?\s*:\s*["'`](https?://[^"'`\s]+)["'`]"#).unwrap()
});
static RTDB_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"https://[a-z0-9-]+(?:-default-rtdb)?(?:\.firebaseio\.com|\.[a-z0-9-]+\.firebasedatabase\.app)").unwrap()
});
static PROJECT_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"projectId["']?\s*:\s*["'`]([a-z0-9][a-z0-9-]{3,38}[a-z0-9])["'`]"#).unwrap()
});
static API_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"apiKey["']?\s*:\s*["'`](AIza[0-9A-Za-z_-]{35})["'`]"#).unwrap());
static COLLECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\bcollection\(\s*[A-Za-z_$][\w$.]*\s*,\s*|\.collection\(\s*)["'`]([A-Za-z0-9_-]{1,64})["'`]"#).unwrap()
});

/// Collections tried even when none are referenced in code.
const COMMON_COLLECTIONS: &[&str] = &["users", "profiles", "orders", "messages", "customers"];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FirebaseConfig {
    pub project_ids: BTreeSet<String>,
    pub database_urls: BTreeSet<String>,
    pub api_key: Option<String>,
    pub collections: BTreeSet<String>,
    pub source: Option<Url>,
}

pub fn discover(sources: &[Source<'_>]) -> FirebaseConfig {
    let mut c = FirebaseConfig::default();
    for s in sources {
        // `projectId` alone is too generic; require a Firebase marker.
        let lower = s.content.to_ascii_lowercase();
        if !lower.contains("firebase") && !s.content.contains("AIza") {
            continue;
        }
        let before = (c.project_ids.len(), c.database_urls.len());
        for m in DB_URL.captures_iter(s.content) {
            c.database_urls
                .insert(m[1].trim_end_matches('/').to_string());
        }
        for m in RTDB_HOST.find_iter(s.content) {
            c.database_urls.insert(m.as_str().to_string());
        }
        for m in PROJECT_ID.captures_iter(s.content) {
            c.project_ids.insert(m[1].to_string());
        }
        if c.api_key.is_none() {
            c.api_key = API_KEY.captures(s.content).map(|m| m[1].to_string());
        }
        for m in COLLECTION.captures_iter(s.content) {
            c.collections.insert(m[1].to_string());
        }
        if c.source.is_none() && (c.project_ids.len(), c.database_urls.len()) != before {
            c.source = Some(s.url.clone());
        }
    }
    if c.database_urls.is_empty() {
        for p in &c.project_ids {
            c.database_urls
                .insert(format!("https://{p}-default-rtdb.firebaseio.com"));
        }
    }
    c
}

fn top_keys(v: &serde_json::Value) -> Vec<String> {
    v.as_object()
        .map(|o| o.keys().take(15).cloned().collect())
        .unwrap_or_default()
}

#[async_trait]
impl Check for Firebase {
    fn id(&self) -> &'static str {
        "firebase"
    }
    fn name(&self) -> &'static str {
        "Firebase open reads"
    }
    fn description(&self) -> &'static str {
        "Firebase Realtime Database and Firestore readable without authentication (read-only probes)"
    }

    async fn run(&self, ctx: &ScanContext) -> anyhow::Result<()> {
        let cfg = discover(&ctx.sources());
        if cfg.project_ids.is_empty() && cfg.database_urls.is_empty() {
            return Ok(());
        }
        ctx.events.info(format!(
            "Firebase config found: projects {:?}, databases {:?}",
            cfg.project_ids, cfg.database_urls
        ));
        if !ctx.config.backend_probes {
            return Ok(());
        }
        for db in &cfg.database_urls {
            check_rtdb(ctx, db).await;
        }
        let mut collections = cfg.collections.clone();
        collections.extend(COMMON_COLLECTIONS.iter().map(|s| s.to_string()));
        for pid in &cfg.project_ids {
            for col in collections.iter().take(30) {
                check_firestore(ctx, pid, col, cfg.api_key.as_deref()).await;
            }
        }
        Ok(())
    }
}

async fn check_rtdb(ctx: &ScanContext, db: &str) {
    let Ok(url) = Url::parse(&format!("{db}/.json?shallow=true")) else {
        return;
    };
    let req = Request::get(url.clone());
    let Ok(resp) = ctx.client.send_external(&req).await else {
        return;
    };
    if resp.status != 200 {
        return;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp.body) else {
        return;
    };
    if v.is_null() {
        return; // readable but empty: nothing exposed yet
    }
    let keys = top_keys(&v);
    ctx.report(
        Finding::builder(
            "firebase.rtdb-open",
            "Firebase Realtime Database is readable without authentication",
            Location { url: url.to_string(), method: "GET".into(), parameter: None },
        )
        .severity(Severity::High)
        .confidence(Confidence::Confirmed)
        .summary(format!(
            "An unauthenticated read of {db}/.json returned data (top-level keys: {}).",
            if keys.is_empty() { "a scalar value".into() } else { keys.join(", ") }
        ))
        .observe(format!("GET {url} → 200 with JSON data, no credentials sent"))
        .description("The database rules allow public reads (`\".read\": true`), so anyone can download the whole database.")
        .remediation("Change the Realtime Database rules so reads require `auth != null` and are scoped per user.")
        .curl(format!("curl -s {}", crate::util::shell_quote(url.as_str())))
        .cwe(284)
        .reference("https://firebase.google.com/docs/database/security")
        .build(),
    );
}

async fn check_firestore(
    ctx: &ScanContext,
    project: &str,
    collection: &str,
    api_key: Option<&str>,
) {
    let base = ctx.config.endpoints.firestore.trim_end_matches('/');
    let mut raw = format!(
        "{base}/v1/projects/{project}/databases/(default)/documents/{collection}?pageSize=1"
    );
    if let Some(k) = api_key {
        raw.push_str(&format!("&key={k}"));
    }
    let Ok(url) = Url::parse(&raw) else { return };
    let Ok(resp) = ctx.client.send_external(&Request::get(url.clone())).await else {
        return;
    };
    if resp.status != 200 {
        return;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp.body) else {
        return;
    };
    let Some(doc) = v
        .get("documents")
        .and_then(|d| d.as_array())
        .and_then(|d| d.first())
    else {
        return;
    };
    let fields: Vec<String> = doc
        .get("fields")
        .and_then(|f| f.as_object())
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    let sensitive: Vec<&String> = fields
        .iter()
        .filter(|f| super::supabase::is_sensitive(f))
        .collect();
    let mut shown = url.clone();
    if api_key.is_some() {
        // The web API key is public by design, but keep reports tidy.
        let pairs: Vec<(String, String)> = shown
            .query_pairs()
            .filter(|(k, _)| k != "key")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        shown.query_pairs_mut().clear().extend_pairs(pairs);
    }
    let b = Finding::builder(
        "firebase.firestore-open",
        if sensitive.is_empty() {
            format!("Firestore collection `{collection}` is readable by anyone")
        } else {
            format!("Firestore collection `{collection}` leaks sensitive data to anyone")
        },
        Location {
            url: shown.to_string(),
            method: "GET".into(),
            parameter: None,
        },
    )
    .fingerprint(format!("{project}/{collection}"))
    .observe(format!(
        "GET {shown} without credentials → 200 with a document"
    ))
    .observe(format!("fields: {}", fields.join(", ")))
    .curl(format!(
        "curl -s {}",
        crate::util::shell_quote(shown.as_str())
    ))
    .cwe(284)
    .reference("https://firebase.google.com/docs/firestore/security/get-started");
    ctx.report(if sensitive.is_empty() {
        b.hardening()
            .severity(Severity::Info)
            .summary(format!("Unauthenticated reads of `{collection}` return documents (fields: {}). Make sure it is meant to be public.", fields.join(", ")))
            .description("Documents are returned to unauthenticated visitors. Fine for public content, a leak otherwise.")
            .remediation("Restrict the Firestore rules for this collection (`allow read: if request.auth != null && ...`).")
            .build()
    } else {
        b.severity(Severity::High)
            .confidence(Confidence::Confirmed)
            .summary(format!(
                "Firestore rules allow anyone to read `{collection}`, including {}: an unauthenticated `pageSize=1` list returned a document.",
                sensitive.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ))
            .description("The security rules allow public reads of this collection.")
            .remediation("Restrict the Firestore rules (`allow read: if request.auth != null && request.auth.uid == resource.data.uid`).")
            .build()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_config() {
        let js = r#"const firebaseConfig = { apiKey: "AIzaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW", authDomain: "demo-app.firebaseapp.com",
            databaseURL: "https://demo-app-default-rtdb.firebaseio.com", projectId: "demo-app" };
            const q = collection(db, "users"); db.collection('orders').get();"#;
        let u = Url::parse("https://a.test/x.js").unwrap();
        let c = discover(&[Source {
            url: &u,
            kind: "script",
            content: js,
        }]);
        assert!(c.project_ids.contains("demo-app"));
        assert!(
            c.database_urls
                .contains("https://demo-app-default-rtdb.firebaseio.com")
        );
        assert_eq!(
            c.api_key.as_deref(),
            Some("AIzaSyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW")
        );
        assert_eq!(
            c.collections.iter().cloned().collect::<Vec<_>>(),
            vec!["orders", "users"]
        );
    }

    #[test]
    fn generic_project_id_is_ignored() {
        let u = Url::parse("https://a.test/x.js").unwrap();
        let c = discover(&[Source {
            url: &u,
            kind: "script",
            content: r#"sentry({projectId:"my-proj-1"})"#,
        }]);
        assert!(c.project_ids.is_empty());
    }

    #[test]
    fn project_without_db_url_gets_default() {
        let js =
            r#"initializeApp({projectId:"my-proj-1", authDomain: "my-proj-1.firebaseapp.com"})"#;
        let u = Url::parse("https://a.test/x.js").unwrap();
        let c = discover(&[Source {
            url: &u,
            kind: "script",
            content: js,
        }]);
        assert!(
            c.database_urls
                .contains("https://my-proj-1-default-rtdb.firebaseio.com")
        );
    }
}
