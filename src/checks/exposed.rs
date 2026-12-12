//! Exposed `.git` repositories and `.env` files, confirmed by content
//! signature (never by status code alone, so SPA catch-all routes and soft
//! 404 pages cannot produce false alarms).

use super::{Check, ScanContext};
use crate::finding::{Finding, Location, Severity};
use crate::http::Request;
use async_trait::async_trait;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use url::Url;

pub struct ExposedFiles;

const ENV_FILES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.backup",
];

static GIT_HEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(ref: refs/[A-Za-z0-9._/\-]+|[0-9a-f]{40}|[0-9a-f]{64})$").unwrap()
});
static ENV_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*=\s*(.*)$"#).unwrap()
});

#[async_trait]
impl Check for ExposedFiles {
    fn id(&self) -> &'static str {
        "exposed-files"
    }
    fn name(&self) -> &'static str {
        "Exposed .git and .env"
    }
    fn description(&self) -> &'static str {
        "Publicly served .git repositories and .env files, verified by file signature"
    }

    async fn run(&self, ctx: &ScanContext) -> anyhow::Result<()> {
        let bases = bases(&ctx.config.target);
        ctx.progress
            .add_work((bases.len() * (1 + ENV_FILES.len())) as u64);
        for base in &bases {
            check_git(ctx, base).await;
            ctx.progress.done(1);
            for name in ENV_FILES {
                check_env(ctx, base, name).await;
                ctx.progress.done(1);
            }
        }
        Ok(())
    }
}

/// The site root plus the target's own directory if it is not the root.
fn bases(target: &Url) -> Vec<Url> {
    let mut out = BTreeSet::new();
    if let Ok(root) = target.join("/") {
        out.insert(root);
    }
    if let Ok(dir) = target.join("./") {
        out.insert(dir);
    }
    out.into_iter().collect()
}

fn looks_like_html(body: &str) -> bool {
    let head = body
        .trim_start()
        .get(..512.min(body.trim_start().len()))
        .unwrap_or("");
    let h = head.to_ascii_lowercase();
    h.starts_with('<') || h.contains("<html") || h.contains("<!doctype")
}

/// True when `body` is a git HEAD file.
pub fn is_git_head(body: &str) -> bool {
    !looks_like_html(body) && GIT_HEAD.is_match(body.trim())
}

/// Parsed `.env` content: `(key, value)` pairs, or `None` if `body` is not
/// an env file.
pub fn parse_env(body: &str) -> Option<Vec<(String, String)>> {
    if looks_like_html(body) || body.contains('\0') {
        return None;
    }
    let mut pairs = Vec::new();
    let mut other = 0usize;
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match ENV_LINE.captures(line) {
            Some(c) => pairs.push((c[1].to_string(), c[2].trim().to_string())),
            None => other += 1,
        }
    }
    // At least two assignments and nothing much else.
    (pairs.len() >= 2 && other * 5 <= pairs.len()).then_some(pairs)
}

fn is_sensitive_key(k: &str) -> bool {
    let k = k.to_ascii_uppercase();
    [
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "TOKEN",
        "KEY",
        "PRIVATE",
        "CREDENTIAL",
        "DATABASE_URL",
        "DSN",
        "AUTH",
    ]
    .iter()
    .any(|w| k.contains(w))
}

async fn check_git(ctx: &ScanContext, base: &Url) {
    let Ok(url) = base.join(".git/HEAD") else {
        return;
    };
    let req = Request::get(url.clone());
    let Ok(resp) = ctx.client.send(&req).await else {
        return;
    };
    if resp.status != 200 || !is_git_head(&resp.body) {
        return;
    }
    let head = resp.body.trim().to_string();
    let mut b = Finding::builder(
        "exposed.git",
        "Git repository is publicly accessible (.git/HEAD)",
        Location {
            url: url.to_string(),
            method: "GET".into(),
            parameter: None,
        },
    )
    .severity(Severity::High)
    .summary(format!("{url} returned a valid git HEAD file: `{head}`"))
    .observe(format!("GET {url} → 200, body matches the .git/HEAD format"))
    .excerpt(head)
    .description("The .git directory is served over HTTP. Attackers can download the repository, including history, source code and any committed secrets.")
    .remediation("Block access to /.git (e.g. `location ~ /\\.git { deny all; }` in nginx) and remove it from the web root; rotate any secrets ever committed.")
    .curl(ctx.client.curl(&req))
    .cwe(538)
    .reference("https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information");
    if let Ok(cfg_url) = base.join(".git/config")
        && let Ok(cfg) = ctx.client.send(&Request::get(cfg_url.clone())).await
        && cfg.status == 200
        && !looks_like_html(&cfg.body)
        && cfg.body.contains("[core]")
    {
        b = b.observe(format!("GET {cfg_url} → 200, contains a [core] section"));
    }
    ctx.report(b.build());
}

async fn check_env(ctx: &ScanContext, base: &Url, name: &str) {
    let Ok(url) = base.join(name) else { return };
    let req = Request::get(url.clone());
    let Ok(resp) = ctx.client.send(&req).await else {
        return;
    };
    if resp.status != 200 || resp.is_html() && resp.header("content-type").is_some() {
        return;
    }
    let Some(pairs) = parse_env(&resp.body) else {
        return;
    };
    let sensitive: Vec<&(String, String)> =
        pairs.iter().filter(|(k, _)| is_sensitive_key(k)).collect();
    let severity = if sensitive.is_empty() {
        Severity::Medium
    } else {
        Severity::Critical
    };
    let mut b = Finding::builder(
        "exposed.env",
        format!("Environment file is publicly accessible ({name})"),
        Location {
            url: url.to_string(),
            method: "GET".into(),
            parameter: None,
        },
    )
    .severity(severity)
    .summary(format!(
        "{url} returned an env file with {} variables ({} look secret)",
        pairs.len(),
        sensitive.len()
    ))
    .description("A dotenv file is served over HTTP. These files usually hold database credentials and API keys.")
    .remediation("Remove the file from the web root, block dotfiles at the web server, and rotate every credential it contained.")
    .curl(ctx.client.curl(&req))
    .cwe(538)
    .fingerprint(name);
    for (k, v) in pairs.iter().take(12) {
        b = b.observe(format!("{k}={}", crate::util::mask(v)));
    }
    if pairs.len() > 12 {
        b = b.observe(format!("… and {} more", pairs.len() - 12));
    }
    ctx.report(b.build());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_head_signature() {
        assert!(is_git_head("ref: refs/heads/main\n"));
        assert!(is_git_head("4b825dc642cb6eb9a060e54bf8d69288fbee4904"));
        assert!(!is_git_head(
            "<!doctype html><html>ref: refs/heads/main</html>"
        ));
        assert!(!is_git_head("Not Found"));
        assert!(!is_git_head("ref: refs/heads/main\n<script>"));
    }

    #[test]
    fn env_signature() {
        let env = "# comment\nDB_HOST=localhost\nDB_PASSWORD=hunter2\nexport API_KEY=\"abc\"\n";
        let p = parse_env(env).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(p[2].0, "API_KEY");
        assert!(parse_env("<!DOCTYPE html><html><body>a=b\nc=d</body></html>").is_none());
        assert!(parse_env("ONLY=one\n").is_none());
        assert!(parse_env("This is prose.\nWith a=b in it.\nAnd more prose\nx=y").is_none());
        assert!(is_sensitive_key("STRIPE_SECRET_KEY"));
        assert!(!is_sensitive_key("NODE_ENV"));
    }

    #[test]
    fn bases_include_subdir() {
        let b = bases(&Url::parse("https://a.test/app/index.html").unwrap());
        let s: Vec<String> = b.iter().map(|u| u.to_string()).collect();
        assert_eq!(s, vec!["https://a.test/", "https://a.test/app/"]);
    }
}
