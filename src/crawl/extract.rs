//! Pure extraction functions: HTML links/forms/scripts and API calls in JS.

use crate::sitemap::{Form, FormField};
use regex::Regex;
use scraper::{Html, Selector};
use std::sync::LazyLock;
use url::Url;

#[derive(Debug, Default, Clone)]
pub struct HtmlExtract {
    pub links: Vec<Url>,
    pub forms: Vec<Form>,
    pub script_srcs: Vec<Url>,
    pub inline_scripts: Vec<String>,
}

fn sel(s: &str) -> Selector {
    Selector::parse(s).expect("static selector")
}

static A: LazyLock<Selector> = LazyLock::new(|| sel("a[href], area[href]"));
static FRAMES: LazyLock<Selector> = LazyLock::new(|| sel("iframe[src], frame[src]"));
static FORMS: LazyLock<Selector> = LazyLock::new(|| sel("form"));
static FIELDS: LazyLock<Selector> = LazyLock::new(|| sel("input, textarea, select"));
static OPTION: LazyLock<Selector> = LazyLock::new(|| sel("option"));
static SCRIPTS: LazyLock<Selector> = LazyLock::new(|| sel("script"));
static BASE: LazyLock<Selector> = LazyLock::new(|| sel("base[href]"));
static META_REFRESH: LazyLock<Selector> = LazyLock::new(|| sel("meta[http-equiv]"));
static MODULE_PRELOAD: LazyLock<Selector> = LazyLock::new(|| {
    sel(r#"link[rel="modulepreload"][href], link[rel="preload"][as="script"][href]"#)
});

fn resolve(base: &Url, href: &str) -> Option<Url> {
    let href = href.trim();
    if href.is_empty()
        || href.starts_with('#')
        || href.to_ascii_lowercase().starts_with("javascript:")
        || href.to_ascii_lowercase().starts_with("mailto:")
        || href.to_ascii_lowercase().starts_with("tel:")
        || href.to_ascii_lowercase().starts_with("data:")
    {
        return None;
    }
    let mut u = base.join(href).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.set_fragment(None);
    Some(u)
}

/// The URL from a `<meta http-equiv="refresh" content="0; url=...">` value.
pub fn meta_refresh_target(content: &str) -> Option<&str> {
    let lower = content.to_ascii_lowercase();
    let idx = lower.find("url")?;
    let rest = content[idx + 3..].trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    let rest = rest.trim_matches(|c| c == '\'' || c == '"');
    (!rest.is_empty()).then_some(rest)
}

pub fn extract_html(page_url: &Url, body: &str) -> HtmlExtract {
    let doc = Html::parse_document(body);
    let base = doc
        .select(&BASE)
        .next()
        .and_then(|b| b.value().attr("href"))
        .and_then(|h| page_url.join(h).ok())
        .unwrap_or_else(|| page_url.clone());
    let mut out = HtmlExtract::default();

    for el in doc.select(&A).chain(doc.select(&FRAMES)) {
        let attr = el.value().attr("href").or_else(|| el.value().attr("src"));
        if let Some(u) = attr.and_then(|h| resolve(&base, h)) {
            out.links.push(u);
        }
    }
    for el in doc.select(&META_REFRESH) {
        if el
            .value()
            .attr("http-equiv")
            .is_some_and(|v| v.eq_ignore_ascii_case("refresh"))
            && let Some(u) = el
                .value()
                .attr("content")
                .and_then(meta_refresh_target)
                .and_then(|t| resolve(&base, t))
        {
            out.links.push(u);
        }
    }
    for el in doc.select(&SCRIPTS) {
        match el.value().attr("src") {
            Some(src) => {
                if let Some(u) = resolve(&base, src) {
                    out.script_srcs.push(u);
                }
            }
            None => {
                let ty = el.value().attr("type").unwrap_or("").to_ascii_lowercase();
                if ty.is_empty() || ty.contains("javascript") || ty == "module" {
                    let text: String = el.text().collect();
                    if !text.trim().is_empty() {
                        out.inline_scripts.push(text);
                    }
                }
            }
        }
    }
    for el in doc.select(&MODULE_PRELOAD) {
        if let Some(u) = el.value().attr("href").and_then(|h| resolve(&base, h)) {
            out.script_srcs.push(u);
        }
    }
    for form in doc.select(&FORMS) {
        let action = form
            .value()
            .attr("action")
            .filter(|a| !a.trim().is_empty())
            .and_then(|a| resolve(&base, a))
            .unwrap_or_else(|| page_url.clone());
        let method = form
            .value()
            .attr("method")
            .unwrap_or("GET")
            .trim()
            .to_ascii_uppercase();
        let method = if method == "POST" { "POST" } else { "GET" };
        let mut fields = Vec::new();
        for f in form.select(&FIELDS) {
            let v = f.value();
            let Some(name) = v.attr("name") else { continue };
            let kind = match v.name() {
                "textarea" => "textarea".to_string(),
                "select" => "select".to_string(),
                _ => v.attr("type").unwrap_or("text").to_ascii_lowercase(),
            };
            let value = match v.name() {
                "textarea" => f.text().collect::<String>(),
                "select" => f
                    .select(&OPTION)
                    .find_map(|o| {
                        o.value()
                            .attr("value")
                            .map(str::to_string)
                            .or_else(|| Some(o.text().collect::<String>()))
                    })
                    .unwrap_or_default(),
                _ => v.attr("value").unwrap_or("").to_string(),
            };
            if (kind == "checkbox" || kind == "radio")
                && fields.iter().any(|x: &FormField| x.name == name)
            {
                continue;
            }
            fields.push(FormField {
                name: name.to_string(),
                value,
                kind,
            });
        }
        out.forms.push(Form {
            page: page_url.clone(),
            action,
            method: method.into(),
            fields,
        });
    }
    out
}

/// An API call found in JavaScript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsCall {
    pub method: String,
    pub path: String,
}

static CALLS_COMPAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?x)
        (?:
            \bfetch
          | \baxios(?:\.(?P<m1>get|post|put|patch|delete|head|options))?
          | \$\.(?P<m2>get|post|getJSON|ajax)
          | \bky(?:\.(?P<m3>get|post|put|patch|delete))?
          | \bsuperagent\.(?P<m4>get|post|put|patch|del)
          | \b(?:api|http|client|instance|request|axiosInstance)\.(?P<m5>get|post|put|patch|delete)(?:<[^>]{0,80}>)?
        )
        \s*\(\s*
        ["'`](?P<path>[^"'`\s]{1,300}?)["'`]
        "#,
    )
    .unwrap()
});

static URL_PROP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\burl\s*:\s*["'`](?P<path>/[^"'`\s]{1,300}?)["'`]"#).unwrap());

static API_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"["'`](?P<path>/(?:api|v[0-9]|graphql|rest|rpc|_next/data|auth)(?:[/?][^"'`\s<>]{0,200})?)["'`]"#,
    )
    .unwrap()
});

static ABS_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`](?P<path>https?://[^"'`\s<>\\]{4,300})["'`]"#).unwrap());

static METHOD_OPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]"#).unwrap()
});

static SOURCE_MAP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*//[#@]\s*sourceMappingURL=(\S+)\s*$").unwrap());

fn clean_path(p: &str) -> Option<String> {
    // Cut template expressions: `/api/users/${id}` -> `/api/users/`.
    let p = p.split("${").next().unwrap_or(p);
    if p.is_empty() || p == "/" {
        return None;
    }
    if !(p.starts_with('/') || p.starts_with("http://") || p.starts_with("https://")) {
        return None;
    }
    if p.starts_with("//") {
        return None;
    }
    // Route patterns such as `/users/:id` or `/items/{id}` are not URLs.
    if p.contains("/:") || p.contains('{') || p.contains('*') {
        return None;
    }
    Some(p.to_string())
}

/// Find API calls in a JavaScript source.
pub fn extract_js_calls(js: &str) -> Vec<JsCall> {
    let mut out: Vec<JsCall> = Vec::new();
    let mut push = |method: String, path: String| {
        if !out.iter().any(|c| c.method == method && c.path == path) {
            out.push(JsCall { method, path });
        }
    };
    for c in CALLS_COMPAT.captures_iter(js) {
        let Some(path) = clean_path(&c["path"]) else {
            continue;
        };
        let explicit = ["m1", "m2", "m3", "m4", "m5"]
            .iter()
            .find_map(|g| c.name(g))
            .map(|m| m.as_str().to_ascii_uppercase());
        let method = match explicit.as_deref() {
            Some("GETJSON") | Some("AJAX") => "GET".to_string(),
            Some("DEL") => "DELETE".to_string(),
            Some(m) => m.to_string(),
            None => {
                // fetch(url, { method: "POST" }): look a little ahead.
                let end = c.get(0).unwrap().end();
                let window_end = crate::util::floor_char_boundary(js, end + 300);
                METHOD_OPT
                    .captures(&js[end..window_end])
                    .map(|m| m[1].to_ascii_uppercase())
                    .unwrap_or_else(|| "GET".into())
            }
        };
        push(method, path);
    }
    for re in [&*URL_PROP, &*API_LITERAL, &*ABS_URL] {
        for c in re.captures_iter(js) {
            if let Some(path) = clean_path(&c["path"]) {
                push("GET".into(), path);
            }
        }
    }
    out
}

/// The `sourceMappingURL` of a script, if any (data: URLs are ignored).
pub fn source_map_url(js: &str) -> Option<String> {
    SOURCE_MAP
        .captures_iter(js)
        .last()
        .map(|c| c[1].to_string())
        .filter(|u| !u.starts_with("data:"))
}

/// The `sourcesContent` of a source map, joined.
pub fn source_map_sources(map_json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(map_json).ok()?;
    let arr = v.get("sourcesContent")?.as_array()?;
    let joined: Vec<&str> = arr.iter().filter_map(|s| s.as_str()).collect();
    (!joined.is_empty()).then(|| joined.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn html_links_forms_scripts() {
        let html = r#"
        <html><head><base href="/app/"><script src="main.js"></script>
        <script>window.cfg = {a: 1}</script>
        <script type="application/ld+json">{"x":1}</script>
        <meta http-equiv="refresh" content="5; url=/next">
        </head><body>
        <a href="page?id=1#top">x</a><a href="javascript:void(0)">j</a>
        <a href="mailto:a@b.c">m</a><a href="https://other.test/">o</a>
        <form action="/search" method="get"><input name="q" value="hi"><input type="submit" name="go"></form>
        <form method="POST"><textarea name="body">t</textarea>
          <select name="sort"><option value="asc">A</option></select>
          <input type="radio" name="r" value="1"><input type="radio" name="r" value="2"></form>
        </body></html>"#;
        let ex = extract_html(&u("http://a.test/start"), html);
        let links: Vec<String> = ex.links.iter().map(|l| l.to_string()).collect();
        assert!(links.contains(&"http://a.test/app/page?id=1".to_string()));
        assert!(links.contains(&"https://other.test/".to_string()));
        assert!(links.contains(&"http://a.test/next".to_string()));
        assert_eq!(links.len(), 3);
        assert_eq!(ex.script_srcs, vec![u("http://a.test/app/main.js")]);
        assert_eq!(ex.inline_scripts.len(), 1);
        assert_eq!(ex.forms.len(), 2);
        assert_eq!(ex.forms[0].action, u("http://a.test/search"));
        assert_eq!(ex.forms[0].method, "GET");
        assert_eq!(ex.forms[1].method, "POST");
        assert_eq!(ex.forms[1].action, u("http://a.test/start"));
        let f = &ex.forms[1].fields;
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].value, "t");
        assert_eq!(f[1].value, "asc");
    }

    #[test]
    fn js_calls() {
        let js = r#"
          fetch("/api/users?limit=10").then(r => r.json());
          fetch('/api/login', { method: 'POST', body: x });
          axios.post("/api/orders", data); axios.get(`/api/items/${id}`);
          const r = await api.get("/v1/profile");
          $.getJSON("/rest/stats");
          const routes = {path: "/users/:id"};
          const u = "https://cdn.other.test/lib.js";
          $.ajax({ url: "/legacy/endpoint", type: "GET" });
          fetch("relative/thing");
        "#;
        let calls = extract_js_calls(js);
        let has = |m: &str, p: &str| calls.iter().any(|c| c.method == m && c.path == p);
        assert!(has("GET", "/api/users?limit=10"), "{calls:?}");
        assert!(has("POST", "/api/login"));
        assert!(has("POST", "/api/orders"));
        assert!(has("GET", "/api/items/"));
        assert!(has("GET", "/v1/profile"));
        assert!(has("GET", "/rest/stats"));
        assert!(has("GET", "https://cdn.other.test/lib.js"));
        assert!(has("GET", "/legacy/endpoint"));
        assert!(!calls.iter().any(|c| c.path.contains(":id")));
        assert!(!calls.iter().any(|c| c.path.contains("relative")));
    }

    #[test]
    fn source_maps() {
        assert_eq!(
            source_map_url("var a=1;\n//# sourceMappingURL=main.js.map\n"),
            Some("main.js.map".into())
        );
        assert_eq!(
            source_map_url("//# sourceMappingURL=data:application/json;base64,xx"),
            None
        );
        let map =
            r#"{"version":3,"sources":["a.ts"],"sourcesContent":["const k = 1;","const j = 2;"]}"#;
        assert_eq!(
            source_map_sources(map).unwrap(),
            "const k = 1;\nconst j = 2;"
        );
    }

    #[test]
    fn meta_refresh_parsing() {
        assert_eq!(
            meta_refresh_target("0; url=https://x.test/"),
            Some("https://x.test/")
        );
        assert_eq!(meta_refresh_target("0;URL='/a'"), Some("/a"));
        assert_eq!(meta_refresh_target("5"), None);
    }
}
