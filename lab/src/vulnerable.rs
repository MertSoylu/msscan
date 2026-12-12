//! The vulnerable app. Every route here is a real, deliberately planted bug.

use crate::common::{html, page, redirect, text};
use crate::db::Db;
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use std::collections::HashMap;

type Params = Query<HashMap<String, String>>;

pub fn router() -> Router {
    Router::new()
        .route("/", get(index))
        // --- Reflected XSS ---
        // Raw in HTML text.
        .route("/search", get(xss_search))
        .route("/agent", get(xss_agent))
        // Raw in a double-quoted attribute.
        .route("/profile", get(xss_profile))
        // Raw in a single-quoted JavaScript string.
        .route("/widget", get(xss_widget))
        // Raw in an href (javascript: URL, needs a click).
        .route("/link", get(xss_link))
        // Raw inside <title>.
        .route("/title", get(xss_title))
        // POST form reflected raw.
        .route("/guestbook", get(guestbook_form).post(guestbook_post))
        // --- SQL injection (real SQLite) ---
        // Numeric, errors shown.
        .route("/product", get(sqli_product))
        // String, errors shown.
        .route("/user", get(sqli_user))
        // Numeric, errors hidden (blind).
        .route("/article", get(sqli_article))
        // Open redirect: Location taken verbatim from `next`.
        .route("/redirect", get(open_redirect))
        // In-scope hop that forwards to the open redirect.
        .route("/hop", get(hop))
        // Open redirect through <meta http-equiv=refresh>.
        .route("/go", get(meta_refresh))
        // Exposed repository and env file.
        .route("/.git/HEAD", get(|| async { text("text/plain", "ref: refs/heads/main\n") }))
        .route(
            "/.git/config",
            get(|| async { text("text/plain", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n") }),
        )
        .route(
            "/.env",
            get(|| async {
                text(
                    "text/plain",
                    "APP_NAME=lab\nNODE_ENV=production\nDB_PASSWORD=correct-horse-battery\nSTRIPE_SECRET_KEY=sk_test_51LabOnlyNotARealKey\n",
                )
            }),
        )
        .merge(crate::vibe::vulnerable())
        .with_state(Db::open())
}

/// Reflected XSS that only answers clients identifying as msscan: a
/// confirmed finding here proves headless Chrome sends msscan's User-Agent.
async fn xss_agent(
    headers: axum::http::HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ua.starts_with("msscan/") {
        return html(page("agent", "<p>Unsupported client.</p>"));
    }
    let q = q.get("q").cloned().unwrap_or_default();
    html(page("agent", &format!("<p>Results for {q}</p>")))
}

async fn index() -> Response {
    let body = r#"<h1>Vulnerable lab</h1><script type="module" src="/assets/app.js"></script><script src="/assets/vendor.js"></script>
<ul>
  <li><a href="/redirect?next=/home">redirect</a></li>
  <li><a href="/hop?to=/home">hop</a></li>
  <li><a href="/go?url=/home">meta refresh</a></li>
  <li><a href="/search?q=hello">search</a></li>
  <li><a href="/agent?q=hello">agent</a></li>
  <li><a href="/profile?name=lab">profile</a></li>
  <li><a href="/widget?cb=init">widget</a></li>
  <li><a href="/link?url=/home">link</a></li>
  <li><a href="/title?t=Lab">title</a></li>
  <li><a href="/guestbook">guestbook</a></li>
  <li><a href="/product?id=1">product</a></li>
  <li><a href="/user?name=alice">user</a></li>
  <li><a href="/article?id=1">article</a></li>
</ul>"#;
    let mut resp = html(page("lab", body));
    resp.headers_mut().insert(
        header::SET_COOKIE,
        "session=lab-session-value-123; Path=/".parse().unwrap(),
    );
    resp.headers_mut()
        .insert(header::SERVER, "lab-server/1.2.3".parse().unwrap());
    resp
}

async fn open_redirect(Query(q): Params) -> Response {
    redirect(q.get("next").map(String::as_str).unwrap_or("/"))
}

async fn hop(Query(q): Params) -> Response {
    let to = q.get("to").cloned().unwrap_or_else(|| "/".into());
    let enc: String = url_encode(&to);
    redirect(&format!("/redirect?next={enc}"))
}

async fn meta_refresh(Query(q): Params) -> impl IntoResponse {
    let url = crate::common::html_escape(q.get("url").map(String::as_str).unwrap_or("/"));
    html(page(
        "redirecting",
        &format!("<meta http-equiv=\"refresh\" content=\"0; url={url}\"><p>Redirecting…</p>"),
    ))
}

pub(crate) fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn q<'a>(q: &'a HashMap<String, String>, k: &str, default: &'a str) -> &'a str {
    q.get(k).map(String::as_str).unwrap_or(default)
}

async fn xss_search(Query(p): Params) -> Response {
    html(page(
        "search",
        &format!("<h1>Search</h1><p>Results for {}</p>", q(&p, "q", "")),
    ))
}

async fn xss_profile(Query(p): Params) -> Response {
    html(page(
        "profile",
        &format!(
            "<form><input type=\"text\" name=\"name\" value=\"{}\"></form>",
            q(&p, "name", "")
        ),
    ))
}

async fn xss_widget(Query(p): Params) -> Response {
    html(page(
        "widget",
        &format!(
            "<div id=\"w\"></div><script>var cb = '{}'; document.getElementById('w').textContent = cb;</script>",
            q(&p, "cb", "")
        ),
    ))
}

async fn xss_link(Query(p): Params) -> Response {
    html(page(
        "link",
        &format!("<a id=\"next\" href=\"{}\">Continue</a>", q(&p, "url", "/")),
    ))
}

async fn xss_title(Query(p): Params) -> Response {
    html(format!(
        "<!doctype html><html><head><title>{}</title></head><body><p>page</p></body></html>",
        q(&p, "t", "")
    ))
}

async fn guestbook_form() -> Response {
    html(page(
        "guestbook",
        "<form method=\"post\" action=\"/guestbook\"><input name=\"author\" value=\"anon\"><textarea name=\"msg\"></textarea><button>Sign</button></form>",
    ))
}

async fn guestbook_post(Form(f): Form<HashMap<String, String>>) -> Response {
    html(page(
        "guestbook",
        &format!(
            "<p>Thanks {}! You wrote:</p><blockquote>{}</blockquote>",
            crate::common::html_escape(q(&f, "author", "")),
            q(&f, "msg", "")
        ),
    ))
}

fn sql_error(e: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        html(page(
            "error",
            &format!(
                "<h1>Database error</h1><pre>SQLite error: {}</pre>",
                crate::common::html_escape(e)
            ),
        )),
    )
        .into_response()
}

fn not_found(what: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        html(page("not found", &format!("<p>{what} not found</p>"))),
    )
        .into_response()
}

async fn sqli_product(State(db): State<Db>, Query(p): Query<HashMap<String, String>>) -> Response {
    let sql = format!(
        "SELECT name, price FROM products WHERE id = {}",
        q(&p, "id", "1")
    );
    match db.run(sql, vec![]).await {
        Ok(rows) if rows.is_empty() => not_found("Product"),
        Ok(rows) => html(page(
            "product",
            &format!("<h1>{}</h1><p>Price: {}</p>", rows[0][0], rows[0][1]),
        )),
        Err(e) => sql_error(&e),
    }
}

async fn sqli_user(State(db): State<Db>, Query(p): Query<HashMap<String, String>>) -> Response {
    let sql = format!(
        "SELECT username, email FROM users WHERE username = '{}'",
        q(&p, "name", "")
    );
    match db.run(sql, vec![]).await {
        Ok(rows) if rows.is_empty() => not_found("User"),
        Ok(rows) => html(page(
            "user",
            &format!("<h1>{}</h1><p>{}</p>", rows[0][0], rows[0][1]),
        )),
        Err(e) => sql_error(&e),
    }
}

async fn sqli_article(State(db): State<Db>, Query(p): Query<HashMap<String, String>>) -> Response {
    let sql = format!(
        "SELECT title, body FROM articles WHERE id = {}",
        q(&p, "id", "1")
    );
    match db.run(sql, vec![]).await {
        Ok(rows) if !rows.is_empty() => html(page(
            "article",
            &format!("<h1>{}</h1><p>{}</p>", rows[0][0], rows[0][1]),
        )),
        // Errors are swallowed: the page looks like "not found".
        _ => html(page("article", "<p>No article here.</p>")),
    }
}
