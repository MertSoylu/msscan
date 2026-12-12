//! The safe twin: same surface as the vulnerable app, correctly built.
//! msscan must report nothing here.

use crate::common::{hardened, html, html_escape, page, redirect};
use crate::db::Db;
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use std::collections::HashMap;

type Params = Query<HashMap<String, String>>;

pub fn router() -> Router {
    Router::new()
        .route("/", get(index))
        // Only same-site relative paths are followed.
        .route("/redirect", get(safe_redirect))
        // Not linked from anywhere: a start URL that sends every visitor to
        // another site (like example.com -> www.example.com).
        .route(
            "/moved-away",
            get(|| async { crate::common::redirect("https://msscan-canary.example/home") }),
        )
        .route("/go", get(safe_meta_refresh))
        // Reflects the value in the page but never redirects with it.
        .route("/echo", get(echo_next))
        // Redirects in scope, carrying the value in the query string.
        .route("/login-redirect", get(login_redirect))
        .route(
            "/login",
            get(|| async { hardened(html(page("login", "<p>login</p>"))) }),
        )
        // --- XSS twins: same reflections, correctly encoded ---
        .route("/search", get(search))
        .route("/profile", get(profile))
        .route("/widget", get(widget))
        .route("/link", get(link))
        .route("/title", get(title))
        .route("/guestbook", get(guestbook_form).post(guestbook_post))
        // --- SQL twins: parameterised queries ---
        .route("/product", get(product))
        .route("/user", get(user))
        .route("/article", get(article))
        // Documentation page that always contains SQL error text.
        .route("/sql-help", get(sql_help))
        // Different content on every request.
        .route("/feed", get(feed))
        // Rejects anything that is not a number.
        .route("/strict", get(strict))
        // SPA catch-all: every unknown path (including /.env and /.git/HEAD)
        // returns the app shell with status 200.
        .merge(crate::vibe::safe())
        .fallback(get(spa_shell))
        .with_state(Db::open())
        .layer(axum::middleware::map_response(|r: Response| async {
            hardened(r)
        }))
}

fn is_local_path(p: &str) -> bool {
    p.starts_with('/') && !p.starts_with("//") && !p.starts_with("/\\") && !p.contains("://")
}

async fn index() -> Response {
    let body = r#"<h1>Safe lab</h1><script type="module" src="/assets/app.js"></script><script src="/assets/vendor.js"></script>
<ul>
  <li><a href="/redirect?next=/home">redirect</a></li>
  <li><a href="/go?url=/home">meta refresh</a></li>
  <li><a href="/echo?next=/home">echo</a></li>
  <li><a href="/login-redirect?next=/home">login redirect</a></li>
  <li><a href="/search?q=hello">search</a></li>
  <li><a href="/profile?name=lab">profile</a></li>
  <li><a href="/widget?cb=init">widget</a></li>
  <li><a href="/link?url=/home">link</a></li>
  <li><a href="/title?t=Lab">title</a></li>
  <li><a href="/guestbook">guestbook</a></li>
  <li><a href="/product?id=1">product</a></li>
  <li><a href="/user?name=alice">user</a></li>
  <li><a href="/article?id=1">article</a></li>
  <li><a href="/sql-help?q=select">sql help</a></li>
  <li><a href="/feed?page=1">feed</a></li>
  <li><a href="/strict?id=1">strict</a></li>
</ul>"#;
    let mut resp = html(page("lab", body));
    resp.headers_mut().insert(
        header::SET_COOKIE,
        "session=abc; Path=/; HttpOnly; SameSite=Lax"
            .parse()
            .unwrap(),
    );
    resp
}

async fn safe_redirect(Query(q): Params) -> Response {
    let next = q.get("next").map(String::as_str).unwrap_or("/");
    redirect(if is_local_path(next) { next } else { "/" })
}

async fn safe_meta_refresh(Query(q): Params) -> Response {
    let next = q.get("url").map(String::as_str).unwrap_or("/");
    let target = if is_local_path(next) { next } else { "/" };
    html(page(
        "redirecting",
        &format!(
            "<meta http-equiv=\"refresh\" content=\"0; url={}\"><p>Requested: {}</p>",
            html_escape(target),
            html_escape(next)
        ),
    ))
}

async fn echo_next(Query(q): Params) -> Response {
    let next = q.get("next").map(String::as_str).unwrap_or("/");
    html(page(
        "echo",
        &format!("<p>You will continue to {}</p>", html_escape(next)),
    ))
}

async fn login_redirect(Query(q): Params) -> Response {
    let next = q.get("next").map(String::as_str).unwrap_or("/");
    redirect(&format!(
        "/login?next={}",
        crate::vulnerable::url_encode(next)
    ))
}

async fn spa_shell() -> Response {
    html(page(
        "app",
        "<div id=\"root\"></div><noscript>ref: refs/heads/main\nDB_PASSWORD=x\nAPI_KEY=y</noscript>",
    ))
}

fn q<'a>(q: &'a HashMap<String, String>, k: &str, default: &'a str) -> &'a str {
    q.get(k).map(String::as_str).unwrap_or(default)
}

async fn search(Query(p): Params) -> Response {
    html(page(
        "search",
        &format!(
            "<h1>Search</h1><p>Results for {}</p>",
            html_escape(q(&p, "q", ""))
        ),
    ))
}

async fn profile(Query(p): Params) -> Response {
    html(page(
        "profile",
        &format!(
            "<form><input type=\"text\" name=\"name\" value=\"{}\"></form>",
            html_escape(q(&p, "name", ""))
        ),
    ))
}

/// JSON-encode for a script context, also escaping `<` so `</script>` cannot break out.
fn js_string(s: &str) -> String {
    serde_json::to_string(s)
        .unwrap()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
}

async fn widget(Query(p): Params) -> Response {
    html(page(
        "widget",
        &format!(
            "<div id=\"w\"></div><script>var cb = {}; document.getElementById('w').textContent = cb;</script>",
            js_string(q(&p, "cb", ""))
        ),
    ))
}

async fn link(Query(p): Params) -> Response {
    let url = q(&p, "url", "/");
    let safe = if is_local_path(url) || url.starts_with("https://") {
        url
    } else {
        "/"
    };
    html(page(
        "link",
        &format!("<a id=\"next\" href=\"{}\">Continue</a>", html_escape(safe)),
    ))
}

async fn title(Query(p): Params) -> Response {
    html(format!(
        "<!doctype html><html><head><title>{}</title></head><body><p>page</p></body></html>",
        html_escape(q(&p, "t", ""))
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
            html_escape(q(&f, "author", "")),
            html_escape(q(&f, "msg", ""))
        ),
    ))
}

fn not_found(what: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        html(page("not found", &format!("<p>{what} not found</p>"))),
    )
        .into_response()
}

async fn product(State(db): State<Db>, Query(p): Params) -> Response {
    let id = q(&p, "id", "1").to_string();
    match db
        .run(
            "SELECT name, price FROM products WHERE id = ?1".into(),
            vec![id],
        )
        .await
    {
        Ok(rows) if !rows.is_empty() => html(page(
            "product",
            &format!("<h1>{}</h1><p>Price: {}</p>", rows[0][0], rows[0][1]),
        )),
        _ => not_found("Product"),
    }
}

async fn user(State(db): State<Db>, Query(p): Params) -> Response {
    let name = q(&p, "name", "").to_string();
    match db
        .run(
            "SELECT username, email FROM users WHERE username = ?1".into(),
            vec![name],
        )
        .await
    {
        Ok(rows) if !rows.is_empty() => html(page(
            "user",
            &format!("<h1>{}</h1><p>{}</p>", rows[0][0], rows[0][1]),
        )),
        _ => not_found("User"),
    }
}

async fn article(State(db): State<Db>, Query(p): Params) -> Response {
    let id = q(&p, "id", "1").to_string();
    match db
        .run(
            "SELECT title, body FROM articles WHERE id = ?1".into(),
            vec![id],
        )
        .await
    {
        Ok(rows) if !rows.is_empty() => html(page(
            "article",
            &format!("<h1>{}</h1><p>{}</p>", rows[0][0], rows[0][1]),
        )),
        _ => html(page("article", "<p>No article here.</p>")),
    }
}

async fn sql_help(Query(p): Params) -> Response {
    html(page(
        "sql help",
        &format!(
            "<h1>Common errors</h1><p>If you see \"You have an error in your SQL syntax\" or \"ORA-00933\", check your quotes.</p><p>Topic: {}</p>",
            html_escape(q(&p, "q", ""))
        ),
    ))
}

async fn feed(Query(p): Params) -> Response {
    // Pseudo-random content per request, unrelated to the input.
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let words = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
    ];
    let items: String = (0..6)
        .map(|i| {
            let w = words[((seed >> (i * 3)) as usize + i) % words.len()];
            format!("<li>{w} {}</li>", (seed >> (i * 5)) % 1000)
        })
        .collect();
    html(page(
        "feed",
        &format!(
            "<h1>Feed page {}</h1><ul>{items}</ul>",
            html_escape(q(&p, "page", "1"))
        ),
    ))
}

async fn strict(State(db): State<Db>, Query(p): Params) -> Response {
    let id = q(&p, "id", "1");
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
        return (
            StatusCode::BAD_REQUEST,
            html(page("bad request", "<p>Invalid id</p>")),
        )
            .into_response();
    }
    product(
        State(db),
        Query([("id".to_string(), id.to_string())].into_iter().collect()),
    )
    .await
}

/// `/search` reflected raw, protected only by a strict CSP.
pub fn csp_router() -> Router {
    async fn raw_search(Query(p): Params) -> Response {
        let mut r = html(page(
            "search",
            &format!("<h1>Search</h1><p>Results for {}</p>", q(&p, "q", "")),
        ));
        r.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; script-src 'none'; style-src 'self'"),
        );
        r
    }
    Router::new()
        .route(
            "/",
            get(|| async { html(page("csp", "<a href=\"/search?q=hello\">search</a>")) }),
        )
        .route("/search", get(raw_search))
}
