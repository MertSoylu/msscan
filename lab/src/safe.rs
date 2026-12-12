//! The safe twin: same surface as the vulnerable app, correctly built.
//! msscan must report nothing here.

use crate::common::{hardened, html, html_escape, page, redirect};
use axum::Router;
use axum::extract::Query;
use axum::http::header;
use axum::response::Response;
use axum::routing::get;
use std::collections::HashMap;

type Params = Query<HashMap<String, String>>;

pub fn router() -> Router {
    Router::new()
        .route("/", get(index))
        // Only same-site relative paths are followed.
        .route("/redirect", get(safe_redirect))
        .route("/go", get(safe_meta_refresh))
        // Reflects the value in the page but never redirects with it.
        .route("/echo", get(echo_next))
        // Redirects in scope, carrying the value in the query string.
        .route("/login-redirect", get(login_redirect))
        .route(
            "/login",
            get(|| async { hardened(html(page("login", "<p>login</p>"))) }),
        )
        // SPA catch-all: every unknown path (including /.env and /.git/HEAD)
        // returns the app shell with status 200.
        .fallback(get(spa_shell))
        .layer(axum::middleware::map_response(|r: Response| async {
            hardened(r)
        }))
}

fn is_local_path(p: &str) -> bool {
    p.starts_with('/') && !p.starts_with("//") && !p.starts_with("/\\") && !p.contains("://")
}

async fn index() -> Response {
    let body = r#"<h1>Safe lab</h1>
<ul>
  <li><a href="/redirect?next=/home">redirect</a></li>
  <li><a href="/go?url=/home">meta refresh</a></li>
  <li><a href="/echo?next=/home">echo</a></li>
  <li><a href="/login-redirect?next=/home">login redirect</a></li>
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
