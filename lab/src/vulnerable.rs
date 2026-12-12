//! The vulnerable app. Every route here is a real, deliberately planted bug.

use crate::common::{html, page, redirect, text};
use axum::Router;
use axum::extract::Query;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use std::collections::HashMap;

type Params = Query<HashMap<String, String>>;

pub fn router() -> Router {
    Router::new()
        .route("/", get(index))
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
}

async fn index() -> Response {
    let body = r#"<h1>Vulnerable lab</h1>
<ul>
  <li><a href="/redirect?next=/home">redirect</a></li>
  <li><a href="/hop?to=/home">hop</a></li>
  <li><a href="/go?url=/home">meta refresh</a></li>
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
