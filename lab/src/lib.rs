//! A deliberately vulnerable web application for msscan's integration
//! tests, plus a "safe" twin that has the same surface without the bugs.
//!
//! Every vulnerability msscan claims to prove has a route in [`vulnerable`];
//! the same route in [`safe`] must never produce a finding. Both bind to
//! 127.0.0.1 only. **Never expose this to a network.**

pub mod common;
pub mod db;
pub mod safe;
pub mod vibe;
pub mod vulnerable;

use axum::Router;
use std::net::SocketAddr;

/// A running lab server.
pub struct Lab {
    pub addr: SocketAddr,
}

impl Lab {
    /// Base URL with a trailing slash, e.g. `http://127.0.0.1:41234/`.
    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    /// Absolute URL for `path` (which should start with `/`).
    pub fn at(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

/// Serve `router` on an ephemeral 127.0.0.1 port in the background.
pub async fn serve(router: Router) -> Lab {
    serve_on(router, 0).await
}

pub async fn serve_on(router: Router, port: u16) -> Lab {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind lab listener");
    let addr = listener.local_addr().expect("lab addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("lab server");
    });
    Lab { addr }
}

pub async fn spawn_vulnerable() -> Lab {
    serve(vulnerable::router()).await
}

pub async fn spawn_safe() -> Lab {
    serve(safe::router()).await
}

/// Raw reflection protected only by a strict CSP: a browser will not run
/// the payload. Used to show that reflection alone is never reported as
/// proven.
pub async fn spawn_csp_protected() -> Lab {
    serve(safe::csp_router()).await
}
