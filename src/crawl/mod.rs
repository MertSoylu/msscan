//! Scope-locked async crawler: pages, forms, JS bundles, API calls, source maps.

pub mod extract;
pub mod robots;

use crate::config::ScanConfig;
use crate::events::{EventSink, Progress};
use crate::http::{HttpClient, Request, Response};
use crate::sitemap::{ApiEndpoint, Page, Script, SiteMap, looks_destructive};
use futures::future::join_all;
use robots::Robots;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use url::Url;

const MAX_REDIRECTS: usize = 5;
const MAX_SCRIPTS: usize = 150;
const MAX_STORED_BODY: usize = 1024 * 1024;

const SKIP_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "bmp", "tif", "tiff", "css", "woff",
    "woff2", "ttf", "otf", "eot", "mp3", "mp4", "webm", "ogg", "wav", "avi", "mov", "pdf", "zip",
    "gz", "tgz", "rar", "7z", "tar", "exe", "dmg", "msi", "apk", "iso", "bin", "wasm", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx",
];

fn extension(url: &Url) -> Option<String> {
    let last = url.path_segments()?.next_back()?;
    let (_, ext) = last.rsplit_once('.')?;
    Some(ext.to_ascii_lowercase())
}

fn is_script_url(url: &Url) -> bool {
    matches!(extension(url).as_deref(), Some("js" | "mjs" | "cjs"))
}

/// URLs with the same path and parameter names are crawled once.
fn shape_key(url: &Url) -> String {
    let mut names: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
    names.sort();
    names.dedup();
    format!(
        "{}://{}{}?{}",
        url.scheme(),
        url.host_str().unwrap_or(""),
        url.port().map(|p| format!(":{p}")).unwrap_or_default(),
        names.join("&")
    ) + url.path()
}

pub struct Crawler<'a> {
    client: &'a HttpClient,
    config: &'a ScanConfig,
    progress: &'a Progress,
    events: &'a EventSink,
    robots: Robots,
    map: SiteMap,
    frontier: VecDeque<(Url, usize)>,
    visited: HashSet<String>,
    scripts_seen: HashSet<Url>,
    script_queue: VecDeque<Url>,
}

impl<'a> Crawler<'a> {
    pub fn new(
        client: &'a HttpClient,
        config: &'a ScanConfig,
        progress: &'a Progress,
        events: &'a EventSink,
    ) -> Self {
        Crawler {
            client,
            config,
            progress,
            events,
            robots: Robots::default(),
            map: SiteMap::default(),
            frontier: VecDeque::new(),
            visited: HashSet::new(),
            scripts_seen: HashSet::new(),
            script_queue: VecDeque::new(),
        }
    }

    pub async fn run(mut self) -> SiteMap {
        if self.config.respect_robots
            && let Ok(robots_url) = self.config.target.join("/robots.txt")
            && let Ok(r) = self.client.send(&Request::get(robots_url)).await
            && r.status == 200
            && !r.is_html()
        {
            self.robots = Robots::parse(&r.body);
        }
        let target = self.config.target.clone();
        self.enqueue(target, 0);

        let batch_size = self.config.client.concurrency.max(1);
        loop {
            if !self.frontier.is_empty() && self.map.pages.len() < self.config.max_pages {
                let room = self.config.max_pages - self.map.pages.len();
                let n = batch_size.min(room).min(self.frontier.len());
                let batch: Vec<(Url, usize)> = self.frontier.drain(..n).collect();
                let results = join_all(batch.iter().map(|(u, _)| self.fetch(u.clone()))).await;
                for ((_, depth), res) in batch.into_iter().zip(results) {
                    if let Some(resp) = res {
                        self.handle_page(resp, depth);
                    }
                }
            } else if !self.script_queue.is_empty() {
                let n = batch_size.min(self.script_queue.len());
                let batch: Vec<Url> = self.script_queue.drain(..n).collect();
                let results = join_all(batch.iter().map(|u| self.fetch(u.clone()))).await;
                for res in results.into_iter().flatten() {
                    if res.status == 200 && !res.content_type().contains("text/html") {
                        self.handle_script(res.url.clone(), res.body, false);
                    }
                }
            } else {
                break;
            }
        }
        self.events.info(format!(
            "crawl finished: {} pages, {} scripts, {} forms, {} API calls",
            self.map.pages.len(),
            self.map.scripts.iter().filter(|s| !s.inline).count(),
            self.map.forms.len(),
            self.map.api_endpoints.len()
        ));
        self.map
    }

    fn enqueue(&mut self, url: Url, depth: usize) {
        if !self.client.in_scope(&url) {
            return;
        }
        self.map.urls.insert(url.clone());
        if depth > self.config.max_depth
            || looks_destructive(url.path())
            || extension(&url).is_some_and(|e| SKIP_EXTENSIONS.contains(&e.as_str()))
        {
            return;
        }
        let pq = match url.query() {
            Some(q) => format!("{}?{}", url.path(), q),
            None => url.path().to_string(),
        };
        if !self.robots.allowed(&pq) {
            return;
        }
        if is_script_url(&url) {
            self.enqueue_script(url);
            return;
        }
        if self.visited.insert(shape_key(&url)) {
            self.frontier.push_back((url, depth));
        }
    }

    fn enqueue_script(&mut self, url: Url) {
        if self.client.in_scope(&url)
            && self.scripts_seen.len() < MAX_SCRIPTS
            && self.scripts_seen.insert(url.clone())
        {
            self.script_queue.push_back(url);
        }
    }

    /// GET with in-scope redirect following.
    async fn fetch(&self, mut url: Url) -> Option<Response> {
        for _ in 0..=MAX_REDIRECTS {
            let resp = match self.client.send(&Request::get(url.clone())).await {
                Ok(r) => r,
                Err(e) => {
                    self.events.warn(format!("GET {url}: {e}"));
                    return None;
                }
            };
            if resp.is_redirect() {
                match resp.location() {
                    Some(next) if self.client.in_scope(&next) && next != url => {
                        url = next;
                        continue;
                    }
                    _ => return Some(resp),
                }
            }
            return Some(resp);
        }
        None
    }

    fn handle_page(&mut self, resp: Response, depth: usize) {
        self.progress.pages.fetch_add(1, Ordering::Relaxed);
        let url = resp.url.clone();
        self.map.urls.insert(url.clone());
        let ct = resp.content_type();
        let is_js = ct.contains("javascript") || ct.contains("ecmascript");
        if is_js {
            self.handle_script(url.clone(), resp.body.clone(), false);
        }
        if resp.is_html() && !is_js {
            let ex = extract::extract_html(&url, &resp.body);
            for link in ex.links {
                self.enqueue(link, depth + 1);
            }
            for src in ex.script_srcs {
                self.enqueue_script(src);
            }
            for js in ex.inline_scripts {
                self.handle_script(url.clone(), js, true);
            }
            for form in ex.forms {
                if self.client.in_scope(&form.action) && !self.map.forms.contains(&form) {
                    self.map.forms.push(form);
                }
            }
        }
        let body = if resp.body.len() > MAX_STORED_BODY {
            resp.body[..crate::util::floor_char_boundary(&resp.body, MAX_STORED_BODY)].to_string()
        } else {
            resp.body
        };
        self.map.pages.push(Page {
            url,
            status: resp.status,
            headers: resp
                .headers
                .iter()
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        String::from_utf8_lossy(v.as_bytes()).into_owned(),
                    )
                })
                .collect(),
            content_type: ct,
            body,
        });
    }

    fn handle_script(&mut self, url: Url, content: String, inline: bool) {
        let mut endpoints = BTreeSet::new();
        for call in extract::extract_js_calls(&content) {
            let resolved = if call.path.starts_with('/') {
                self.config.target.join(&call.path)
            } else {
                Url::parse(&call.path)
            };
            if let Ok(u) = resolved
                && self.client.in_scope(&u)
            {
                endpoints.insert((call.method, u));
            }
        }
        for (method, u) in endpoints {
            if method == "GET" {
                self.enqueue(u.clone(), self.config.max_depth);
            } else {
                self.map.urls.insert(u.clone());
            }
            let ep = ApiEndpoint {
                method,
                url: u,
                source: url.clone(),
            };
            if !self.map.api_endpoints.contains(&ep) {
                self.map.api_endpoints.push(ep);
            }
        }
        if !inline {
            if let Some(map_url) = extract::source_map_url(&content).and_then(|m| url.join(&m).ok())
                && self.client.in_scope(&map_url)
                && self.scripts_seen.insert(map_url.clone())
            {
                // Source maps are fetched right away, at the end of the queue.
                self.script_queue.push_back(map_url);
            }
            if url.path().ends_with(".map") {
                if let Some(src) = extract::source_map_sources(&content) {
                    self.map.source_maps.push(Script {
                        url,
                        inline: false,
                        content: src,
                    });
                }
                return;
            }
        }
        self.map.scripts.push(Script {
            url,
            inline,
            content,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_ignores_values_and_order() {
        let a = Url::parse("http://a.test/p?x=1&y=2").unwrap();
        let b = Url::parse("http://a.test/p?y=9&x=3").unwrap();
        let c = Url::parse("http://a.test/p?x=1").unwrap();
        assert_eq!(shape_key(&a), shape_key(&b));
        assert_ne!(shape_key(&a), shape_key(&c));
    }

    #[test]
    fn extensions() {
        assert!(is_script_url(
            &Url::parse("http://a.test/x/app.js?v=1").unwrap()
        ));
        assert_eq!(
            extension(&Url::parse("http://a.test/a.PNG").unwrap()).as_deref(),
            Some("png")
        );
        assert_eq!(extension(&Url::parse("http://a.test/").unwrap()), None);
    }
}
