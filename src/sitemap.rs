//! What the crawler discovered, and the injection points derived from it.

use crate::http::Request;
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

#[derive(Debug, Clone)]
pub struct Page {
    pub url: Url,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub content_type: String,
    pub body: String,
}

impl Page {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormField {
    pub name: String,
    pub value: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub page: Url,
    pub action: Url,
    pub method: String,
    pub fields: Vec<FormField>,
}

/// JavaScript (external bundle, inline block or source-map source).
#[derive(Debug, Clone)]
pub struct Script {
    pub url: Url,
    pub inline: bool,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApiEndpoint {
    pub method: String,
    pub url: Url,
    /// The script the call was found in.
    pub source: Url,
}

#[derive(Debug, Clone, Default)]
pub struct SiteMap {
    pub pages: Vec<Page>,
    pub forms: Vec<Form>,
    pub scripts: Vec<Script>,
    pub source_maps: Vec<Script>,
    pub api_endpoints: Vec<ApiEndpoint>,
    /// Every in-scope URL seen, including the ones not fetched because
    /// another URL with the same shape was.
    pub urls: BTreeSet<Url>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParamLocation {
    Query,
    Body,
}

/// One parameter of one request that a check can put a payload into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionPoint {
    pub method: String,
    /// Request URL. For query parameters the query string is rebuilt from
    /// `params` on every request.
    pub url: Url,
    pub params: Vec<(String, String)>,
    /// Index into `params` of the parameter under test.
    pub index: usize,
    pub location: ParamLocation,
}

impl InjectionPoint {
    pub fn name(&self) -> &str {
        &self.params[self.index].0
    }

    pub fn original(&self) -> &str {
        &self.params[self.index].1
    }

    /// The request with the tested parameter set to `value`.
    pub fn request(&self, value: &str) -> Request {
        let mut params = self.params.clone();
        params[self.index].1 = value.to_string();
        match self.location {
            ParamLocation::Query => {
                let mut url = self.url.clone();
                url.set_query(None);
                if !params.is_empty() {
                    url.query_pairs_mut()
                        .extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                }
                let mut r = Request::get(url);
                r.method = self.method.clone();
                r
            }
            ParamLocation::Body => Request::post_form(self.url.clone(), &params),
        }
    }

    /// Human-readable `METHOD url [param]` label.
    pub fn label(&self) -> String {
        let mut u = self.url.clone();
        u.set_query(None);
        format!("{} {} [{}]", self.method, u, self.name())
    }
}

/// Values used for empty fields, so numeric parameters stay numeric.
fn default_value(name: &str, kind: &str) -> String {
    let n = name.to_ascii_lowercase();
    if kind == "number"
        || kind == "range"
        || n == "id"
        || n.ends_with("_id")
        || n.ends_with("id") && n.len() <= 4
    {
        "1".into()
    } else if kind == "email" || n.contains("email") {
        "test@example.com".into()
    } else if kind == "url" || n.contains("url") {
        "https://example.com/".into()
    } else {
        "msscan".into()
    }
}

const SKIP_FIELD_KINDS: &[&str] = &["submit", "button", "image", "file", "reset"];

/// Words that mark a form or URL as state-destroying; msscan never submits
/// payloads to them.
pub fn looks_destructive(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    [
        "logout",
        "log-out",
        "log_out",
        "signout",
        "sign-out",
        "sign_out",
        "delete",
        "remove",
        "destroy",
        "unsubscribe",
        "deactivate",
        "drop",
    ]
    .iter()
    .any(|w| s.contains(w))
}

impl SiteMap {
    /// All injection points, deduplicated by method, path, parameter names
    /// and tested parameter. `post_forms` controls whether POST forms are
    /// included.
    pub fn injection_points(&self, post_forms: bool, limit: usize) -> Vec<InjectionPoint> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut push = |ip: InjectionPoint, out: &mut Vec<InjectionPoint>| {
            let mut names: Vec<&str> = ip.params.iter().map(|(k, _)| k.as_str()).collect();
            names.sort();
            let key = (
                ip.method.clone(),
                ip.url.origin().ascii_serialization(),
                ip.url.path().to_string(),
                names.join("&"),
                ip.name().to_string(),
                ip.location,
            );
            if seen.insert(key) {
                out.push(ip);
            }
        };

        for url in &self.urls {
            if url.query().is_none() || looks_destructive(url.path()) {
                continue;
            }
            // Keep the first value of each parameter.
            let mut params: Vec<(String, String)> = Vec::new();
            let mut names = BTreeMap::new();
            for (k, v) in url.query_pairs() {
                if names.insert(k.to_string(), ()).is_none() {
                    params.push((k.into_owned(), v.into_owned()));
                }
            }
            let mut base = url.clone();
            base.set_query(None);
            base.set_fragment(None);
            for index in 0..params.len() {
                push(
                    InjectionPoint {
                        method: "GET".into(),
                        url: base.clone(),
                        params: params.clone(),
                        index,
                        location: ParamLocation::Query,
                    },
                    &mut out,
                );
            }
        }

        for form in &self.forms {
            let is_post = form.method.eq_ignore_ascii_case("POST");
            if is_post && !post_forms {
                continue;
            }
            if looks_destructive(form.action.path())
                || form.fields.iter().any(|f| looks_destructive(&f.name))
            {
                continue;
            }
            let params: Vec<(String, String)> = form
                .fields
                .iter()
                .filter(|f| !f.name.is_empty() && !SKIP_FIELD_KINDS.contains(&f.kind.as_str()))
                .map(|f| {
                    let v = if f.value.is_empty() {
                        default_value(&f.name, &f.kind)
                    } else {
                        f.value.clone()
                    };
                    (f.name.clone(), v)
                })
                .collect();
            if params.is_empty() {
                continue;
            }
            let mut url = form.action.clone();
            url.set_fragment(None);
            let (location, method) = if is_post {
                (ParamLocation::Body, "POST")
            } else {
                url.set_query(None);
                (ParamLocation::Query, "GET")
            };
            for index in 0..params.len() {
                // Hidden fields are tested too: they are reflected surprisingly often.
                push(
                    InjectionPoint {
                        method: method.into(),
                        url: url.clone(),
                        params: params.clone(),
                        index,
                        location,
                    },
                    &mut out,
                );
            }
        }
        out.truncate(limit);
        out
    }

    /// All JavaScript sources: external bundles, inline blocks, source maps.
    pub fn all_scripts(&self) -> impl Iterator<Item = &Script> {
        self.scripts.iter().chain(self.source_maps.iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn query_points_dedup_by_shape() {
        let mut sm = SiteMap::default();
        sm.urls.insert(u("http://a.test/item?id=1&lang=en"));
        sm.urls.insert(u("http://a.test/item?id=2&lang=tr"));
        sm.urls.insert(u("http://a.test/plain"));
        let pts = sm.injection_points(true, 100);
        assert_eq!(pts.len(), 2);
        let r = pts[0].request("X");
        assert_eq!(r.method, "GET");
        assert!(r.url.as_str().contains("id=X") || r.url.as_str().contains("lang=X"));
    }

    #[test]
    fn form_points_and_defaults() {
        let mut sm = SiteMap::default();
        sm.forms.push(Form {
            page: u("http://a.test/"),
            action: u("http://a.test/comment"),
            method: "POST".into(),
            fields: vec![
                FormField {
                    name: "id".into(),
                    value: "".into(),
                    kind: "hidden".into(),
                },
                FormField {
                    name: "body".into(),
                    value: "".into(),
                    kind: "textarea".into(),
                },
                FormField {
                    name: "go".into(),
                    value: "Send".into(),
                    kind: "submit".into(),
                },
            ],
        });
        let pts = sm.injection_points(true, 100);
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0].original(), "1");
        assert_eq!(pts[1].original(), "msscan");
        let r = pts[1].request("<x>");
        assert_eq!(r.body.unwrap().data, "id=1&body=%3Cx%3E");
        assert!(sm.injection_points(false, 100).is_empty());
    }

    #[test]
    fn destructive_forms_are_skipped() {
        let mut sm = SiteMap::default();
        sm.forms.push(Form {
            page: u("http://a.test/"),
            action: u("http://a.test/account/delete"),
            method: "POST".into(),
            fields: vec![FormField {
                name: "confirm".into(),
                value: "".into(),
                kind: "text".into(),
            }],
        });
        sm.urls.insert(u("http://a.test/logout?next=/"));
        assert!(sm.injection_points(true, 100).is_empty());
    }
}
