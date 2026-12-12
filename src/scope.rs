//! Scope enforcement: every in-scope request passes through [`Scope::allows`].

use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rule {
    /// Exact host match (`example.com`).
    Host(String),
    /// Any subdomain of the suffix, plus the suffix itself (`*.example.com`).
    Wildcard(String),
}

/// The set of hosts msscan may send scan traffic to.
///
/// By default this is exactly the target's host. `--scope` adds more hosts
/// (`api.example.com`) or wildcards (`*.example.com`).
#[derive(Debug, Clone)]
pub struct Scope {
    rules: Vec<Rule>,
}

impl Scope {
    pub fn for_target(target: &Url) -> Self {
        let host = target.host_str().unwrap_or_default().to_ascii_lowercase();
        Scope {
            rules: vec![Rule::Host(host)],
        }
    }

    /// Add a `--scope` entry. Accepts `host`, `*.suffix` or a full URL.
    pub fn add(&mut self, entry: &str) -> Result<(), String> {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err("empty scope entry".into());
        }
        let host = if entry.contains("://") {
            Url::parse(entry)
                .map_err(|e| format!("invalid scope URL {entry:?}: {e}"))?
                .host_str()
                .ok_or_else(|| format!("scope URL {entry:?} has no host"))?
                .to_string()
        } else {
            entry.trim_end_matches('/').to_string()
        };
        let host = host.to_ascii_lowercase();
        let rule = if let Some(suffix) = host.strip_prefix("*.") {
            if suffix.is_empty() || !suffix.contains('.') {
                return Err(format!(
                    "wildcard scope {entry:?} is too broad; use *.example.com"
                ));
            }
            Rule::Wildcard(suffix.to_string())
        } else {
            if host.contains('*') || host.contains('/') {
                return Err(format!("invalid scope entry {entry:?}"));
            }
            Rule::Host(host)
        };
        if !self.rules.contains(&rule) {
            self.rules.push(rule);
        }
        Ok(())
    }

    pub fn allows(&self, url: &Url) -> bool {
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let host = host.to_ascii_lowercase();
        self.rules.iter().any(|r| match r {
            Rule::Host(h) => *h == host,
            Rule::Wildcard(s) => host == *s || host.ends_with(&format!(".{s}")),
        })
    }

    /// A Chrome `--host-resolver-rules` value that makes every host name
    /// outside the scope unresolvable. Page requests leaving the scope are
    /// already blocked by request interception; this also stops anything
    /// the browser itself might try to reach (background services).
    /// IP literals are never resolved, so they need no rule.
    pub fn chrome_host_resolver_rules(&self) -> String {
        let mut rules = vec!["MAP * ~NOTFOUND".to_string()];
        for r in &self.rules {
            match r {
                Rule::Host(h) if !h.contains([':', '[']) => rules.push(format!("EXCLUDE {h}")),
                Rule::Wildcard(s) => {
                    rules.push(format!("EXCLUDE {s}"));
                    rules.push(format!("EXCLUDE *.{s}"));
                }
                Rule::Host(_) => {}
            }
        }
        rules.join(", ")
    }

    /// A JavaScript boolean expression (for a PAC script) that is true when
    /// the lower-cased host in variable `h` is in scope.
    pub fn pac_condition(&self, h: &str) -> String {
        let parts: Vec<String> = self
            .rules
            .iter()
            .map(|r| match r {
                Rule::Host(host) => {
                    let host = host.trim_start_matches('[').trim_end_matches(']');
                    format!("{h} == {}", js_string(host))
                }
                Rule::Wildcard(s) => format!(
                    "({h} == {} || dnsDomainIs({h}, {}))",
                    js_string(s),
                    js_string(&format!(".{s}"))
                ),
            })
            .collect();
        if parts.is_empty() {
            "false".into()
        } else {
            parts.join(" || ")
        }
    }

    pub fn describe(&self) -> Vec<String> {
        self.rules
            .iter()
            .map(|r| match r {
                Rule::Host(h) => h.clone(),
                Rule::Wildcard(s) => format!("*.{s}"),
            })
            .collect()
    }
}

/// A JSON/JavaScript string literal.
fn js_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn pac_condition_matches_scope_rules() {
        let mut s = Scope::for_target(&u("https://app.example.com/"));
        s.add("*.api.example.org").unwrap();
        assert_eq!(
            s.pac_condition("h"),
            r#"h == "app.example.com" || (h == "api.example.org" || dnsDomainIs(h, ".api.example.org"))"#
        );
        let v6 = Scope::for_target(&u("http://[::1]:8080/"));
        assert_eq!(v6.pac_condition("h"), r#"h == "::1""#);
    }

    #[test]
    fn chrome_resolver_rules_only_resolve_scope_hosts() {
        let mut s = Scope::for_target(&u("https://app.example.com/"));
        s.add("*.api.example.org").unwrap();
        assert_eq!(
            s.chrome_host_resolver_rules(),
            "MAP * ~NOTFOUND, EXCLUDE app.example.com, EXCLUDE api.example.org, EXCLUDE *.api.example.org"
        );
        let local = Scope::for_target(&u("http://[::1]:8080/"));
        assert_eq!(local.chrome_host_resolver_rules(), "MAP * ~NOTFOUND");
    }

    #[test]
    fn locked_to_target_host() {
        let s = Scope::for_target(&u("https://app.example.com/x"));
        assert!(s.allows(&u("https://app.example.com/other?q=1")));
        assert!(s.allows(&u("http://APP.example.com:8080/")));
        assert!(!s.allows(&u("https://example.com/")));
        assert!(!s.allows(&u("https://evil.com/?app.example.com")));
        assert!(!s.allows(&u("https://app.example.com.evil.com/")));
        assert!(!s.allows(&u("ftp://app.example.com/")));
    }

    #[test]
    fn wildcard_extends() {
        let mut s = Scope::for_target(&u("https://example.com"));
        s.add("*.example.com").unwrap();
        assert!(s.allows(&u("https://api.example.com/")));
        assert!(s.allows(&u("https://a.b.example.com/")));
        assert!(!s.allows(&u("https://notexample.com/")));
    }

    #[test]
    fn rejects_broad_wildcards() {
        let mut s = Scope::for_target(&u("https://example.com"));
        assert!(s.add("*.com").is_err());
        assert!(s.add("*").is_err());
        assert!(s.add("").is_err());
    }

    #[test]
    fn accepts_urls() {
        let mut s = Scope::for_target(&u("https://example.com"));
        s.add("https://api.other.dev/v1").unwrap();
        assert!(s.allows(&u("https://api.other.dev/v2")));
        assert_eq!(s.describe(), vec!["example.com", "api.other.dev"]);
    }
}
