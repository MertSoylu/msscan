//! Headless Chrome verification for XSS.
//!
//! A payload counts as executed only when the browser actually ran it:
//! `alert`/`confirm`/`prompt` are replaced before any page script runs, and
//! the payload's unique numeric marker must show up in the recorded calls
//! (JavaScript dialogs are captured too, as a fallback). Requests the page
//! makes outside the scan scope are blocked.

use crate::config::BrowserOptions;
use crate::http::{HttpClient, Request};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, OnceCell};

/// Chrome switches, without the leading `--` (chromiumoxide adds it). Based
/// on chromiumoxide's/puppeteer's defaults, plus everything that stops
/// background traffic. Each switch name appears once.
pub const CHROME_SWITCHES: &[&str] = &[
    "disable-background-networking",
    "enable-features=NetworkService,NetworkServiceInProcess",
    "disable-features=TranslateUI,Translate,OptimizationHints,MediaRouter,AutofillServerCommunication,InterestFeedContentSuggestions,CertificateTransparencyComponentUpdater,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
    "disable-background-timer-throttling",
    "disable-backgrounding-occluded-windows",
    "disable-breakpad",
    "disable-client-side-phishing-detection",
    "disable-component-extensions-with-background-pages",
    "disable-component-update",
    "disable-default-apps",
    "disable-dev-shm-usage",
    "disable-domain-reliability",
    "disable-gpu",
    "disable-hang-monitor",
    "disable-ipc-flooding-protection",
    "disable-popup-blocking",
    "disable-prompt-on-repost",
    "disable-renderer-backgrounding",
    "disable-sync",
    "enable-automation",
    "force-color-profile=srgb",
    "lang=en_US",
    "metrics-recording-only",
    "no-default-browser-check",
    "no-first-run",
    "no-pings",
    "password-store=basic",
    "safebrowsing-disable-auto-update",
    "use-mock-keychain",
];

/// The PAC result token (`PROXY host:port`, …) for a proxy URL.
fn pac_proxy_token(proxy: &str) -> Option<String> {
    let u = url::Url::parse(proxy).ok()?;
    let host = u.host_str()?;
    let port = u.port_or_known_default().or(match u.scheme() {
        "socks5" | "socks5h" | "socks4" | "socks" => Some(1080),
        _ => None,
    })?;
    let kind = match u.scheme() {
        "http" => "PROXY",
        "https" => "HTTPS",
        "socks5" | "socks5h" => "SOCKS5",
        "socks4" | "socks" => "SOCKS",
        _ => return None,
    };
    Some(format!("{kind} {host}:{port}"))
}

/// The proxy auto-config script headless Chrome runs with.
///
/// In-scope hosts go through `--proxy` if given, else through the
/// `HTTP(S)_PROXY` environment variables (honouring `NO_PROXY`), else
/// directly. Everything else, including whatever the browser process itself
/// might try to reach, is sent to a closed local port and fails: Chrome
/// never falls back to a direct connection unless the script says so.
pub fn pac_script(
    scope: &crate::scope::Scope,
    proxy: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
) -> String {
    let var = |names: [&str; 2]| {
        names
            .iter()
            .find_map(|n| env(n).filter(|v| !v.trim().is_empty()))
    };
    let js = |s: &str| serde_json::to_string(s).unwrap_or_default();
    let mut body = format!(
        "function FindProxyForURL(url, host) {{\n  var h = host.toLowerCase();\n  if (!({})) return \"PROXY 127.0.0.1:9\";\n",
        scope.pac_condition("h")
    );
    if let Some(token) = proxy.and_then(pac_proxy_token) {
        body.push_str(&format!("  return {};\n}}\n", js(&token)));
        return body;
    }
    let no_proxy: Vec<String> = var(["NO_PROXY", "no_proxy"])
        .unwrap_or_default()
        .split(',')
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty() && !e.contains('/'))
        .map(|e| {
            let e = e.trim_start_matches("*.").trim_start_matches('.');
            // Drop a `:port` suffix, but keep IPv6 literals intact.
            match e.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) => {
                    h.to_string()
                }
                _ => e.trim_start_matches('[').trim_end_matches(']').to_string(),
            }
        })
        .collect();
    if !no_proxy.is_empty() {
        body.push_str(&format!(
            "  var np = {};\n  for (var i = 0; i < np.length; i++) {{\n    if (np[i] == \"*\" || h == np[i] || dnsDomainIs(h, \".\" + np[i])) return \"DIRECT\";\n  }}\n",
            serde_json::to_string(&no_proxy).unwrap_or_else(|_| "[]".into())
        ));
    }
    let https = var(["HTTPS_PROXY", "https_proxy"]).and_then(|p| pac_proxy_token(&p));
    let http = var(["HTTP_PROXY", "http_proxy"]).and_then(|p| pac_proxy_token(&p));
    if let Some(t) = https {
        body.push_str(&format!(
            "  if (url.substring(0, 6) == \"https:\") return {};\n",
            js(&t)
        ));
    }
    if let Some(t) = http {
        body.push_str(&format!(
            "  if (url.substring(0, 5) == \"http:\") return {};\n",
            js(&t)
        ));
    }
    body.push_str("  return \"DIRECT\";\n}\n");
    body
}

/// What happened when a request was loaded in the browser.
#[derive(Debug, Clone, Default)]
pub struct Verification {
    /// The marker was observed (the payload ran).
    pub executed: bool,
    /// Every alert/confirm/prompt argument seen.
    pub calls: Vec<String>,
}

/// Lazily launched, shared browser. If Chrome cannot be started the slot
/// stays empty and checks fall back to unverified findings.
pub struct BrowserSlot {
    opts: BrowserOptions,
    client: HttpClient,
    proxy: Option<String>,
    insecure: bool,
    cell: OnceCell<Option<Arc<imp::Verifier>>>,
    used: AtomicBool,
    error: Mutex<Option<String>>,
}

impl BrowserSlot {
    pub fn new(
        opts: BrowserOptions,
        client: HttpClient,
        proxy: Option<String>,
        insecure: bool,
    ) -> Self {
        BrowserSlot {
            opts,
            client,
            proxy,
            insecure,
            cell: OnceCell::new(),
            used: AtomicBool::new(false),
            error: Mutex::new(None),
        }
    }

    /// Whether verification is possible (launches Chrome on first call).
    pub async fn available(&self) -> bool {
        self.verifier().await.is_some()
    }

    async fn verifier(&self) -> Option<Arc<imp::Verifier>> {
        if !self.opts.enabled {
            return None;
        }
        self.cell
            .get_or_init(|| async {
                match imp::Verifier::launch(
                    &self.opts,
                    self.client.clone(),
                    self.proxy.clone(),
                    self.insecure,
                )
                .await
                {
                    Ok(v) => Some(Arc::new(v)),
                    Err(e) => {
                        *self.error.lock().await = Some(e);
                        None
                    }
                }
            })
            .await
            .clone()
    }

    /// Why Chrome could not be started, if a launch was attempted and failed.
    pub async fn launch_error(&self) -> Option<String> {
        self.error.lock().await.clone()
    }

    /// Load `req` and report whether `marker` was passed to alert/confirm/prompt.
    /// `click_js_links` also clicks `javascript:` links containing the marker,
    /// as a user would.
    pub async fn verify(
        &self,
        req: &Request,
        marker: &str,
        click_js_links: bool,
    ) -> Option<Verification> {
        let v = self.verifier().await?;
        self.used.store(true, Ordering::Relaxed);
        // A failed load counts as "did not execute": nothing is claimed.
        Some(
            v.verify(req, marker, click_js_links)
                .await
                .unwrap_or_default(),
        )
    }

    pub fn was_used(&self) -> bool {
        self.used.load(Ordering::Relaxed)
    }

    /// True if Chrome was started during this scan.
    pub fn launched(&self) -> bool {
        matches!(self.cell.get(), Some(Some(_)))
    }

    pub async fn shutdown(&self) {
        if let Some(Some(v)) = self.cell.get() {
            v.close().await;
        }
    }
}

/// Script installed before any page script runs.
pub const INIT_SCRIPT: &str = r#"(() => {
  const hits = [];
  try { Object.defineProperty(window, '__msscanHits', { value: hits, configurable: false }); } catch (e) {}
  const rec = (m) => { try { hits.push(String(m)); } catch (e) {} };
  window.alert = function (m) { rec(m); };
  window.confirm = function (m) { rec(m); return true; };
  window.prompt = function (m) { rec(m); return null; };
})();"#;

#[cfg(feature = "browser")]
mod imp {
    use super::{INIT_SCRIPT, Verification};
    use crate::config::BrowserOptions;
    use crate::http::{HttpClient, Request};
    use base64::Engine;
    use chromiumoxide::browser::{Browser, BrowserConfig};
    use chromiumoxide::cdp::browser_protocol::fetch::{
        ContinueRequestParams, EventRequestPaused, FailRequestParams, HeaderEntry,
    };
    use chromiumoxide::cdp::browser_protocol::network::{ErrorReason, ResourceType};
    use chromiumoxide::cdp::browser_protocol::page::{
        EventJavascriptDialogOpening, HandleJavaScriptDialogParams,
    };
    use futures::StreamExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::{Mutex, Semaphore};

    const NAV_TIMEOUT: Duration = Duration::from_secs(15);
    const SETTLE: Duration = Duration::from_millis(600);

    pub struct Verifier {
        /// `None` once closed. Dropping the `Browser` kills Chrome.
        browser: Mutex<Option<Browser>>,
        handler: tokio::task::JoinHandle<()>,
        client: HttpClient,
        slots: Semaphore,
        profile: PathBuf,
    }

    fn running_as_root() -> bool {
        #[cfg(target_os = "linux")]
        {
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                return status
                    .lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(2))
                    == Some("0");
            }
        }
        false
    }

    impl Verifier {
        pub async fn launch(
            opts: &BrowserOptions,
            client: HttpClient,
            proxy: Option<String>,
            insecure: bool,
        ) -> Result<Self, String> {
            let profile = std::env::temp_dir().join(format!(
                "msscan-chrome-{}-{}",
                std::process::id(),
                crate::util::token("", 6)
            ));
            let mut b = BrowserConfig::builder()
                .new_headless_mode()
                .enable_request_intercept()
                .user_data_dir(&profile)
                .launch_timeout(Duration::from_secs(30))
                .request_timeout(Duration::from_secs(20))
                // chromiumoxide's defaults are replaced by our own full list
                // (CHROME_SWITCHES): its builder keys switches by name, so a
                // second `disable-features` would race with its default one.
                .disable_default_args()
                .args(super::CHROME_SWITCHES.iter().copied());
            if let Some(p) = &opts.chrome_path {
                b = b.chrome_executable(p);
            }
            if opts.no_sandbox || running_as_root() {
                b = b.no_sandbox();
            }
            if !insecure {
                b = b.respect_https_errors();
            }
            {
                use base64::Engine as _;
                let pac =
                    super::pac_script(client.scope(), proxy.as_deref(), &|k| std::env::var(k).ok());
                b = b.arg(format!(
                    "proxy-pac-url=data:application/x-ns-proxy-autoconfig;base64,{}",
                    base64::engine::general_purpose::STANDARD.encode(pac)
                ));
            }
            // chromiumoxide adds the leading `--` itself.
            b = b.arg(format!("user-agent={}", client.user_agent()));
            b = b.arg(format!(
                "host-resolver-rules={}",
                client.scope().chrome_host_resolver_rules()
            ));
            let config = b.build()?;
            let (browser, mut handler) = Browser::launch(config)
                .await
                .map_err(|e| format!("could not start Chrome: {e}"))?;
            let handler = tokio::spawn(async move {
                while let Some(ev) = handler.next().await {
                    let _ = ev;
                }
            });
            Ok(Verifier {
                browser: Mutex::new(Some(browser)),
                handler,
                client,
                slots: Semaphore::new(2),
                profile,
            })
        }

        pub async fn verify(
            &self,
            req: &Request,
            marker: &str,
            click_js_links: bool,
        ) -> Result<Verification, String> {
            let _slot = self.slots.acquire().await.map_err(|e| e.to_string())?;
            self.client.throttle().await;
            let page = {
                let browser = self.browser.lock().await;
                browser
                    .as_ref()
                    .ok_or("browser already closed")?
                    .new_page("about:blank")
                    .await
                    .map_err(|e| e.to_string())?
            };
            let page = Arc::new(page);
            let result = self.run_on(&page, req, marker, click_js_links).await;
            if let Ok(p) = Arc::try_unwrap(page) {
                let _ = p.close().await;
            }
            result
        }

        async fn run_on(
            &self,
            page: &Arc<chromiumoxide::Page>,
            req: &Request,
            marker: &str,
            click_js_links: bool,
        ) -> Result<Verification, String> {
            let mut paused = page
                .event_listener::<EventRequestPaused>()
                .await
                .map_err(|e| e.to_string())?;
            let mut dialogs = page
                .event_listener::<EventJavascriptDialogOpening>()
                .await
                .map_err(|e| e.to_string())?;
            page.evaluate_on_new_document(INIT_SCRIPT)
                .await
                .map_err(|e| e.to_string())?;

            // Interception: enforce scope, and turn the first document
            // request into the POST we want to replay.
            let scope = self.client.scope().clone();
            let body = req.body.clone();
            let interceptor_page = page.clone();
            let interceptor = tokio::spawn(async move {
                let mut first_document = true;
                while let Some(ev) = paused.next().await {
                    let allowed = url::Url::parse(&ev.request.url)
                        .map(|u| scope.allows(&u) || u.scheme() == "data" || u.scheme() == "about")
                        .unwrap_or(false);
                    if !allowed {
                        let _ = interceptor_page
                            .execute(FailRequestParams::new(
                                ev.request_id.clone(),
                                ErrorReason::BlockedByClient,
                            ))
                            .await;
                        continue;
                    }
                    let mut cont = ContinueRequestParams::new(ev.request_id.clone());
                    if first_document && ev.resource_type == ResourceType::Document {
                        first_document = false;
                        if let Some(b) = &body {
                            cont.method = Some("POST".into());
                            cont.post_data = Some(
                                base64::engine::general_purpose::STANDARD
                                    .encode(b.data.as_bytes())
                                    .into(),
                            );
                            let mut headers: Vec<HeaderEntry> = ev
                                .request
                                .headers
                                .inner()
                                .as_object()
                                .map(|o| {
                                    o.iter()
                                        .filter(|(k, _)| !k.eq_ignore_ascii_case("content-type"))
                                        .map(|(k, v)| {
                                            HeaderEntry::new(
                                                k.clone(),
                                                v.as_str().unwrap_or_default(),
                                            )
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            headers.push(HeaderEntry::new("Content-Type", b.content_type.clone()));
                            cont.headers = Some(headers);
                        }
                    }
                    let _ = interceptor_page.execute(cont).await;
                }
            });

            let dialog_calls = Arc::new(Mutex::new(Vec::<String>::new()));
            let dialog_page = page.clone();
            let dialog_store = dialog_calls.clone();
            let dialog_task = tokio::spawn(async move {
                while let Some(ev) = dialogs.next().await {
                    dialog_store.lock().await.push(ev.message.clone());
                    let _ = dialog_page
                        .execute(HandleJavaScriptDialogParams::new(true))
                        .await;
                }
            });

            let nav = tokio::time::timeout(NAV_TIMEOUT, page.goto(req.url.as_str())).await;
            if nav.is_ok() {
                tokio::time::sleep(SETTLE).await;
                if click_js_links {
                    let js = format!(
                        "(() => {{ for (const e of document.querySelectorAll('[href],[action],[formaction],[src]')) {{ \
                           for (const a of ['href','action','formaction','src']) {{ const v = e.getAttribute(a) || ''; \
                             if (/^\\s*javascript:/i.test(v) && v.includes('{marker}')) {{ try {{ e.click(); }} catch (x) {{}} }} }} }} }})()"
                    );
                    let _ = tokio::time::timeout(Duration::from_secs(5), page.evaluate(js)).await;
                    tokio::time::sleep(SETTLE).await;
                }
            }
            let mut calls: Vec<String> = match tokio::time::timeout(
                Duration::from_secs(5),
                page.evaluate("JSON.stringify(window.__msscanHits || [])"),
            )
            .await
            {
                Ok(Ok(v)) => v
                    .into_value::<String>()
                    .ok()
                    .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            calls.extend(dialog_calls.lock().await.iter().cloned());
            interceptor.abort();
            dialog_task.abort();
            let executed = calls.iter().any(|c| c.trim() == marker);
            Ok(Verification { executed, calls })
        }

        pub async fn close(&self) {
            if let Some(mut b) = self.browser.lock().await.take() {
                let _ = b.close().await;
                let _ = b.wait().await;
            }
            self.handler.abort();
            let _ = std::fs::remove_dir_all(&self.profile);
        }
    }

    /// When a scan is cancelled (`q` in the TUI, a dropped task) `close()`
    /// never runs: kill Chrome and remove its temporary profile here.
    impl Drop for Verifier {
        fn drop(&mut self) {
            self.handler.abort();
            drop(self.browser.get_mut().take());
            // Chrome was just killed; give it a moment to let go of files.
            for _ in 0..10 {
                if std::fs::remove_dir_all(&self.profile).is_ok() || !self.profile.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[cfg(not(feature = "browser"))]
mod imp {
    use super::Verification;
    use crate::config::BrowserOptions;
    use crate::http::{HttpClient, Request};

    pub struct Verifier;

    impl Verifier {
        pub async fn launch(
            _: &BrowserOptions,
            _: HttpClient,
            _: Option<String>,
            _: bool,
        ) -> Result<Self, String> {
            Err("msscan was built without the `browser` feature".into())
        }
        pub async fn verify(&self, _: &Request, _: &str, _: bool) -> Result<Verification, String> {
            Ok(Verification::default())
        }
        pub async fn close(&self) {}
    }
}

#[cfg(test)]
mod switch_tests {
    use super::CHROME_SWITCHES;
    use std::collections::HashSet;

    #[test]
    fn switches_have_no_leading_dashes_and_unique_names() {
        // chromiumoxide prefixes `--`; a switch written as `--x` reaches
        // Chrome as `----x` and is silently ignored.
        let mut names = HashSet::new();
        for s in CHROME_SWITCHES {
            assert!(!s.starts_with('-'), "{s}");
            let name = s.split('=').next().unwrap();
            assert!(names.insert(name), "duplicate switch {name}");
        }
        for must in [
            "disable-background-networking",
            "disable-component-update",
            "no-pings",
        ] {
            assert!(names.contains(must), "{must}");
        }
    }
}

#[cfg(test)]
mod pac_tests {
    use super::pac_script;
    use crate::scope::Scope;
    use std::collections::HashMap;

    fn scope() -> Scope {
        Scope::for_target(&url::Url::parse("https://app.example.com/").unwrap())
    }

    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn out_of_scope_always_goes_to_a_dead_proxy() {
        let pac = pac_script(&scope(), None, &env(&[]));
        assert!(
            pac.contains(r#"if (!(h == "app.example.com")) return "PROXY 127.0.0.1:9";"#),
            "{pac}"
        );
        assert!(pac.trim_end().ends_with("return \"DIRECT\";\n}"), "{pac}");
        assert!(
            !pac.contains("; DIRECT"),
            "no fallback to a direct connection"
        );
    }

    #[test]
    fn user_proxy_wins_for_in_scope_hosts() {
        let pac = pac_script(
            &scope(),
            Some("http://127.0.0.1:8080"),
            &env(&[("HTTPS_PROXY", "http://corp:3128")]),
        );
        assert!(pac.contains(r#"return "PROXY 127.0.0.1:8080";"#), "{pac}");
        assert!(!pac.contains("corp"));
        let socks = pac_script(&scope(), Some("socks5://10.0.0.1:9050"), &env(&[]));
        assert!(
            socks.contains(r#"return "SOCKS5 10.0.0.1:9050";"#),
            "{socks}"
        );
    }

    #[test]
    fn environment_proxy_and_no_proxy_are_honoured() {
        let pac = pac_script(
            &scope(),
            None,
            &env(&[
                ("https_proxy", "http://corp:3128"),
                ("HTTP_PROXY", "http://corp:3129"),
                (
                    "NO_PROXY",
                    "localhost, .internal.example, *.svc:8443,10.0.0.0/8,[::1]",
                ),
            ]),
        );
        assert!(
            pac.contains(r#"var np = ["localhost","internal.example","svc","::1"];"#),
            "{pac}"
        );
        assert!(
            pac.contains(r#"if (url.substring(0, 6) == "https:") return "PROXY corp:3128";"#),
            "{pac}"
        );
        assert!(
            pac.contains(r#"if (url.substring(0, 5) == "http:") return "PROXY corp:3129";"#),
            "{pac}"
        );
    }
}
