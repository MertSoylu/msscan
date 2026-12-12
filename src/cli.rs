//! Command-line interface.

use crate::checks;
use crate::config::{BrowserOptions, ScanConfig, parse_target};
use crate::events::{EventSink, ScanEvent};
use crate::finding::Severity;
use crate::http::default_user_agent;
use crate::report::{self, ScanReport};
use clap::Parser;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

const AFTER_HELP: &str = "\
Exit codes: 0 = nothing proven at or above --fail-on, 1 = proven findings, 2 = error.

Only scan systems you own or are explicitly authorized to test.";

/// Evidence-first web application security scanner: no false alarms, only proof.
#[derive(Parser, Debug)]
#[command(name = "msscan", version, about, after_help = AFTER_HELP)]
pub struct Cli {
    /// Target URL, e.g. https://staging.example.com
    #[arg(required_unless_present = "list_checks")]
    pub target: Option<String>,

    // --- crawling ---
    /// Maximum link depth to crawl.
    #[arg(long, default_value_t = 3, help_heading = "Crawling")]
    pub depth: usize,
    /// Maximum number of pages to fetch.
    #[arg(long, default_value_t = 200, help_heading = "Crawling")]
    pub max_pages: usize,
    /// Honour robots.txt Disallow rules while crawling.
    #[arg(long, help_heading = "Crawling")]
    pub respect_robots: bool,
    /// Extra hosts in scope (repeatable): `api.example.com` or `*.example.com`.
    #[arg(long = "scope", value_name = "HOST", help_heading = "Crawling")]
    pub scope: Vec<String>,

    // --- checks ---
    /// Only run these checks (comma separated). See --list-checks.
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "IDS",
        help_heading = "Checks"
    )]
    pub checks: Option<Vec<String>>,
    /// Skip these checks (comma separated).
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "IDS",
        help_heading = "Checks"
    )]
    pub skip: Vec<String>,
    /// List available checks and exit.
    #[arg(long, help_heading = "Checks")]
    pub list_checks: bool,
    /// Also use time-based blind SQL injection (slow; off by default).
    #[arg(long, help_heading = "Checks")]
    pub time_based: bool,
    /// Never submit POST forms (GET parameters only).
    #[arg(long, help_heading = "Checks")]
    pub no_post: bool,
    /// Do not launch headless Chrome; XSS candidates are reported as unverified.
    #[arg(long, help_heading = "Checks")]
    pub no_browser: bool,
    /// Path to Chrome/Chromium (default: auto-detect, or $MSSCAN_CHROME).
    #[arg(long, value_name = "PATH", help_heading = "Checks")]
    pub chrome: Option<PathBuf>,
    /// Do not verify leaked keys with their provider (reported as unverified).
    #[arg(long, help_heading = "Checks")]
    pub no_verify_keys: bool,
    /// Do not probe Supabase/Firebase backends found in the target's bundles.
    #[arg(long, help_heading = "Checks")]
    pub no_backend_probes: bool,
    /// Testing aid: send Firestore and key-provider calls to `<URL>/firestore`
    /// and `<URL>/mock/<provider>` instead of the real services.
    #[arg(long, value_name = "URL", hide = true)]
    pub provider_base: Option<String>,

    // --- network ---
    /// Requests per second (0 = unlimited).
    #[arg(long, default_value_t = 10.0, help_heading = "Network")]
    pub rate: f64,
    /// Maximum concurrent requests.
    #[arg(long, default_value_t = 8, help_heading = "Network")]
    pub concurrency: usize,
    /// Request timeout in seconds.
    #[arg(long, default_value_t = 10, help_heading = "Network")]
    pub timeout: u64,
    /// User-Agent header.
    #[arg(long, value_name = "UA", help_heading = "Network")]
    pub user_agent: Option<String>,
    /// Extra header for every in-scope request (repeatable), e.g. "X-Test: 1".
    #[arg(
        short = 'H',
        long = "header",
        value_name = "HEADER",
        help_heading = "Network"
    )]
    pub headers: Vec<String>,
    /// Send traffic through a proxy, e.g. http://127.0.0.1:8080 (Burp, ZAP).
    #[arg(long, value_name = "URL", help_heading = "Network")]
    pub proxy: Option<String>,
    /// Accept invalid TLS certificates.
    #[arg(long, short = 'k', help_heading = "Network")]
    pub insecure: bool,

    // --- output ---
    /// Write JSON to FILE (or stdout when FILE is omitted or "-").
    #[arg(long, value_name = "FILE", num_args = 0..=1, default_missing_value = "-", help_heading = "Output")]
    pub json: Option<String>,
    /// Write SARIF 2.1.0 to FILE (or stdout) for GitHub code scanning.
    #[arg(long, value_name = "FILE", num_args = 0..=1, default_missing_value = "-", help_heading = "Output")]
    pub sarif: Option<String>,
    /// Write a Markdown report to FILE.
    #[arg(long, value_name = "FILE", help_heading = "Output")]
    pub report: Option<PathBuf>,
    /// Plain line output instead of the live TUI (automatic without a TTY).
    #[arg(long, help_heading = "Output")]
    pub no_tui: bool,
    /// Only print the final summary.
    #[arg(long, short = 'q', help_heading = "Output")]
    pub quiet: bool,
    /// Disable colours.
    #[arg(long, help_heading = "Output")]
    pub no_color: bool,
    /// Exit with code 1 when a proven finding at or above this severity exists.
    #[arg(
        long,
        value_enum,
        default_value = "low",
        value_name = "SEVERITY",
        help_heading = "Output"
    )]
    pub fail_on: Severity,
}

impl Cli {
    pub fn to_config(&self) -> Result<ScanConfig, String> {
        let target = parse_target(self.target.as_deref().unwrap_or_default())?;
        let mut cfg = ScanConfig::new(target);
        for s in &self.scope {
            cfg.scope.add(s)?;
        }
        if self.rate < 0.0 || !self.rate.is_finite() {
            return Err("--rate must be >= 0".into());
        }
        cfg.max_depth = self.depth;
        cfg.max_pages = self.max_pages.max(1);
        cfg.respect_robots = self.respect_robots;
        cfg.client.rate = self.rate;
        cfg.client.concurrency = self.concurrency.clamp(1, 64);
        cfg.client.timeout = Duration::from_secs(self.timeout.max(1));
        cfg.client.user_agent = self.user_agent.clone().unwrap_or_else(default_user_agent);
        cfg.client.proxy = self.proxy.clone();
        cfg.client.insecure = self.insecure;
        for h in &self.headers {
            let (k, v) = h
                .split_once(':')
                .ok_or_else(|| format!("invalid header {h:?}, expected \"Name: value\""))?;
            cfg.client
                .headers
                .push((k.trim().to_string(), v.trim().to_string()));
        }
        let known: Vec<&str> = checks::registry().iter().map(|c| c.id()).collect();
        for id in self.checks.iter().flatten().chain(self.skip.iter()) {
            if !known.contains(&id.as_str()) {
                return Err(format!(
                    "unknown check {id:?}; available: {}",
                    known.join(", ")
                ));
            }
        }
        cfg.checks = self.checks.clone();
        cfg.skip = self.skip.clone();
        cfg.time_based = self.time_based;
        cfg.post_forms = !self.no_post;
        cfg.verify_keys = !self.no_verify_keys;
        cfg.backend_probes = !self.no_backend_probes;
        if let Some(base) = &self.provider_base {
            cfg.endpoints = crate::config::Endpoints::all_at(base);
        }
        let mut browser = BrowserOptions {
            enabled: !self.no_browser,
            ..Default::default()
        };
        if let Some(p) = &self.chrome {
            browser.chrome_path = Some(p.clone());
        }
        cfg.browser = browser;
        Ok(cfg)
    }

    fn stdout_taken(&self) -> bool {
        self.json.as_deref() == Some("-") || self.sarif.as_deref() == Some("-")
    }
}

fn list_checks() {
    println!("Available checks:\n");
    for c in checks::registry() {
        println!("  {:<15} {}", c.id(), c.description());
    }
}

fn write_output(dest: &str, content: &str) -> std::io::Result<()> {
    if dest == "-" {
        let mut out = std::io::stdout().lock();
        out.write_all(content.as_bytes())?;
        out.write_all(b"\n")
    } else {
        std::fs::write(dest, content)
    }
}

/// Run the CLI; returns the process exit code.
pub async fn run(cli: Cli) -> i32 {
    if cli.list_checks {
        list_checks();
        return 0;
    }
    let config = match cli.to_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let color = !cli.no_color && std::env::var_os("NO_COLOR").is_none();
    let use_tui = !cli.no_tui
        && !cli.quiet
        && !cli.stdout_taken()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal();

    let scanner = match crate::engine::Scanner::new(config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e:#}");
            return 2;
        }
    };

    let report = if use_tui {
        match crate::tui::run(scanner).await {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: {e:#}");
                return 2;
            }
        }
    } else {
        match run_plain(scanner, cli.quiet, color && std::io::stderr().is_terminal()).await {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: {e:#}");
                return 2;
            }
        }
    };

    if let Err(e) = emit(&cli, &report, color) {
        eprintln!("error: {e}");
        return 2;
    }
    if report.proven_at_least(cli.fail_on) > 0 {
        1
    } else {
        0
    }
}

fn emit(cli: &Cli, report: &ScanReport, color: bool) -> std::io::Result<()> {
    if let Some(dest) = &cli.json {
        write_output(dest, &report::json::render(report))?;
    }
    if let Some(dest) = &cli.sarif {
        write_output(dest, &report::sarif::render(report))?;
    }
    if let Some(path) = &cli.report {
        std::fs::write(path, report::markdown::render(report))?;
    }
    let summary = report::console::render(report, color && std::io::stdout().is_terminal());
    if cli.stdout_taken() {
        eprint!("{summary}");
    } else {
        print!("{summary}");
    }
    for (flag, dest) in [
        ("JSON", cli.json.as_deref()),
        ("SARIF", cli.sarif.as_deref()),
    ] {
        if let Some(d) = dest.filter(|d| *d != "-") {
            eprintln!("{flag} written to {d}");
        }
    }
    if let Some(p) = &cli.report {
        eprintln!("Markdown report written to {}", p.display());
    }
    Ok(())
}

async fn run_plain(
    scanner: crate::engine::Scanner,
    quiet: bool,
    color: bool,
) -> anyhow::Result<ScanReport> {
    let (sink, mut rx) = EventSink::channel();
    let printer = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if quiet {
                continue;
            }
            match ev {
                ScanEvent::Phase(p) => eprintln!("[*] phase: {p:?}"),
                ScanEvent::Info(m) => eprintln!("[*] {m}"),
                ScanEvent::Warn(m) => eprintln!("[!] {m}"),
                ScanEvent::CheckStarted(_) | ScanEvent::CheckFinished(_) => {}
                ScanEvent::Finding(f) => {
                    let tag = if f.is_proven() {
                        "[+]"
                    } else if f.category == crate::finding::Category::Hardening {
                        "[i]"
                    } else {
                        "[?]"
                    };
                    eprintln!("{tag} {}", report::console::finding_line(&f, color));
                }
            }
        }
    });
    if !quiet {
        eprintln!(
            "[*] msscan {} — only scan systems you are authorized to test",
            env!("CARGO_PKG_VERSION")
        );
    }
    // Ctrl-C drops the scan future, which kills headless Chrome and removes
    // its temporary profile, instead of the process dying mid-way.
    let report = tokio::select! {
        r = scanner.run(sink) => r,
        _ = tokio::signal::ctrl_c() => {
            printer.abort();
            return Err(anyhow::anyhow!("scan interrupted (Ctrl-C)"));
        }
    };
    let _ = printer.await;
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags() {
        let cli = Cli::try_parse_from([
            "msscan",
            "example.com",
            "--rate",
            "5",
            "--scope",
            "*.example.com",
            "-H",
            "X-Test: 1",
            "--json",
            "--checks",
            "redirect,headers",
        ])
        .unwrap();
        assert_eq!(cli.json.as_deref(), Some("-"));
        let cfg = cli.to_config().unwrap();
        assert_eq!(cfg.client.rate, 5.0);
        assert_eq!(cfg.client.headers, vec![("X-Test".into(), "1".into())]);
        assert!(
            cfg.scope
                .allows(&url::Url::parse("https://api.example.com").unwrap())
        );
        assert!(cfg.check_enabled("redirect"));
        assert!(!cfg.check_enabled("exposed-files"));
    }

    #[test]
    fn rejects_unknown_check_and_bad_header() {
        let cli = Cli::try_parse_from(["msscan", "a.test", "--checks", "nope"]).unwrap();
        assert!(cli.to_config().unwrap_err().contains("unknown check"));
        let cli = Cli::try_parse_from(["msscan", "a.test", "-H", "novalue"]).unwrap();
        assert!(cli.to_config().is_err());
    }

    #[test]
    fn json_with_file() {
        let cli = Cli::try_parse_from(["msscan", "a.test", "--json", "out.json"]).unwrap();
        assert_eq!(cli.json.as_deref(), Some("out.json"));
        assert!(!cli.stdout_taken());
    }
}
