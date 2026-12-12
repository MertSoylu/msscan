//! SQL injection, confirmed only when independent techniques agree.
//!
//! * **Error-based**: a quote makes a database error appear that the
//!   baseline does not show, a harmless alphanumeric suffix does not, and
//!   the error reproduces.
//! * **Boolean-blind**: `AND a=a` keeps the response identical to the
//!   baseline while `AND a=b` changes it, in three rounds with fresh random
//!   numbers, measured against the page's own noise.
//! * **Time-based** (opt-in, `--time-based`): `SLEEP(d)` delays the
//!   response by `d` seconds, `SLEEP(0)` does not, twice.
//!
//! A finding is confirmed when two techniques succeed. By default that
//! means error-based and boolean-blind must both hold; with `--time-based`
//! a time-based hit can stand in for either. One technique alone is
//! reported as unverified. Payloads are read-only (`AND` conditions,
//! sleeps); nothing writes to the database.

use super::{Check, ScanContext};
use crate::finding::{Confidence, Finding, Location, Severity};
use crate::http::{Request, Response};
use crate::sitemap::InjectionPoint;
use async_trait::async_trait;
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::Duration;

pub struct SqlInjection;

/// (dbms, pattern, syntax-level). Syntax-level errors can only come from
/// input reaching the SQL parser; type-conversion errors (which also occur
/// with parameterised queries) are deliberately not listed.
static DB_ERRORS: LazyLock<Vec<(&'static str, Regex, bool)>> = LazyLock::new(|| {
    let raw: &[(&str, &str, bool)] = &[
        (
            "MySQL",
            r"You have an error in your SQL syntax|check the manual that (?:corresponds|fits) to your (?:MySQL|MariaDB) server version for the right syntax",
            true,
        ),
        (
            "MySQL",
            r"Warning: mysqli?_|MySqlException|com\.mysql\.jdbc|MySQLSyntaxErrorException|Unknown column '[^']+' in '",
            false,
        ),
        (
            "PostgreSQL",
            r#"syntax error at or near "|unterminated quoted string at or near|syntax error at end of input"#,
            true,
        ),
        (
            "PostgreSQL",
            r"PostgreSQL.{0,40}ERROR|pg_query\(\)|PSQLException|Npgsql\.",
            false,
        ),
        (
            "Microsoft SQL Server",
            r"Unclosed quotation mark after the character string|Incorrect syntax near '",
            true,
        ),
        (
            "Microsoft SQL Server",
            r"Microsoft OLE DB Provider for SQL Server|\[SQL Server\]|System\.Data\.SqlClient\.SqlException|Microsoft SQL Native Client",
            false,
        ),
        (
            "Oracle",
            r"quoted string not properly terminated|ORA-0(?:0933|0907|1756|0921|0911)\b",
            true,
        ),
        ("Oracle", r"\bORA-\d{5}\b|Oracle error|oracle\.jdbc", false),
        (
            "SQLite",
            r#"near "[^"]{0,60}": syntax error|unrecognized token: "|incomplete input|unterminated string"#,
            true,
        ),
        (
            "SQLite",
            r"SQLite(?:3)?(?:/JDBCDriver|\.Exception| error)|System\.Data\.SQLite\.SQLiteException|sqlite3\.OperationalError|SQLITE_ERROR|no such column: ",
            false,
        ),
        (
            "IBM Db2",
            r"DB2 SQL error|SQLCODE=-\d+|CLI Driver.{0,20}DB2",
            false,
        ),
        (
            "Generic SQL",
            r"SQLSTATE\[\w+\]|Syntax error or access violation|PDOException|ODBC (?:SQL Server )?Driver|JDBC.{0,20}SQLException",
            false,
        ),
    ];
    raw.iter()
        .map(|(n, r, syn)| {
            (
                *n,
                Regex::new(&format!("(?i){r}")).expect("db error regex"),
                *syn,
            )
        })
        .collect()
});

fn html_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// A database error found in a response.
#[derive(Debug, Clone, PartialEq)]
pub struct DbError {
    pub dbms: &'static str,
    pub message: String,
    /// A parser-level syntax error.
    pub syntax: bool,
}

/// Database error signatures present in `body` (HTML entities decoded).
pub fn db_errors(body: &str) -> Vec<DbError> {
    let text = html_unescape(body);
    DB_ERRORS
        .iter()
        .filter_map(|(n, r, syntax)| {
            r.find(&text).map(|m| DbError {
                dbms: n,
                message: m.as_str().to_string(),
                syntax: *syntax,
            })
        })
        .collect()
}

/// Token-multiset similarity in [0, 1] (Dice coefficient over words).
pub fn similarity(a: &str, b: &str) -> f64 {
    fn counts(s: &str) -> HashMap<&str, usize> {
        let mut m = HashMap::new();
        for t in s
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
        {
            *m.entry(t).or_insert(0) += 1;
        }
        m
    }
    let (ca, cb) = (counts(a), counts(b));
    let (na, nb): (usize, usize) = (ca.values().sum(), cb.values().sum());
    if na + nb == 0 {
        return 1.0;
    }
    let common: usize = ca
        .iter()
        .map(|(t, n)| (*n).min(cb.get(t).copied().unwrap_or(0)))
        .sum();
    2.0 * common as f64 / (na + nb) as f64
}

/// Remove every rendering of the injected value so reflections of the
/// payload itself cannot make two responses differ.
fn normalize(body: &str, injected: &str) -> String {
    let mut s = body.to_string();
    let html = injected
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let variants = [
        injected.to_string(),
        html.clone(),
        html.replace('\'', "&#39;"),
        html.replace('\'', "&#x27;"),
        url::form_urlencoded::byte_serialize(injected.as_bytes()).collect::<String>(),
    ];
    for v in variants {
        // Short values ("1") would erase unrelated text.
        if v.len() >= 4 {
            s = s.replace(&v, " ");
        }
    }
    s
}

#[derive(Debug, Clone)]
struct Sample {
    status: u16,
    body: String,
    elapsed: Duration,
}

impl Sample {
    /// Normalise with the injected value and the parameter's original value
    /// removed, so every sample of one parameter is compared on equal terms.
    fn of(r: Response, injected: &str, original: &str) -> Self {
        Sample {
            status: r.status,
            body: normalize(&normalize(&r.body, injected), original),
            elapsed: r.elapsed,
        }
    }
}

#[derive(Debug, Clone)]
struct ErrorHit {
    breaker: String,
    dbms: &'static str,
    message: String,
    request: Request,
}

#[derive(Debug, Clone)]
struct BooleanHit {
    true_payload: String,
    false_payload: String,
    true_sim: f64,
    false_sim: f64,
    noise: f64,
    status: (u16, u16),
    request: Request,
}

#[derive(Debug, Clone)]
struct TimeHit {
    payload: String,
    delay: u64,
    slow: Vec<f64>,
    fast: f64,
    request: Request,
}

#[async_trait]
impl Check for SqlInjection {
    fn id(&self) -> &'static str {
        "sqli"
    }
    fn name(&self) -> &'static str {
        "SQL injection"
    }
    fn description(&self) -> &'static str {
        "Error-based + boolean-blind SQL injection (time-based with --time-based); confirmed only when two techniques agree"
    }

    async fn run(&self, ctx: &ScanContext) -> anyhow::Result<()> {
        let points = ctx.injection_points();
        ctx.progress.add_work(points.len() as u64);
        for ip in points {
            test_point(ctx, ip).await;
            ctx.progress.done(1);
        }
        Ok(())
    }
}

async fn send(ctx: &ScanContext, ip: &InjectionPoint, value: &str) -> Option<(Request, Response)> {
    let req = ip.request(value);
    let resp = ctx.client.send(&req).await.ok()?;
    Some((req, resp))
}

async fn error_based(
    ctx: &ScanContext,
    ip: &InjectionPoint,
    baseline: &Response,
) -> Option<ErrorHit> {
    let v = ip.original();
    let base_errors: Vec<&str> = db_errors(&baseline.body).iter().map(|e| e.dbms).collect();
    for breaker in ["'", "\"", "')", "\\"] {
        let value = format!("{v}{breaker}");
        let (req, resp) = send(ctx, ip, &value).await?;
        let Some(err) = db_errors(&resp.body)
            .into_iter()
            .filter(|e| !base_errors.contains(&e.dbms))
            .max_by_key(|e| e.syntax)
        else {
            continue;
        };
        // A non-syntax error must not appear for a harmless suffix too
        // (that would just be the app rejecting unexpected input). A syntax
        // error is only possible when the input reaches the SQL parser.
        if !err.syntax {
            let (_, control) = send(ctx, ip, &format!("{v}{}", crate::util::token("", 5))).await?;
            if db_errors(&control.body).iter().any(|e| e.dbms == err.dbms) {
                continue;
            }
        }
        // The error must reproduce.
        let (_, again) = send(ctx, ip, &value).await?;
        if !db_errors(&again.body).iter().any(|e| e.dbms == err.dbms) {
            continue;
        }
        return Some(ErrorHit {
            breaker: breaker.to_string(),
            dbms: err.dbms,
            message: err.message,
            request: req,
        });
    }
    None
}

/// (name, true template, false template). `{v}` original value, `{a}`/`{b}` numbers.
const BOOLEAN_TEMPLATES: &[(&str, &str, &str)] = &[
    ("numeric", "{v} AND {a}={a}", "{v} AND {a}={b}"),
    (
        "single-quoted string",
        "{v}' AND '{a}'='{a}",
        "{v}' AND '{a}'='{b}",
    ),
    (
        "double-quoted string",
        "{v}\" AND \"{a}\"=\"{a}",
        "{v}\" AND \"{a}\"=\"{b}",
    ),
    (
        "single-quoted, commented",
        "{v}' AND {a}={a}-- -",
        "{v}' AND {a}={b}-- -",
    ),
    (
        "numeric, commented",
        "{v} AND {a}={a}-- -",
        "{v} AND {a}={b}-- -",
    ),
    (
        "parenthesised string",
        "{v}') AND ('{a}'='{a}",
        "{v}') AND ('{a}'='{b}",
    ),
];

fn fill(t: &str, v: &str, a: u64, b: u64) -> String {
    t.replace("{v}", v)
        .replace("{a}", &a.to_string())
        .replace("{b}", &b.to_string())
}

const ROUNDS: usize = 3;

async fn boolean_based(
    ctx: &ScanContext,
    ip: &InjectionPoint,
    baselines: &[Sample],
) -> Option<BooleanHit> {
    let v = ip.original();
    let base = &baselines[0];
    let mut noise: f64 = 0.0;
    for i in 0..baselines.len() {
        for j in i + 1..baselines.len() {
            noise = noise.max(1.0 - similarity(&baselines[i].body, &baselines[j].body));
        }
    }
    if baselines.iter().any(|b| b.status != base.status) || noise > 0.15 {
        return None; // the page is too unstable to compare
    }
    let true_floor = 1.0 - noise - 0.02;
    let gap = (3.0 * noise).max(0.10);

    'templates: for (_name, t_true, t_false) in BOOLEAN_TEMPLATES {
        let mut falses: Vec<Sample> = Vec::new();
        let mut first: Option<(String, String, f64, f64, u16, Request)> = None;
        for round in 0..ROUNDS {
            let a = crate::util::number(4);
            let mut b = crate::util::number(4);
            while b == a {
                b = crate::util::number(4);
            }
            let tv = fill(t_true, v, a, b);
            let fv = fill(t_false, v, a, b);
            let (treq, tr) = send(ctx, ip, &tv).await?;
            let (_, fr) = send(ctx, ip, &fv).await?;
            let ts = Sample::of(tr, &tv, v);
            let fs = Sample::of(fr, &fv, v);
            let t_sim = similarity(&ts.body, &base.body);
            let f_sim = similarity(&fs.body, &base.body);
            let true_matches = ts.status == base.status && t_sim >= true_floor;
            let false_differs = fs.status != base.status || f_sim < t_sim - gap;
            if !(true_matches && false_differs) {
                continue 'templates;
            }
            if let Some(prev) = falses.last()
                && (prev.status != fs.status
                    || similarity(&prev.body, &fs.body) < 1.0 - noise - 0.05)
            {
                continue 'templates;
            }
            if round == 0 {
                first = Some((tv, fv, t_sim, f_sim, fs.status, treq));
            }
            falses.push(fs);
        }
        let (tv, fv, t_sim, f_sim, f_status, req) = first?;
        return Some(BooleanHit {
            true_payload: tv,
            false_payload: fv,
            true_sim: t_sim,
            false_sim: f_sim,
            noise,
            status: (base.status, f_status),
            request: req,
        });
    }
    None
}

const TIME_TEMPLATES: &[(&str, &str)] = &[
    ("MySQL", "{v} AND SLEEP({d})"),
    ("MySQL", "{v}' AND SLEEP({d}) AND '1'='1"),
    ("MySQL", "{v}' AND SLEEP({d})-- -"),
    ("PostgreSQL", "{v}' AND 1=(SELECT 1 FROM PG_SLEEP({d}))-- -"),
    ("PostgreSQL", "{v} AND 1=(SELECT 1 FROM PG_SLEEP({d}))"),
    ("Microsoft SQL Server", "{v}'; WAITFOR DELAY '0:0:{d}'-- -"),
    ("Microsoft SQL Server", "{v}; WAITFOR DELAY '0:0:{d}'-- -"),
];

async fn time_based(
    ctx: &ScanContext,
    ip: &InjectionPoint,
    baselines: &[Sample],
    dbms_hint: Option<&str>,
) -> Option<TimeHit> {
    let v = ip.original();
    let base_max = baselines
        .iter()
        .map(|b| b.elapsed.as_secs_f64())
        .fold(0.0, f64::max);
    if base_max > 3.0 {
        return None; // too slow to measure reliably
    }
    let timeout = ctx.config.client.timeout.as_secs_f64();
    let d = (base_max * 2.0).ceil().max(3.0) as u64;
    if d as f64 + base_max + 1.0 >= timeout {
        return None;
    }
    let mut templates: Vec<&(&str, &str)> = TIME_TEMPLATES.iter().collect();
    if let Some(h) = dbms_hint {
        templates.sort_by_key(|(n, _)| *n != h);
    }
    for (_dbms, t) in templates {
        let slow_v = t.replace("{v}", v).replace("{d}", &d.to_string());
        let fast_v = t.replace("{v}", v).replace("{d}", "0");
        let is_slow = |s: f64| s >= d as f64 * 0.9 && s >= base_max + d as f64 * 0.8;
        let Some((req, r1)) = send(ctx, ip, &slow_v).await else {
            continue;
        };
        let s1 = r1.elapsed.as_secs_f64();
        if !is_slow(s1) {
            continue;
        }
        let Some((_, r0)) = send(ctx, ip, &fast_v).await else {
            continue;
        };
        let s0 = r0.elapsed.as_secs_f64();
        if s0 >= base_max + 1.0 {
            continue;
        }
        let Some((_, r2)) = send(ctx, ip, &slow_v).await else {
            continue;
        };
        let s2 = r2.elapsed.as_secs_f64();
        if !is_slow(s2) {
            continue;
        }
        return Some(TimeHit {
            payload: slow_v,
            delay: d,
            slow: vec![s1, s2],
            fast: s0,
            request: req,
        });
    }
    None
}

async fn test_point(ctx: &ScanContext, ip: &InjectionPoint) {
    let original = ip.original().to_string();
    let mut baselines = Vec::new();
    let mut first_resp = None;
    for _ in 0..3 {
        let Some((_, r)) = send(ctx, ip, &original).await else {
            return;
        };
        if first_resp.is_none() {
            first_resp = Some(r.clone());
        }
        baselines.push(Sample::of(r, &original, &original));
    }
    let baseline = first_resp.expect("three baselines");

    let error = error_based(ctx, ip, &baseline).await;
    let boolean = boolean_based(ctx, ip, &baselines).await;
    let time = if ctx.config.time_based {
        time_based(ctx, ip, &baselines, error.as_ref().map(|e| e.dbms)).await
    } else {
        None
    };
    let hits = error.is_some() as usize + boolean.is_some() as usize + time.is_some() as usize;
    if hits == 0 {
        return;
    }
    ctx.report(build(ctx, ip, error, boolean, time, hits >= 2));
}

fn build(
    ctx: &ScanContext,
    ip: &InjectionPoint,
    error: Option<ErrorHit>,
    boolean: Option<BooleanHit>,
    time: Option<TimeHit>,
    confirmed: bool,
) -> Finding {
    let request = boolean
        .as_ref()
        .map(|b| b.request.clone())
        .or_else(|| error.as_ref().map(|e| e.request.clone()))
        .or_else(|| time.as_ref().map(|t| t.request.clone()))
        .expect("at least one technique");
    let mut techniques = Vec::new();
    let mut observations = Vec::new();
    let mut curls = Vec::new();
    if let Some(e) = &error {
        techniques.push("error-based");
        observations.push(format!(
            "error-based: appending `{}` produces a {} error (`{}`) absent from the baseline; reproduced twice",
            e.breaker,
            e.dbms,
            crate::util::truncate(&e.message, 120)
        ));
        curls.push(ctx.client.curl(&e.request));
    }
    if let Some(b) = &boolean {
        techniques.push("boolean-blind");
        observations.push(format!(
            "boolean-blind: `{}` matches the baseline (similarity {:.2}) while `{}` differs (similarity {:.2}, status {}→{}); consistent over {ROUNDS} rounds with fresh values, page noise {:.2}",
            b.true_payload, b.true_sim, b.false_payload, b.false_sim, b.status.0, b.status.1, b.noise
        ));
        let mut false_req = ip.request(&b.false_payload);
        false_req.headers = b.request.headers.clone();
        curls.push(ctx.client.curl(&b.request));
        curls.push(ctx.client.curl(&false_req));
    }
    if let Some(t) = &time {
        techniques.push("time-based");
        observations.push(format!(
            "time-based: `{}` ({}s delay) took {:.1}s and {:.1}s, the same query with a 0s delay {:.1}s",
            t.payload, t.delay, t.slow[0], t.slow[1], t.fast
        ));
        curls.push(format!("time {}", ctx.client.curl(&t.request)));
    }
    let dbms = error.as_ref().map(|e| e.dbms);
    let loc = Location {
        url: request.url.to_string(),
        method: request.method.clone(),
        parameter: Some(ip.name().to_string()),
    };
    let summary = if confirmed {
        format!(
            "Parameter `{}` is injectable: {} independently confirm it{}.",
            ip.name(),
            techniques.join(" and "),
            dbms.map(|d| format!(" ({d})")).unwrap_or_default()
        )
    } else {
        format!(
            "Only {} matched for `{}`; a second independent technique is required for proof.",
            techniques[0],
            ip.name()
        )
    };
    let mut b = Finding::builder(
        "sqli.injection",
        if confirmed {
            format!("SQL injection in `{}`", ip.name())
        } else {
            format!("Possible SQL injection in `{}` (one technique)", ip.name())
        },
        loc,
    )
    .severity(if confirmed { Severity::Critical } else { Severity::High })
    .confidence(if confirmed { Confidence::Confirmed } else { Confidence::Unverified })
    .summary(summary)
    .description("User input is concatenated into an SQL query. Attackers can read or modify data the application can access.")
    .remediation("Use parameterised queries / prepared statements for every query; never build SQL with string concatenation.")
    .curl(curls.join("\n"))
    .cwe(89)
    .reference("https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html");
    for o in observations {
        b = b.observe(o);
    }
    b.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_signatures() {
        let e = db_errors("Warning: You have an error in your SQL syntax; check the manual");
        assert_eq!(e[0].dbms, "MySQL");
        assert!(e[0].syntax);
        let sqlite = db_errors("SQLite error: near &quot;&#39;&quot;: syntax error");
        assert!(
            sqlite.iter().any(|e| e.dbms == "SQLite" && e.syntax),
            "{sqlite:?}"
        );
        assert_eq!(
            db_errors("ORA-01756: quoted string not properly terminated")[0].dbms,
            "Oracle"
        );
        assert!(db_errors("Welcome to our SQL tutorial").is_empty());
        // Type errors from parameterised queries are not evidence.
        assert!(db_errors("ERROR: invalid input syntax for type integer: \"1abc\"").is_empty());
    }

    #[test]
    fn similarity_bounds() {
        assert_eq!(similarity("a b c", "a b c"), 1.0);
        assert_eq!(similarity("a b c", "x y z"), 0.0);
        let s = similarity("product widget price 10", "product widget price 12");
        assert!(s > 0.7 && s < 1.0);
        assert_eq!(similarity("", ""), 1.0);
    }

    #[test]
    fn normalize_strips_reflections() {
        let inj = "1' AND '5'='5";
        let body = "You searched for 1&#39; AND &#39;5&#39;=&#39;5 and 1%27+AND+%275%27%3D%275";
        let n = normalize(body, inj);
        assert!(!n.contains("AND"), "{n}");
    }

    #[test]
    fn templates_fill() {
        assert_eq!(fill("{v}' AND '{a}'='{b}", "x", 1, 2), "x' AND '1'='2");
        for (_, t, f) in BOOLEAN_TEMPLATES {
            assert!(
                t.contains("{a}={a}") || t.contains("'{a}'='{a}") || t.contains("\"{a}\"=\"{a}")
            );
            assert!(f.contains("{b}"));
        }
    }
}
