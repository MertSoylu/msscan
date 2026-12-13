# msscan

**The web scanner that only tells you what it can prove.**

Every finding msscan reports was harmlessly triggered and verified: the XSS
payload actually ran in a real browser, the SQL injection answered to two
independent techniques, the leaked key was accepted by its provider's identity
endpoint, the Supabase table actually returned someone's email. Each one comes
with the evidence, a copy-paste `curl` that reproduces it, and a confidence
level. No false alarms — only proof.

[![CI](https://github.com/MertSoylu/msscan/actions/workflows/ci.yml/badge.svg)](https://github.com/MertSoylu/msscan/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

<p align="center">
  <img src="docs/demo.gif" alt="msscan scanning the local vulnerable lab: 28 proven findings in about 15 seconds, each with evidence and a reproducing curl" width="900">
</p>

> [!WARNING]
> **Only scan systems you own or are explicitly authorized to test.**
> Scanning other people's systems without permission is illegal in most
> countries. msscan is built for authorized testing only.

---

## Why msscan

Most scanners hand you a long list of "possible" issues and leave the hard
part — figuring out which ones are real — to you. msscan flips that around:

- **Proven or it is not a finding.** A finding is only listed under *proven
  vulnerabilities* after msscan has confirmed it. Things it could not prove are
  shown separately as *unverified candidates* and never count towards the exit
  code or the SARIF upload.
- **Every finding is reproducible.** You get the exact request, what was
  observed, and a `curl` command you can paste into a terminal to see it
  yourself (keys and cookies are never printed — they are re-extracted or
  read from your environment).
- **Built for vibe-coded apps.** Supabase without Row Level Security, Firebase
  in test mode, API keys shipped in the JavaScript bundle or its source map —
  the mistakes AI-built apps make most are first-class checks, verified with
  read-only requests.
- **Safe by default.** No destructive payloads, no writes, ~10 requests per
  second, and a scope that is locked to the target's host.
- **One binary.** Written in Rust. Headless Chrome is optional and only used to
  confirm XSS.

## Install

**Prebuilt binaries** — download the archive for your platform from the
[latest release](https://github.com/MertSoylu/msscan/releases/latest)
(Linux x86_64, macOS Intel and Apple Silicon, Windows x86_64), unpack it and
put `msscan` on your `PATH`. Each archive has a `.sha256` file next to it.

**With Cargo** (Rust 1.88+):

```sh
cargo install msscan
# or the latest development version
cargo install --git https://github.com/MertSoylu/msscan msscan
```

**Chrome for XSS proof** — msscan drives a headless Chrome/Chromium to confirm
that an XSS payload really executes. Chrome uses `--proxy` when given,
otherwise the `HTTP(S)_PROXY`/`NO_PROXY` environment variables. Any recent Chrome, Chromium or Edge
works; msscan finds it automatically, or point it at one with
`--chrome /path/to/chrome` or `MSSCAN_CHROME`. Without a browser the scan still
runs, and XSS candidates are listed as *unverified*. In containers running as
root, set `MSSCAN_CHROME_NO_SANDBOX=1`.

## Usage

```sh
msscan https://staging.example.com
```

On a terminal you get a live dashboard: counters for requests, pages, proven,
unverified and hardening findings, a throughput graph, the findings list with
severity badges, and the selected finding's evidence, reproduce command and fix.
`↑↓`/`jk` select, `g`/`G` jump to the first or last finding, `d`/`u` scroll the
evidence, `q` quits. On narrow terminals the panes stack. When the output is
not a TTY — CI, pipes — msscan switches to plain line output automatically
(`--no-tui` forces it).

| Scanning | Browsing the proof |
|---|---|
| ![msscan TUI while the checks run](docs/tui-scanning.png) | ![msscan TUI showing the evidence, reproduce command and fix of a leaked GitHub token](docs/tui-finding.png) |

*Recorded against the local lab with [`docs/demo.tape`](docs/demo.tape).*

```sh
# Reports for humans, machines and GitHub code scanning
msscan https://staging.example.com --report report.md --json out.json --sarif out.sarif

# Only some checks, slower, through Burp/ZAP, with an API host in scope
msscan https://app.example.com --checks xss,sqli --rate 3 \
       --proxy http://127.0.0.1:8080 --scope api.example.com

# Fail a CI job only for proven high/critical findings
msscan https://staging.example.com --fail-on high --no-tui
```

Exit codes: `0` nothing proven at or above `--fail-on` (default `low`),
`1` proven findings, `2` error. A target that cannot be reached, or whose
start URL redirects outside the scope, is an error (with a hint such as
`add --scope www.example.com`), never an empty "clean" scan. Ctrl-C (or `q`
in the dashboard) stops the scan cleanly. Run `msscan --help` for every option.

### Sample output

Against the deliberately vulnerable lab in this repository (abridged; the lab points key verification at its own mock of GitHub's `/user`):

```text
msscan 2.0.0 — http://127.0.0.1:8001/
19 pages · 4 scripts · 16 injection points · 391 requests · 6.4s · browser verification: on

PROVEN VULNERABILITIES (28)
  CRITICAL GitHub token exposed in JavaScript bundle — GET http://127.0.0.1:8001/assets/app.js
    id: MSS-SECRETS-16f5a431  confidence: confirmed
    evidence: GitHub token `ghp_L4…f6Gh` is live: the provider's read-only identity endpoint accepted it (GitHub user `lab-bot`).
      · found `ghp_L4…f6Gh` in JavaScript bundle http://127.0.0.1:8001/assets/app.js (line 10)
      · verification: GitHub user `lab-bot`
    reproduce: KEY=$(curl -s http://127.0.0.1:8001/assets/app.js | grep -oE '(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})' | grep -E '^ghp_L4.*f6Gh$' | head -1); curl -s http://127.0.0.1:8001/mock/github/user -H "Authorization: Bearer $KEY"

  CRITICAL SQL injection in `id` — GET http://127.0.0.1:8001/product?id=1+AND+7050%3D7050 [id]
    id: MSS-SQLI-34392984  confidence: confirmed
    evidence: Parameter `id` is injectable: error-based and boolean-blind independently confirm it (SQLite).
      · error-based: appending `'` produces a SQLite error (`unrecognized token: "`) absent from the baseline; reproduced twice
      · boolean-blind: `1 AND 7050=7050` matches the baseline (similarity 1.00) while `1 AND 7050=3391` differs (similarity 0.71, status 200→404); consistent over 3 rounds with fresh values, page noise 0.00
    reproduce: curl -sS -i -g 'http://127.0.0.1:8001/product?id=1%27'
               curl -sS -i -g 'http://127.0.0.1:8001/product?id=1+AND+7050%3D7050'
               curl -sS -i -g 'http://127.0.0.1:8001/product?id=1+AND+7050%3D3391'

  HIGH     Supabase table `profiles` leaks sensitive data to anyone (RLS not enforced) — GET http://127.0.0.1:8001/supabase/rest/v1/profiles?select=*&limit=1
  HIGH     Reflected XSS in `cb` — GET http://127.0.0.1:8001/widget?cb=%27%3Balert%28321372225%29%3B%2F%2F [cb]
    evidence: Payload `';alert(321372225);//` executed in headless Chrome on page load, without user interaction: alert(321372225) was called.
      · parameter `cb` is reflected unencoded in '-quoted JavaScript string
      · headless Chrome loaded the response and recorded alert(321372225)
  MEDIUM   Open redirect via `to` parameter — GET http://127.0.0.1:8001/hop?to=https%3A%2F%2Fmsscan-canary.example%2Frokyrnz1o [to]
      · → 302 Location: /redirect?next=https%3A%2F%2Fmsscan-canary.example%2Frokyrnz1o
      · → 302 Location: https://msscan-canary.example/rokyrnz1o
  …

UNVERIFIED CANDIDATES (1) — not counted, review manually
  HIGH     Possible SQL injection in `id` (one technique) — GET http://127.0.0.1:8001/article?id=1+AND+9127%3D9127 [id]

INFORMATIONAL (7)
  LOW      Content-Security-Policy header is missing — GET http://127.0.0.1:8001/
  INFO     Supabase table `posts` is readable by anyone — GET http://127.0.0.1:8001/supabase/rest/v1/posts?select=*&limit=1
  …
```

The safe twin of that lab — same pages, fixed code — produces **zero
findings**. That is a test in CI, not a promise in a README.

## What it checks

| Check | How it is proven |
|---|---|
| `xss` — reflected XSS | A unique canary finds every reflection and its context (HTML, attribute, URL attribute, script string, template literal, comment, `<title>`…). Context-aware payloads carrying a random number are replayed in headless Chrome; the finding is confirmed only if `alert(<that number>)` was actually called. Payloads that need a click are clicked and reported one severity lower. GET and POST. |
| `sqli` — SQL injection | Error-based (database error that a harmless control value does not produce) and boolean-blind (true/false conditions compared statistically over 3 rounds with fresh values, against measured page noise). **Confirmed only when two techniques agree.** Time-based (`--time-based`) is opt-in. One technique alone → unverified candidate. |
| `redirect` — open redirect | Redirect-like parameters get an external canary URL on a reserved, never-resolving host; msscan follows the chain (HTTP, meta refresh) inside scope and confirms only when it ends at the external host. The canary host is never contacted. |
| `exposed-files` — `.git`, `.env` | Content signatures: `.git/HEAD` must be a ref or hash *and* `.git/config` must have `[core]`; `.env` must parse as an env file. SPA catch-all pages and soft 404s do not match. Values are masked. |
| `supabase` | Project URL and keys are read from the bundle; tables come from PostgREST's OpenAPI document and `.from("…")` calls. RLS is tested with a single read-only `select=*&limit=1` per table. Rows with sensitive columns → confirmed; readable but non-sensitive → informational; empty → nothing. A `service_role` key is checked with the read-only admin user listing. **Never writes.** |
| `firebase` | Realtime Database `/.json?shallow=true` and Firestore `documents/<collection>?pageSize=1` without credentials, read-only. |
| `secrets` — leaked keys | GitHub, GitLab, Stripe, OpenAI, Anthropic, Slack, SendGrid, Hugging Face and AWS keys in JS bundles and source maps. Placeholders and low-entropy strings are dropped. A key counts only after the provider's **read-only identity endpoint** (`/user`, `/v1/account`, `auth.test`, STS `GetCallerIdentity`, …) accepts it; rejected keys are not reported. Keys are always masked. |
| `headers` | CSP, HSTS, framing, `nosniff`, referrer policy, version disclosure, cookie flags. Listed separately as informational hardening notes — low severity, no proof needed. |

The crawler is async and scope-locked: it follows links and forms, reads
JavaScript bundles (and their source maps) for API paths and
`fetch`/`axios` calls, honours `--depth` and `--max-pages`, and can respect
`robots.txt` with `--respect-robots`.

## How it compares

msscan is deliberately narrow. The tools below are excellent and cover far
more ground; msscan's angle is *proof by default*. This reflects default
behaviour as we understand it — corrections are welcome.

| | **msscan** | OWASP ZAP | Nuclei | Nikto |
|---|---|---|---|---|
| Reports only verified findings by default | ✅ unverified ones are separated | ➖ alerts with confidence levels | ➖ template matches | ❌ |
| XSS confirmed by execution in a real browser | ✅ | ➖ add-ons | ➖ some headless templates | ❌ |
| SQLi needs two independent techniques | ✅ | ❌ | ❌ | ❌ |
| Leaked keys verified with the provider | ✅ | ❌ | ➖ some templates | ❌ |
| Supabase RLS / Firebase rules tested | ✅ | ❌ | ➖ some templates | ❌ |
| Copy-paste `curl` per finding | ✅ | ➖ request/response | ✅ | ❌ |
| SARIF for GitHub code scanning | ✅ | ✅ | ✅ | ❌ |
| Single binary | ✅ (Chrome optional) | ❌ Java | ✅ | ❌ Perl |
| Breadth of checks | small, on purpose | very broad | huge template library | thousands of server checks |

## Outputs

- **TUI** — live dashboard: counters, throughput, findings with severity badges, and each finding's evidence, reproduce command and fix.
- **Plain** (`--no-tui`, automatic without a TTY) — `[+]` proven, `[?]` unverified, `[i]` informational.
- **JSON** (`--json [FILE]`) — the full report, including unverified candidates and hardening notes.
- **SARIF 2.1.0** (`--sarif [FILE]`) — proven findings, plus hardening notes at `note` level;
  unverified candidates are never included. Stable fingerprints, validated against the
  SARIF 2.1.0 schema, ready for `github/codeql-action/upload-sarif`.
- **Markdown** (`--report FILE`) — a shareable report.

Every finding has a stable `id` (`MSS-XSS-1a2b3c4d`), `rule_id`, `title`,
`severity`, `confidence` (`confirmed` / `unverified`), `category`
(`vulnerability` / `hardening`), `location`, `evidence`, `curl`, `cwe` and
`references`.

## Safety and ethics

- **Authorized testing only.** Do not point msscan at systems you do not own
  or have written permission to test.
- **No destructive payloads.** No `DROP`, no `UPDATE`, no stacked queries, no
  writes to Supabase or Firebase, no state-changing calls to key providers.
  Forms whose names look destructive (delete, logout, payment, …) are skipped;
  `--no-post` disables POST entirely.
- **Polite by default.** 10 requests/second (`--rate`), 8 concurrent
  requests, 10 s timeout, identifiable User-Agent (`--user-agent` to change).
- **Scope-locked.** Only the target host (on any port) is crawled and
  attacked; extend it explicitly with `--scope api.example.com` or
  `--scope '*.example.com'`. Headless Chrome is contained too: a generated
  proxy auto-config sends every out-of-scope request (including the
  browser's own background traffic) to a closed local port.
  The only requests that leave the scope are the read-only verification calls
  of the vibe-code checks, to the Supabase/Firebase project the target itself
  ships and to key providers' identity endpoints; `--no-backend-probes` and
  `--no-verify-keys` turn them off.
- **Secrets stay secret.** Keys, cookies and `Authorization` headers are masked
  in every output.

## Roadmap

v2.0 is the foundation. Planned for later releases:

- **Authenticated scanning** — session cookies / login flows, scanning behind auth.
- **SSRF** with out-of-band (OOB) confirmation.
- **CSRF** — missing or bypassable anti-CSRF protections, proven with a replay.
- **Subdomain takeover** — dangling DNS records verified against the provider.

Ideas and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Development

```sh
cargo test --workspace          # unit + integration tests against the local lab
cargo run -p msscan-lab         # vulnerable lab on :8001, safe twin on :8002
cargo run -- http://127.0.0.1:8001/ --rate 0 --provider-base http://127.0.0.1:8001
```

`--provider-base` (a hidden testing flag) sends Firestore and key-provider
verification calls to the lab's own mocks, so the lab's fake keys never reach
real services.

The integration tests never touch the internet: every check runs against an
in-repo, deliberately vulnerable axum app and its fixed twin, and the
third-party services (Supabase, Firebase, key providers) are local mocks.
Each check has a test that finds the bug and a test that stays silent on the
safe version.

The previous Python implementation (1.x) lives on the
[`legacy`](https://github.com/MertSoylu/msscan/tree/legacy) branch.

## License

[MIT](LICENSE)
