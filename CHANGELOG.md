# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [2.0.0] — 2026-12-14

A ground-up rewrite in Rust. msscan is now an evidence-first scanner: a
finding is only reported as a vulnerability after it has been harmlessly
triggered and verified, and every finding carries its evidence, a
copy-paste `curl` and a confidence level.

### Added

- Scope-locked async crawler: links, forms, JavaScript bundles and source
  maps (API paths, `fetch`/`axios` calls), depth and page limits, optional
  `robots.txt` support (`--respect-robots`), `--scope` to add hosts.
- `xss`: context-aware reflected XSS (HTML, attributes, URL attributes,
  script strings and code, template literals, comments, raw-text elements),
  confirmed by payload execution in headless Chrome; candidates are listed as
  unverified when no browser is available. GET and POST forms.
- `sqli`: error-based and statistically repeated boolean-blind detection,
  confirmed only when both techniques agree; optional time-based technique
  (`--time-based`).
- `redirect`: open redirects verified by following the redirect chain
  (HTTP and meta refresh) to an external canary host that is never contacted.
- `exposed-files`: `.git` and `.env` exposure verified by content signature.
- `supabase`: tables readable with the public anon key (read-only RLS test)
  and exposed `service_role` keys.
- `firebase`: Realtime Database and Firestore readable without
  authentication (read-only).
- `secrets`: API keys in JS bundles and source maps (GitHub, GitLab, Stripe,
  OpenAI, Anthropic, Slack, SendGrid, Hugging Face, AWS), verified only with
  each provider's read-only identity endpoint and masked in every output.
- `headers`: security header and cookie hardening notes, reported separately.
- Live terminal dashboard (counters, throughput graph, severity badges,
  evidence with reproduce command and fix, scrollable; panes stack on
  narrow terminals), plain line output (automatic without a TTY), `--json`,
  `--sarif` (GitHub code scanning), `--report` (Markdown), `--fail-on`.
- Safety defaults: 10 requests/second (`--rate`), concurrency limit,
  configurable User-Agent, extra headers, proxy support, no destructive
  payloads, no writes to third-party backends.
- A deliberately vulnerable lab (`lab/`) and its safe twin; every check is
  tested for finding the bug and for staying silent on the fixed version.
- A preflight request: an unreachable target, or a start URL that redirects
  outside the scope, is reported as an error (exit code 2) with an
  actionable hint instead of producing an empty scan.
- Headless Chrome is contained to the scope by a generated proxy
  auto-config and host-resolver rules; cancelled scans (Ctrl-C, `q`) kill
  Chrome and remove its temporary profile.
- Reproduce commands for leaked keys select exactly the reported key, even
  when a file holds several keys of the same kind.
- Dashboard: Home/End (`g`/`G`) jump to the first/last finding.
- Release workflow producing Linux, macOS and Windows binaries, with smoke
  tests and checksums.

### Removed

- The Python 1.x implementation. It remains available on the
  [`legacy`](https://github.com/MertSoylu/msscan/tree/legacy) branch.

[2.0.0]: https://github.com/MertSoylu/msscan/compare/legacy...v2.0.0
