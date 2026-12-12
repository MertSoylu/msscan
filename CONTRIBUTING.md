# Contributing to msscan

Thanks for helping! msscan has one rule that shapes everything else:

> **A vulnerability is only reported when it has been proven.**

If a check cannot prove an issue, it reports an *unverified* candidate (or
nothing). A noisy check is a bug.

## Ground rules

- **Never scan systems you are not authorized to test** — including while
  developing. Tests and manual runs use the local lab in `lab/` only.
- **No destructive payloads.** No writes, deletes, stacked queries or
  state-changing requests. Third-party verification (key providers,
  Supabase, Firebase) must be read-only identity or `limit 1` style reads.
- **Secrets stay masked** in every output format, including the `curl`.

## Getting started

```sh
cargo test --workspace                 # unit + integration tests
cargo run -p msscan-lab                # vulnerable lab :8001, safe twin :8002
cargo run -- http://127.0.0.1:8001/ --rate 0 --provider-base http://127.0.0.1:8001
```

`--provider-base` (a hidden testing flag) sends Firestore and key-provider
verification calls to the lab's own mocks, so the lab's fake keys never reach
real services.

The XSS tests need Chrome or Chromium. Locally they are skipped when no
browser is found; CI on Linux sets `MSSCAN_REQUIRE_CHROME=1` so they must run.
In a container running as root, set `MSSCAN_CHROME_NO_SANDBOX=1`.

Before opening a pull request:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p msscan --no-default-features --all-targets -- -D warnings
cargo test --workspace
```

## Adding a check

1. Implement the `Check` trait (`src/checks/mod.rs`) in a new module and
   register it in `checks::registry()`.
2. Build findings with `Finding::builder(...)`: a clear title, severity,
   `Confidence::Confirmed` only after verification, evidence observations,
   a reproducing `curl`, a CWE and references.
3. Add a vulnerable route to `lab/src/vulnerable.rs` **and** its fixed twin
   to `lab/src/safe.rs` (or `lab/src/vibe.rs` for third-party mocks).
4. Add integration tests in `tests/integration/`: one that finds the bug and
   one that proves the safe twin produces nothing. The full safe-lab scan in
   `zero_false_positives.rs` must stay empty.

Third-party services are never called from tests: point them at the lab
with `Endpoints::all_at` (or the hidden `--provider-base` CLI flag). Fake keys
in the lab must not use formats that secret scanners recognise as real
credentials.

## Commit style

Conventional commit prefixes (`feat:`, `fix:`, `docs:`, `test:`, `chore:`)
are appreciated. Update `CHANGELOG.md` for user-visible changes.

## Reporting a security issue in msscan

Please open a private security advisory on GitHub instead of a public issue.
