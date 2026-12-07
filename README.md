# headerscan

A zero-dependency CLI that audits a website's HTTP security headers and scores them — the kind of check you'd run in CI before shipping a site.

Point it at a URL and it fetches the page (following redirects, hop by hop), grades ten header checks, and prints a score out of 100 with a letter grade. A `--fail-below` flag turns it into a CI gate: the command exits non-zero when a site scores below your threshold.

## What it checks

| Check | Weight | What counts as a pass |
| --- | --- | --- |
| Strict-Transport-Security | 20 | `max-age` ≥ 1 year with `includeSubDomains` (HTTPS only) |
| Content-Security-Policy | 20 | Present, no `unsafe-inline` / `unsafe-eval` |
| X-Frame-Options | 10 | `DENY` or `SAMEORIGIN` (or CSP `frame-ancestors`) |
| X-Content-Type-Options | 10 | `nosniff` |
| Referrer-Policy | 5 | A strict value, e.g. `strict-origin-when-cross-origin` |
| Permissions-Policy | 5 | Present |
| Cross-Origin-Opener/Embedder/Resource-Policy | 10 | All three present |
| Server information disclosure | 5 | No `Server` / `X-Powered-By` version leaks |
| Cookie flags | 10 | Every `Set-Cookie` has `Secure`, `HttpOnly`, `SameSite` |
| HTTP → HTTPS redirect | 5 | Plain HTTP redirects to HTTPS |

Partial credit: a present-but-weak header earns half its weight. Checks that don't apply (HSTS and the redirect check on plain HTTP, cookie checks when no cookies are set) are skipped and excluded from the score, so a site is never punished for a check that makes no sense for it.

Grades: A+ ≥ 95, A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, F < 60.

## Design decisions

- **Redirects are followed manually, one request per hop.** The default Go client follows redirects silently and hides the chain; headerscan re-issues each request so it can report every hop's status code and whether the chain ever left HTTPS.
- **Scoring is a pure function of the headers.** `audit.Audit` takes the final headers plus the redirect chain and returns a report — no I/O inside, which is why the whole scoring engine is testable against table-driven header fixtures with no network at all.
- **The body is never read.** Only headers matter for this audit, so the response body is drained (capped at 1 MiB) and discarded instead of downloaded.
- **Zero dependencies.** Only the standard library, so the binary builds anywhere Go runs.

## Usage

```sh
# Build
go build -o headerscan ./cmd/headerscan

# Audit a site
./headerscan check https://example.com

# JSON output for scripting
./headerscan check https://example.com --json

# CI gate: fail the build if the site scores below 80
./headerscan check https://example.com --fail-below 80
```

Example output:

```
headerscan  https://example.com
status     200   (42ms)
score      85/100  grade B

[PASS] Strict-Transport-Security                20/20  max-age=31536000; includeSubDomains
[FAIL] Content-Security-Policy                    0/20  header missing
       -> add a Content-Security-Policy, e.g. default-src 'self'
[PASS] X-Frame-Options                          10/10  DENY
...
```

Exit codes: `0` — score met the threshold; `1` — score below `--fail-below`; `2` — usage or fetch error.

## Tests

```sh
go test ./...
go vet ./...
```

Tests use `httptest` servers for the fetcher and table-driven header fixtures for the scorer — no external network access is needed to run the suite.

## Tech stack

- Go 1.23, standard library only
- `net/http` for fetching, `httptest` for tests
