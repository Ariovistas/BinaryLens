# Web workbench

```bash
binarylens serve                     # http://127.0.0.1:8765
binarylens -w my-workspace serve --port 9000
```

The server binds to loopback by default. `--allow-remote` permits another address and exists for
containers, where the port is then published on localhost only (see `docker-compose.yml`).

## Pages

| Path | Page |
| --- | --- |
| `/` | Cases, recent analyses, create a case |
| `/cases/{id}` | Files in a case, upload (origin own or unknown), analyse, delete |
| `/analyses/{id}?tab=...` | Overview, findings, layout, imports, hardening, components, rules, entropy, strings, hex, diagnostics, evidence |
| `/analyses/{id}/export/{fmt}` | Download JSON, HTML, PDF, CycloneDX or a bundle |
| `/compare?a=..&b=..` | Compare two analyses |
| `/advisories` | Snapshots and import |
| `/jobs` | Jobs and retry |
| `/health` | `doctor` results and counts |
| `/healthz` | JSON health check for containers |

## Security controls

Everything shown comes from files that may be hostile, so the app is built to keep that content
inert.

| Control | Detail |
| --- | --- |
| No JavaScript | Not a single script; all interaction is plain HTML forms |
| Content Security Policy | `default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` |
| Other headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` |
| CSRF | Random token in an `HttpOnly`, `SameSite=Strict` cookie, checked against a hidden form field on every POST |
| Host allowlist | Loopback names plus any configured host; other `Host` headers get 400 |
| Origin check | A cross-site or `null` Origin on a POST is refused |
| Escaping | Jinja2 autoescape everywhere; SVG charts escape labels; control characters shown as escapes |
| Downloads | Exports use `Content-Disposition: attachment` and safe file names |
| Uploads | Same size and type checks as the CLI; stored read-only by hash |
| Errors | BinaryLens error codes map to 400/404/409/422/500 pages with no stack traces |

The tests in `tests/test_web.py` check each of these, including that no template contains an inline
style (the CSP would block it).
