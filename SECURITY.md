# Security policy

BinaryLens is a **read-only, static** inspection tool. It must never execute, load, map or
"try out" a file it inspects, and it makes no network requests.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.9.x | Yes |
| < 0.9 | No |

## What protects you today

- **No execution.** Files are only read as bytes. There is no emulator, debugger or loader.
- **Checked reads.** Every read goes through a range reader that rejects out-of-bounds offsets,
  integer overflow and runaway counts.
- **A separate worker process.** Parsing runs in `python -I` with a minimal environment, a
  timeout, and (on Linux and macOS) limits on memory, CPU time, file writes and core dumps. The
  host validates the result's job ID, nonce, hash, schema and every byte span before storing it.
- **Unknown files are not parsed.** The plan requires a disposable, network-less VM before files of
  unknown origin are analysed. Until that exists, such files are stored by hash and refused with
  `BL_ISOLATION_REQUIRED`. **The worker process is not a sandbox**, and this build does not claim
  to be one.
- **Read-only evidence.** Stored copies are content-addressed and read-only; `doctor` re-checks
  every hash and the hash-chained audit log.
- **A hardened web workbench.** No JavaScript, a `default-src 'none'` Content Security Policy,
  CSRF tokens, a Host allowlist against DNS rebinding, Origin checks, loopback binding by default
  and downloads as attachments. See [docs/WEB.md](docs/WEB.md).
- **Container defaults.** Non-root user, read-only root filesystem, no Linux capabilities,
  `no-new-privileges`, port published on localhost only.

## Safe use

- Use BinaryLens on files you built yourself, the built-in samples (`binarylens samples`), or
  software you obtained lawfully from a source you trust.
- Do not use it on live malware. It has no malware-handling features and none are planned for
  this release.
- Results are observations. A rule match is not a diagnosis, and no match is not a safety
  guarantee. `NO_MATCH_IN_SNAPSHOT` means only that the imported snapshot has no matching
  advisory. A certificate table being present does not mean anyone you trust signed the file.
- Extracted strings can contain secrets or personal data, so reports leave them out unless you
  pass `--include-strings`.
- Keep the web workbench on localhost. `--allow-remote` exists for containers whose port is then
  published on localhost only; there is no login, so do not expose it to a network.

## Reporting a vulnerability

If you find a way to make BinaryLens crash, hang, read outside a file's bounds, write outside its
workspace, run any part of a sample, or inject markup into the web workbench or a report, please
open a **private security advisory** on the repository instead of a public issue.

Include a harmless reproducer, for example a few bytes built with the sample factory in
`src/binarylens/fixtures.py`, rather than a real-world malicious file. You can expect an
acknowledgement within a week and a fix or a plan within 30 days.
