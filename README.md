# BinaryLens

**Read-only static inspection of Windows (PE) and Linux (ELF) executables, with byte-level evidence for every claim.**

[![CI](https://github.com/Ariovistas/BinaryLens/actions/workflows/ci.yml/badge.svg)](https://github.com/Ariovistas/BinaryLens/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![Tests](https://img.shields.io/badge/tests-226%20passing-brightgreen)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

BinaryLens opens a program file the way a careful reviewer would: it reads the headers, sections,
imports, exports, hardening flags, version resources, certificate table, strings and embedded build
metadata, and it never runs, loads or maps the file. Every observation points back to the exact
bytes it came from, so you can check it in the hex view. Results are observations, not verdicts:
there is no "risk score", only facts, declared values, heuristics and things that could not be
determined, each labelled as such.

![Analysis overview in the web workbench](docs/screenshots/02-overview.png)

## Highlights

- **PE32/PE32+ and ELF32/ELF64 (little and big endian)** parsed from the specifications in pure
  Python, through a checked range reader that refuses every out-of-bounds or overflowing read.
- **Evidence on every observation.** Each one has a content-derived ID, a state
  (`FACT`, `DECLARED`, `HEURISTIC`, `UNKNOWN`) and the file offsets it came from.
- **Isolated worker.** Analysis runs in a separate Python process with a timeout, memory, CPU and
  file-write limits and a stripped environment. The host validates the result (job ID, nonce,
  hash, schema and every byte span) before storing it.
- **Hardening indicators.** ASLR, high-entropy ASLR, DEP, CFG, CET and SEH on Windows; NX stack,
  RELRO, PIE, CET IBT/SHSTK, stack-protector and FORTIFY indicators on Linux.
- **Components and offline advisories.** Go build info and Rust `cargo auditable` data become a
  partial inventory, exported as CycloneDX 1.5 and matched offline against an OSV-format snapshot.
- **Findings with review history.** Acknowledge or dismiss a finding with a reason. The review is
  kept against the file and flips to *needs review* if the evidence changes on re-analysis.
- **Compare two builds** section by section, import by import, flag by flag.
- **Web workbench** with no JavaScript, a strict Content Security Policy and CSRF-protected forms,
  plus a full CLI.
- **Reports** as JSON, HTML (with charts), PDF, CycloneDX or a zip bundle with a SHA-256 manifest.
- **A case store you can trust:** SQLite with migrations, content-addressed read-only blobs, a
  hash-chained audit log, `doctor`, and verified backup and restore.

## Screenshots

| | |
|---|---|
| ![Cases](docs/screenshots/01-home.png) Cases and recent analyses | ![Findings](docs/screenshots/03-findings.png) Findings with review states |
| ![Components](docs/screenshots/04-components-advisories.png) Go components and offline advisory matches | ![Hardening](docs/screenshots/05-hardening.png) Linux hardening indicators |
| ![Compare](docs/screenshots/06-compare.png) Comparing two versions of a program | ![Hex](docs/screenshots/07-hex.png) Bounds-checked hex view of the evidence |

A full HTML report from the demo is in [docs/sample-report.html](docs/sample-report.html), with
section entropy and layout charts. All samples are harmless files that BinaryLens builds itself.

## Architecture

```mermaid
flowchart LR
    subgraph Host["Host process"]
        CLI["CLI (Typer)"]
        WEB["Web workbench<br/>(FastAPI, no JS, strict CSP)"]
        SVC["Service layer"]
        VAL["Result validator<br/>job ID, nonce, hash,<br/>schema, byte spans"]
        STORE[("SQLite case store<br/>+ read-only blobs<br/>+ hash-chained audit")]
    end
    subgraph Worker["Worker process (timeout + rlimits, clean env)"]
        FMT["Format detection"] --> PARSE["PE / ELF parsers<br/>over a checked range reader"]
        PARSE --> CONTENT["Strings, entropy,<br/>local rules"]
        PARSE --> COMP["Components<br/>Go build info, cargo auditable"]
    end
    CLI --> SVC
    WEB --> SVC
    SVC -- "request envelope" --> Worker
    Worker -- "result envelope" --> VAL --> STORE
    STORE --> FIND["Findings + reviews"]
    STORE --> OSV["Offline OSV matching"]
    STORE --> CMP["Compare"]
    STORE --> REP["Reports: JSON, HTML, PDF,<br/>CycloneDX, bundle"]
```

More detail is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

Requires Python 3.11 or newer. No compiler, network access or external tools are needed.

```bash
git clone https://github.com/Ariovistas/BinaryLens.git
cd BinaryLens
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[web,pdf]"          # use ".[dev,web,pdf]" for tests and lint
```

### Run the demo

```bash
binarylens demo --out binarylens-demo
binarylens -w binarylens-demo/workspace serve      # then open http://127.0.0.1:8765
```

The demo builds 12 harmless sample files (Windows programs and a DLL, Linux programs for x86,
x86-64 and big-endian AArch64, a Go and a Rust program with embedded dependency data, and a few
deliberately damaged files), analyses them and walks through every feature. An excerpt:

```text
== 1. What each file is ====================================================
  analysis  file                 status       what it is               libs  comps  rules
  1         hello-win64.exe      COMPLETE     PE32+ x86-64 executable  2     0      4
  3         mathlib-win32.dll    COMPLETE     PE32 i386 DLL            2     0      2
  5         hello-linux-x64      COMPLETE     ELF64 x86-64 DYN         2     0      2
  6         go-inventory-linux   COMPLETE     ELF64 x86-64 EXEC        0     5      2
  8         hello-aarch64be      COMPLETE     ELF64 AArch64 EXEC       1     0      1
  9         broken-section.exe   PARTIAL      PE32+ x86-64 executable  1     0      1
  12        notes.txt            UNSUPPORTED  UNSUPPORTED              0     0      0

== 5. Offline advisory matching (snapshot 1: 5 records, 1 rejected) ========
go-inventory-linux:
  status   advisory          component                version  why
  MATCH    BLDEMO-2026-0001  example.com/acme/logfmt  v1.4.2   SEMVER range
  UNKNOWN  BLDEMO-2026-0005  example.com/acme/logfmt  v1.4.2   only a GIT commit range is given; a version cannot be placed on it

== 8. Compare two versions of the same program =============================
  + library    ADVAPI32.dll
  + import     ADVAPI32.dll!RegOpenKeyExW
  ~ mitigation Control Flow Guard: DECLARED -> NOT_DECLARED
  ~ overlay    overlay: none -> 2057 bytes at offset 10240
  ~ certificate certificate table: absent -> present (1 entries)

== 11. Workspace health ====================================================
schema v2  sqlite ok  blobs missing 0  mismatched 0  audit chain ok (32 entries)
```

The advisory snapshot in the demo is fictional (`BLDEMO-*` IDs, `example.com` modules) and includes
one malformed record on purpose, to show that bad records are rejected one by one.

### Docker

```bash
docker compose up --build            # seeds the demo on first start, serves on 127.0.0.1:8765
```

Or build and run the image yourself:

```bash
docker build -t binarylens .
docker run --rm -p 127.0.0.1:8765:8765 -v binarylens-data:/data binarylens
```

The image runs as a non-root user. The compose file also mounts the root filesystem read-only,
drops all capabilities and publishes the port on localhost only.

## Using the CLI

```bash
# one step: import, analyse and print an overview (files you built or trust)
binarylens scan build/app-linux build/app.exe

# or work in cases
binarylens case create --name "release 1.4 review"
binarylens import build/app-linux build/app.exe --case 1 --origin own
binarylens analyze --artifact 1
binarylens inspect --analysis 1 --view mitigations    # overview, sections, imports, strings, entropy, rules, evidence, ...
binarylens hex --analysis 1 --offset 512 --length 128
binarylens findings --analysis 1
binarylens review --analysis 1 --key pe.overlay --state DISMISSED --reason "installer payload, expected"
binarylens compare 1 2

# components and offline advisories
binarylens components --analysis 2
binarylens advisories import examples/advisories/demo-osv-snapshot.json
binarylens advisories match --analysis 2

# reports
binarylens export --analysis 1 --format html --out report.html
binarylens export --analysis 1 --format pdf --out report.pdf
binarylens export --analysis 2 --format cyclonedx --out sbom.cdx.json
binarylens export --analysis 1 --format bundle --out case.zip && binarylens verify-bundle case.zip

# workspace care
binarylens doctor
binarylens audit --limit 20
binarylens backup create backups/ws.zip && binarylens backup verify backups/ws.zip
binarylens rules check my-rules.json
```

Run `binarylens <command> --help` for every option. The full reference is in
[docs/CLI.md](docs/CLI.md).

### Files of unknown origin

Imports carry an origin. Files you built yourself or obtained from a source you trust are imported
with `--origin own` and analysed. Files imported with `--origin unknown` are stored by hash and
size but **not parsed**: the design plan requires a disposable, network-less VM before that is
allowed, and this build refuses with `BL_ISOLATION_REQUIRED` (exit code 5) rather than pretend that a
local process is a sandbox.

## Web workbench

`binarylens serve` starts a local workbench on `127.0.0.1:8765`. You can create cases, upload files,
analyse them, read every view (overview, findings, layout, imports, hardening, components, rules,
entropy, strings, hex, diagnostics, evidence), review findings, compare analyses, import advisory
snapshots, retry jobs and check workspace health.

It is built to be safe to point at hostile file contents: no JavaScript at all, a CSP of
`default-src 'none'`, CSRF tokens on every form, a Host allowlist, Origin checks, every file name
and string escaped, and exports served as downloads. See [docs/WEB.md](docs/WEB.md).

## Testing

```bash
pip install -e ".[dev,web,pdf]"
ruff check . && ruff format --check .
pytest -q                               # 226 tests, about 12 seconds
python scripts/qualification.py         # writes docs/QUALIFICATION.md
```

The tests cover the range reader (property-based with Hypothesis), header fuzzing, truncation at
every header boundary, both endiannesses and word sizes, malformed and contradictory tables, the
worker boundary (timeouts, oversized output, forged results, memory limits), store migrations, crash
recovery, backup and restore, the audit chain, advisory edge cases, CycloneDX validity, the web app's
security headers and CSRF, and the CLI. Where `gcc`, `readelf` and `go` are installed, programs
compiled during the test are checked against `readelf` and `go version -m` (they are built, never
run).

[docs/QUALIFICATION.md](docs/QUALIFICATION.md) maps the tests to the plan's acceptance tests T001 to
T054: 47 are covered and 7 are partial, each with the reason.

## Project layout

```text
src/binarylens/
  ranges.py       checked byte-range reader (bounds, overflow, count caps, inert text)
  formats.py      PE/ELF recognition by magic and minimum structure, never by extension
  pe.py           PE32/PE32+ headers, sections, imports, exports, TLS, resources, version info,
                  certificate table, debug directory, overlay, flags
  elf.py          ELF32/64 (LE/BE) header, segments, sections, dynamic linking, notes, flags
  content.py      strings (ASCII + UTF-16LE) and entropy
  composition.py  Go build info and Rust cargo-auditable components
  rules.py        local literal-pattern rules, validation and bundle digest
  evidence.py     typed observations with deterministic IDs and validated spans
  analyzer.py     stage pipeline with per-stage status
  worker.py       worker entry point (runs in its own process)
  protocol.py     request/result envelopes, resource limits, result validation
  store.py        SQLite case store, migrations, jobs, reviews, audit chain, backup
  findings.py     findings derived from observations, review states
  osv.py          offline OSV snapshot import and version matching
  cyclonedx.py    CycloneDX 1.5 export and validation
  compare.py      keyed comparison with "not comparable" handling
  report.py       JSON, HTML and bundle reports (pdf.py and charts.py alongside)
  service.py      shared operations for the CLI and the web app
  web.py          FastAPI workbench, with templates/ and static/
  fixtures.py     harmless PE/ELF sample factory used by the demo and tests
  cli.py          Typer CLI
scripts/          qualification matrix and screenshot capture
examples/         demo advisory snapshot
docs/             architecture, CLI, web, rules, advisories, qualification, screenshots
```

## Scope and limits

BinaryLens follows the design plan. This build implements most of its first release in
Python; the differences are listed plainly here.

| Area | This build | Full plan |
| --- | --- | --- |
| Parsing core | Pure-Python checked reader and PE/ELF parsers | Rust crates, fuzzed, reconciled against LIEF |
| Isolation | Separate process with limits; unknown-origin files refused | Disposable, network-less VM for unknown files |
| Rules | Literal ASCII/hex rules with validation and digests | Curated YARA bundles |
| Components | Go build info, Rust cargo auditable, declared libraries | Syft-based evidence |
| Certificates | Certificate-table structure only, trust `NOT_EVALUATED` | Qualified metadata parsing (still no trust verdict) |
| Interface | Web workbench and CLI | Qt desktop workbench and CLI |
| Qualification | 47 of 54 acceptance tests covered, 7 partial | All of T001 to T054, experiments and release gates |

## Security

BinaryLens is a defensive, read-only tool. It does not execute samples and has no malware-handling
features. Read [SECURITY.md](SECURITY.md) before using it on files you did not build.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, data flow, trust boundaries
- [docs/CLI.md](docs/CLI.md): every command
- [docs/WEB.md](docs/WEB.md): the workbench and its security headers
- [docs/RULES.md](docs/RULES.md): writing local rules
- [docs/ADVISORIES.md](docs/ADVISORIES.md): offline advisory snapshots and match outcomes
- [docs/QUALIFICATION.md](docs/QUALIFICATION.md): plan acceptance tests and their state
- [CHANGELOG.md](CHANGELOG.md)

## License

Apache-2.0 (see [LICENSE](LICENSE)).

---

Part of [my software portfolio](https://ariovistas.github.io): projects across AI, security, cloud, DevOps, backend and web.
