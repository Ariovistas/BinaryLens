# Changelog

All notable changes to BinaryLens are listed here. Plan component IDs (C0xx) refer to the design plan.

## 0.9.0 (2026-12-18)

The build-out release: most of the plan's first release, end to end, with a web workbench.

### Added
- **Web workbench** (`binarylens serve`): cases, uploads, analysis, twelve analysis views, findings
  review, compare, advisory snapshots, jobs and health. No JavaScript, strict CSP, CSRF tokens,
  Host allowlist and Origin checks.
- **Deeper PE parsing:** TLS callbacks, resource tree, version information, debug directory,
  CFG and CET compatibility flags, overlay detection.
- **Deeper ELF parsing:** notes (build ID, GNU properties for CET), RELRO, PIE, BIND_NOW, stack
  protector and FORTIFY indicators, big-endian AArch64, stripped and sectionless files.
- **Components (C011):** Go build info and Rust `cargo auditable` data as a partial inventory.
- **Offline advisories (C012):** OSV snapshot import with per-record validation, SemVer range
  matching, withdrawn and stale handling, and four explicit outcomes.
- **CycloneDX 1.5 export** with evidence and an `incomplete` composition.
- **Findings and review (C016):** acknowledge or dismiss with a reason, full history, automatic
  *needs review* when evidence changes.
- **Store v2:** migrations with backup, jobs with retry, crash reconciliation, hash-chained audit
  log, `doctor`, verified backup and restore, case deletion with blob reference counting.
- **Reports:** PDF, SVG charts in HTML, zip bundles with a SHA-256 manifest and `verify-bundle`.
- **Isolation policy:** files of unknown origin are stored but refused for parsing
  (`BL_ISOLATION_REQUIRED`, exit 5) until a VM worker exists.
- **Rules:** scopes, conditions, wide strings, wildcards, validation, digests, time budget and
  `rules check`.
- `binarylens demo`: 12 harmless samples, a fictional advisory snapshot and an eleven-part tour.
- Dockerfile (non-root, health check), `docker-compose.yml` (read-only root, no capabilities,
  localhost only), Makefile and a GitHub Actions workflow (lint, tests on Python 3.11 to 3.13,
  Windows, demo, web smoke test, Docker build).
- `scripts/qualification.py`, which maps tests to the plan's acceptance tests T001 to T054 and
  writes `docs/QUALIFICATION.md`.
- Documentation: architecture, CLI, web, rules, advisories, screenshots and a sample report.

### Changed
- Tests grew from 24 to 226, including Hypothesis property tests, header fuzzing, worker-boundary
  attacks, and parity checks against `readelf` and `go version -m`.
- Symbolic links are refused at import with a clear message.

## 0.1.0b1 (beta)

First working slice of the BinaryLens design plan.

- Checked byte-range reader and format recognition by magic (C002).
- PE32/PE32+ headers, sections, imports (by name and ordinal), exports and certificate-table structure (C003, C005, C009).
- ELF32/ELF64 in both byte orders: header, segments, sections, interpreter, DT_NEEDED and dynamic symbols (C004, C005).
- Mitigation indicators for PE and ELF (C008), strings and entropy (C006, C007), local marker rules (C010-lite).
- Evidence-first observations with deterministic IDs and validated byte spans (C013).
- Content-addressed read-only case store in SQLite (C001, C018).
- Analysis in a separate, resource-limited worker process with a validated result envelope (C015-lite).
- Typer CLI, comparison (C014), JSON and HTML reports with strings left out by default (C017-lite).
- Built-in harmless sample factory and 24 tests, including a parity check against `readelf`.
