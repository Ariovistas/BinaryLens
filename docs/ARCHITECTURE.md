# Architecture

BinaryLens is split into a **host** that owns storage, the user interfaces and every decision about
trust, and a **worker** that does all parsing of file bytes. The worker's output is treated as
untrusted input until the host has validated it.

```mermaid
sequenceDiagram
    participant U as CLI / web
    participant S as Service layer
    participant DB as Case store (SQLite + blobs)
    participant W as Worker process
    U->>S: import file (origin own | unknown)
    S->>DB: copy to content-addressed blob (SHA-256, read-only), link to case, audit entry
    U->>S: analyse artifact
    S->>DB: create job (QUEUED -> RUNNING)
    alt origin unknown
        S-->>U: refuse, BL_ISOLATION_REQUIRED (exit 5), job REFUSED
    else origin own
        S->>W: request envelope (job ID, nonce, SHA-256, profile, limits, rule bundle)
        W->>W: re-hash the blob, detect format, parse, strings, entropy, rules, components
        W-->>S: result envelope on stdout (size-capped)
        S->>S: validate keys, job ID, nonce, hash, schema, depth and every byte span
        S->>DB: store analysis, observations, findings; job DONE; audit entry
    end
```

## Trust boundaries

| Boundary | What crosses it | Checks |
| --- | --- | --- |
| File system to store | The user's file | Regular files only (no links, devices or folders), size limit, SHA-256, blob written read-only |
| Host to worker | Request envelope | Fresh nonce and job ID; worker re-hashes the blob and refuses a mismatch |
| Worker to host | Result envelope | Output size cap, JSON schema, nonce and job ID echo, nesting depth, every span inside the file |
| Store to user | HTML, JSON, PDF, CSV-like text | Inert-text rendering, autoescaped templates, strict CSP, downloads as attachments |

## The worker

`protocol.run_worker` starts `python -I` with a minimal environment (only `PATH`,
`PYTHONDONTWRITEBYTECODE`, `PYTHONHASHSEED` and, on Windows, `SYSTEMROOT`). On Linux and macOS it
sets resource limits before the parser starts:

| Limit | Default |
| --- | --- |
| Address space | 2 GiB |
| CPU time | 60 s (also a wall-clock timeout) |
| Files written | 0 bytes (`RLIMIT_FSIZE`) |
| Core dumps | off |
| Result size | 32 MiB |
| Input size | 64 MiB |
| Rule matching budget | 10 s |

A timeout raises `AnalysisTimeout`, oversized output raises `ResultInvalid`, and either way the job
is marked failed with the reason and can be retried. **This is not a sandbox.** That is why files
of unknown origin are refused rather than parsed.

## Analysis stages

`analyzer.py` runs these stages and records a status for each one: `COMPLETE`, `PARTIAL`, `FAILED`,
`NOT_AVAILABLE`, `NOT_APPLICABLE` or `UNSUPPORTED`. A damaged structure stops only its own stage.

1. `format`: magic and minimum structure (never the file extension)
2. `headers`: DOS/COFF/optional header or ELF header
3. `sections`: section table, segments, overlaps, zero-fill, file/memory mapping
4. `imports`: imports, exports, `DT_NEEDED`, dynamic symbols
5. `metadata`: version information, debug directory, ELF notes, TLS
6. `resources`: PE resource tree (bounded depth and count)
7. `certificate`: PE certificate table structure (trust is never evaluated)
8. `strings`: ASCII and UTF-16LE with exact offsets
9. `entropy`: whole file and per section
10. `components`: Go build info, Rust `cargo auditable`
11. `rules`: local rule bundle with a time budget

## Observations

Every fact BinaryLens reports is an observation:

```json
{
  "id": "o-2240700f5be46d48",
  "stage": "metadata",
  "kind": "mitigation",
  "value": {"name": "ASLR (DYNAMIC_BASE)", "declared": true, "state": "DECLARED"},
  "evidence": [{"offset": "270", "length": "2"}],
  "method": "pe.dllcharacteristics",
  "state": "DECLARED"
}
```

The ID is a digest of the observation's content, so the same file analysed twice gives the same IDs. States:

- `FACT`: read directly from structure, such as a section's size
- `DECLARED`: what the file claims, such as a hardening flag; not proven at run time
- `HEURISTIC`: an inference, such as "stack protector indicator present"
- `UNKNOWN`: could not be determined, with the reason

## Store

SQLite (schema v2) next to a `blobs/` folder of content-addressed, read-only files.

- **Migrations** run on open, with a `.bak` copy made first.
- **Jobs** move through `QUEUED`, `RUNNING`, then `DONE`, `FAILED` or `REFUSED`. Work left
  `RUNNING` by a crash is marked `INTERRUPTED` on the next start (never silently deleted) and can
  be retried.
- **Reviews** are stored against the artifact and finding key, with full history. If a re-analysis
  changes a finding's value, its review becomes `NEEDS_REVIEW`.
- **Audit log** entries are hash-chained; `doctor` recomputes the chain and every blob's hash.
- **Backup** writes a zip with a manifest; `verify` checks it and `restore` only writes to a new,
  empty folder.
- **Delete** removes a case and any blob no other case still uses.

## Web app

FastAPI with Jinja2 templates and one CSS file. There is no JavaScript. See [WEB.md](WEB.md).
