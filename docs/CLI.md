# CLI reference

Every command takes the global option `-w/--workspace <path>` (or the `BINARYLENS_HOME` environment
variable). The default workspace is `./.binarylens`. Most commands accept `--json` for
machine-readable output.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 2 | Invalid argument or not found |
| 3 | Unsupported format, invalid byte range or a limit exceeded |
| 4 | Analysis did not finish (timeout, rejected worker result, or incomplete with `--strict`) |
| 5 | Isolation required: the file's origin is unknown |
| 6 | Storage or integrity error: a stored hash, bundle manifest or audit chain does not match |

## Cases and files

| Command | What it does |
| --- | --- |
| `case create --name TEXT` | Create a case and print its ID |
| `case list` | List cases |
| `case delete --case ID --yes` | Delete a case and blobs no other case uses |
| `import FILES... --case ID [--origin own\|unknown]` | Copy files into the store by SHA-256 |
| `artifacts` | List imported files and their latest analysis |
| `samples [FOLDER]` | Write the built-in harmless sample files |

## Analysis

| Command | What it does |
| --- | --- |
| `analyze --artifact ID [--rules FILE] [--strict]` | Analyse in the worker process |
| `scan FILES... [--case-name TEXT]` | Import and analyse in one step, then print an overview |
| `inspect --analysis ID --view VIEW` | Views: `overview`, `sections`, `segments`, `imports`, `exports`, `strings`, `entropy`, `mitigations`, `rules`, `diagnostics`, `evidence` |
| `hex --analysis ID --offset N --length N` | Raw bytes from the stored copy, up to 4 KiB |
| `compare A B` | Compare two analyses |
| `components --analysis ID` | Components from embedded build metadata |
| `jobs list` / `jobs retry JOB` | See and retry analysis jobs |

## Findings and review

| Command | What it does |
| --- | --- |
| `findings --analysis ID` | Findings with their review state |
| `review --analysis ID --key KEY --state ACKNOWLEDGED\|DISMISSED\|UNREVIEWED [--reason TEXT]` | Record a review (a reason is required to dismiss) |

## Advisories

| Command | What it does |
| --- | --- |
| `advisories import FILE` | Import an OSV snapshot; malformed records are rejected one by one |
| `advisories list` | List snapshots |
| `advisories match --analysis ID` | Match components against the newest snapshot |

## Reports

| Command | What it does |
| --- | --- |
| `export --analysis ID --format json\|html\|pdf\|cyclonedx\|bundle --out PATH [--include-strings]` | Write a report |
| `verify-bundle PATH` | Check a bundle against its SHA-256 manifest |

Strings are left out of reports unless you pass `--include-strings`, because they can contain
personal data or secrets.

## Workspace

| Command | What it does |
| --- | --- |
| `doctor` | Check SQLite, every blob's hash and the audit chain |
| `audit [--case ID] [--limit N]` | Show the audit log, newest first |
| `backup create OUT` / `backup verify PATH` / `backup restore PATH --to NEW_FOLDER` | Backups |
| `rules check FILE` | Validate a rule bundle and print its digest |
| `serve [--host H] [--port P] [--allow-remote]` | Run the web workbench |
| `demo [--out FOLDER]` | Build samples, analyse them and walk through every feature |
