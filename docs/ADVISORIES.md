# Offline advisories

BinaryLens never contacts an advisory service. You import a snapshot file in OSV format, for
example records you exported for the ecosystems you use, and the tool matches the components it
found against that snapshot only.

```bash
binarylens advisories import examples/advisories/demo-osv-snapshot.json
binarylens advisories list
binarylens advisories match --analysis 6
```

The example snapshot is **fictional**: its IDs start with `BLDEMO-` and its packages are
`example.com/acme/*` and `bl-demo-*`. One record is malformed on purpose.

## Snapshot format

```json
{
  "source": "where these records came from",
  "fetched_at": "2026-12-01T00:00:00Z",
  "advisories": [
    {
      "id": "BLDEMO-2026-0001",
      "summary": "...",
      "modified": "2026-11-20T00:00:00Z",
      "affected": [{
        "package": {"ecosystem": "Go", "name": "example.com/acme/logfmt"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.4.3"}]}]
      }]
    }
  ]
}
```

Each record is validated on its own. A bad record is rejected with a reason and the rest are kept.
Withdrawn advisories are stored apart and never matched. A snapshot older than 30 days produces a
visible warning in the CLI, the web app and reports.

## Outcomes

Each component gets exactly one outcome per snapshot:

| Outcome | Meaning |
| --- | --- |
| `MATCH` | The exact version falls inside an advisory's affected range |
| `NO_MATCH_IN_SNAPSHOT` | No advisory in this snapshot affects it. This is not a statement that it is safe |
| `UNKNOWN` | An advisory names the package but its range cannot be evaluated, such as a `GIT` commit range |
| `NOT_RUN` | The component has no version, or its ecosystem is not supported |

Supported ecosystems: Go (module paths, `v`-prefixed SemVer) and crates.io (names compared without
case). Components come from Go build info and Rust `cargo auditable` data, which is a partial
inventory: a library linked without such metadata is invisible, so absence proves nothing.

## CycloneDX

`binarylens export --analysis 6 --format cyclonedx --out sbom.cdx.json` writes a CycloneDX 1.5 BOM
with the components, declared libraries as properties, the evidence offsets, and a composition
marked `incomplete`, so downstream tools do not read it as a complete inventory.
