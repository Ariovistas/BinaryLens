# Local rules

BinaryLens ships a small bundle of harmless marker rules (`src/binarylens/default_rules.json`) and
can run your own. A bundle is plain JSON that you can review line by line. Rules find bytes; a
match is an observation, never a diagnosis.

```json
{
  "name": "my-team-markers",
  "version": "1.0.0",
  "license": "Apache-2.0",
  "provenance": "Written by our build team",
  "rules": [
    {
      "id": "internal_build_tag",
      "description": "Our release pipeline stamps this text into every build",
      "tags": ["build"],
      "scope": {"sections": [".rdata", ".rodata"]},
      "condition": "any",
      "strings": [
        {"id": "tag", "ascii": "acme-release-pipeline"},
        {"id": "tag_wide", "wide": "acme-release-pipeline"},
        {"id": "magic", "hex": "DE AD ?? EF"}
      ]
    }
  ]
}
```

## Patterns

- `{"ascii": "text"}`, optionally with `"nocase": true`
- `{"wide": "text"}`: the same text as UTF-16LE, as Windows programs store it
- `{"hex": "4D 5A ?? 00"}`: bytes, with `??` for any byte

## Conditions and scope

- `condition`: `"any"` (default), `"all"` or `{"at_least": N}`
- `scope`: `"file"` (default), `"executable_sections"` or `{"sections": [".rdata"]}`

## Limits and validation

| Limit | Value |
| --- | --- |
| Rules per bundle | 200 |
| Patterns per rule | 16 |
| Bytes per pattern | 256 |
| Matches kept per pattern | 32 |
| Matches kept in total | 2,000 |
| Time budget | 5 s per run by default |

Bundles may not contain `include`, `import`, `module`, `compiled` or `yara` keys, unknown fields,
or duplicate IDs. Each validated bundle has a digest over its normalized form, recorded with every
analysis so you can tell exactly which rules ran. A rule that runs out of time is reported as not
evaluated, never as a clean result.

```bash
binarylens rules check my-rules.json
binarylens analyze --artifact 3 --rules my-rules.json
```
