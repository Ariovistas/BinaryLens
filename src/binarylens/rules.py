"""Curated local marker rules (plan C010, without a YARA dependency).

A rule bundle is a small, reviewable JSON document. Each rule has up to 16 string patterns:

* ``{"ascii": "text"}`` (optionally ``"nocase": true``)
* ``{"wide": "text"}``: the same text as UTF-16LE, the way Windows programs store it
* ``{"hex": "4D 5A ?? 00"}``: bytes with ``??`` wildcard bytes

and a condition: ``"any"``, ``"all"`` or ``{"at_least": N}``. A ``scope`` limits where a rule
looks: ``"file"`` (default), ``"executable_sections"`` or ``{"sections": [".rdata"]}``.

Bundles are validated before use: no includes, modules, imports or precompiled blobs, bounded
sizes and counts, and a digest over the normalized bundle so every analysis records exactly
which rules it ran. Matching has a time budget; a rule that could not finish is reported as
not evaluated, never as a clean result. Matches are observations, not diagnoses.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from .errors import InvalidArgument, LimitExceeded
from .evidence import digest

MAX_RULES = 200
MAX_PATTERNS = 16
MAX_PATTERN_BYTES = 256
MAX_MATCHES_PER_PATTERN = 32
MAX_TOTAL_MATCHES = 2000
DEFAULT_BUDGET_S = 5.0
FORBIDDEN_KEYS = {"include", "includes", "import", "imports", "module", "modules", "compiled", "yara"}
RULE_KEYS = {"id", "description", "tags", "patterns", "strings", "condition", "scope", "references"}
BUNDLE_KEYS = {"name", "version", "license", "provenance", "description", "rules"}

DEFAULT_RULES = Path(__file__).with_name("default_rules.json")
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_HEX_TOKEN = re.compile(r"^(\?\?|[0-9A-Fa-f]{2})$")


def load_rules(path: str | Path | None = None) -> dict:
    p = Path(path) if path else DEFAULT_RULES
    try:
        raw = p.read_bytes()
    except OSError as e:
        raise InvalidArgument(f"cannot read rule file: {e.strerror}") from e
    if len(raw) > 1_000_000:
        raise LimitExceeded("rule file larger than 1 MB")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise InvalidArgument(f"rule file is not valid JSON: {e.msg}") from e
    return validate_rules(doc)


def _hex_tokens(text: str, rid: str, i: int) -> list[str]:
    tokens = text.replace(",", " ").split()
    if len(tokens) == 1 and len(tokens[0]) > 2:  # compact form "4d5a9000"
        t = tokens[0]
        if len(t) % 2:
            raise InvalidArgument(f"rule {rid}: pattern {i} hex has an odd number of digits")
        tokens = [t[j : j + 2] for j in range(0, len(t), 2)]
    for t in tokens:
        if not _HEX_TOKEN.match(t):
            raise InvalidArgument(f"rule {rid}: pattern {i} hex token {t!r} is not two hex digits or ??")
    if tokens and (tokens[0] == "??" or tokens[-1] == "??"):
        raise InvalidArgument(f"rule {rid}: pattern {i} hex cannot start or end with a wildcard")
    return [t.lower() for t in tokens]


def _compile_pattern(p: dict, rid: str, i: int) -> dict:
    if not isinstance(p, dict):
        raise InvalidArgument(f"rule {rid}: pattern {i} must be an object")
    kinds = [k for k in ("ascii", "wide", "hex") if k in p]
    if len(kinds) != 1:
        raise InvalidArgument(f"rule {rid}: pattern {i} needs exactly one of 'ascii', 'wide' or 'hex'")
    kind = kinds[0]
    val = p[kind]
    if not isinstance(val, str) or not val:
        raise InvalidArgument(f"rule {rid}: pattern {i} value must be a non-empty string")
    nocase = bool(p.get("nocase", False))
    if kind == "hex":
        tokens = _hex_tokens(val, rid, i)
        length = len(tokens)
        canon = " ".join(tokens)
    else:
        try:
            raw = val.encode("ascii")
        except UnicodeEncodeError as e:
            raise InvalidArgument(f"rule {rid}: pattern {i} text must be ASCII") from e
        length = len(raw) * (2 if kind == "wide" else 1)
        canon = val
    if length > MAX_PATTERN_BYTES:
        raise InvalidArgument(f"rule {rid}: pattern {i} must be 1..{MAX_PATTERN_BYTES} bytes")
    pid = p.get("id", f"p{i}")
    if not isinstance(pid, str) or not _ID.match(pid):
        raise InvalidArgument(f"rule {rid}: pattern id {pid!r} must be a simple identifier")
    return {"id": pid, "kind": kind, "value": canon, "nocase": nocase if kind != "hex" else False, "length": length}


def _regex(p: dict) -> re.Pattern:
    if p["kind"] == "hex":
        body = b"".join(b"." if t == "??" else re.escape(bytes.fromhex(t)) for t in p["value"].split())
        return re.compile(body, re.DOTALL)
    raw = p["value"].encode("ascii")
    if p["kind"] == "wide":
        parts = []
        for ch in raw:
            c = bytes([ch])
            if p["nocase"] and c.isalpha():
                parts.append(b"[" + re.escape(c.lower()) + re.escape(c.upper()) + b"]\x00")
            else:
                parts.append(re.escape(c) + b"\x00")
        return re.compile(b"".join(parts), re.DOTALL)
    return re.compile(re.escape(raw), re.IGNORECASE if p["nocase"] else 0)


def _condition(c: object, rid: str, n: int) -> dict:
    if c in (None, "any"):
        return {"type": "at_least", "n": 1}
    if c == "all":
        return {"type": "at_least", "n": n}
    if isinstance(c, dict) and set(c) == {"at_least"} and isinstance(c["at_least"], int) and 1 <= c["at_least"] <= n:
        return {"type": "at_least", "n": c["at_least"]}
    raise InvalidArgument(f"rule {rid}: condition must be 'any', 'all' or {{\"at_least\": 1..{n}}}")


def _scope(s: object, rid: str) -> dict:
    if s in (None, "file"):
        return {"type": "file"}
    if s == "executable_sections":
        return {"type": "executable_sections"}
    if (
        isinstance(s, dict)
        and set(s) == {"sections"}
        and isinstance(s["sections"], list)
        and 0 < len(s["sections"]) <= 16
        and all(isinstance(x, str) and len(x) <= 64 for x in s["sections"])
    ):
        return {"type": "sections", "names": sorted(s["sections"])}
    raise InvalidArgument(f"rule {rid}: scope must be 'file', 'executable_sections' or {{\"sections\": [...]}}")


def validate_rules(doc: dict) -> dict:
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        raise InvalidArgument("rule file must be an object with a 'rules' list")
    bad = set(doc) & FORBIDDEN_KEYS
    if bad:
        raise InvalidArgument(f"rule bundles may not use {sorted(bad)}: no includes, modules or compiled rules")
    unknown = set(doc) - BUNDLE_KEYS - {"digest"}
    if unknown:
        raise InvalidArgument(f"unknown bundle fields: {sorted(unknown)[:5]}")
    if len(doc["rules"]) > MAX_RULES:
        raise LimitExceeded(f"more than {MAX_RULES} rules")
    rules, seen = [], set()
    for r in doc["rules"]:
        if not isinstance(r, dict):
            raise InvalidArgument("each rule must be an object")
        rid = r.get("id")
        if not isinstance(rid, str) or not _ID.match(rid) or rid in seen:
            raise InvalidArgument(f"rule id {rid!r} must be unique, start with a letter and use letters, digits or _")
        bad = set(r) & FORBIDDEN_KEYS
        if bad:
            raise InvalidArgument(f"rule {rid}: {sorted(bad)} not allowed")
        unknown = set(r) - RULE_KEYS
        if unknown:
            raise InvalidArgument(f"rule {rid}: unknown fields {sorted(unknown)[:5]}")
        seen.add(rid)
        pats = r.get("strings", r.get("patterns", []))
        if not isinstance(pats, list) or not pats or len(pats) > MAX_PATTERNS:
            raise InvalidArgument(f"rule {rid}: needs 1..{MAX_PATTERNS} patterns")
        compiled = [_compile_pattern(p, rid, i) for i, p in enumerate(pats)]
        if len({p["id"] for p in compiled}) != len(compiled):
            raise InvalidArgument(f"rule {rid}: pattern ids must be unique")
        tags = r.get("tags", [])
        if not isinstance(tags, list) or len(tags) > 8 or not all(isinstance(t, str) and len(t) <= 32 for t in tags):
            raise InvalidArgument(f"rule {rid}: tags must be up to 8 short strings")
        rules.append(
            {
                "id": rid,
                "description": str(r.get("description", ""))[:200],
                "tags": sorted(tags),
                "condition": _condition(r.get("condition"), rid, len(compiled)),
                "scope": _scope(r.get("scope"), rid),
                "patterns": compiled,
            }
        )
    bundle = {
        "name": str(doc.get("name", "local"))[:80],
        "version": str(doc.get("version", "0"))[:32],
        "license": str(doc.get("license", "unspecified"))[:64],
        "provenance": str(doc.get("provenance", "operator supplied"))[:200],
        "rules": rules,
    }
    bundle["digest"] = digest(bundle)
    return bundle


def to_document(bundle: dict) -> dict:
    """Turn a validated bundle back into the source form (used to ship it to the worker)."""

    def pat(p: dict) -> dict:
        out = {"id": p["id"], p["kind"]: p["value"]}
        if p["nocase"]:
            out["nocase"] = True
        return out

    def cond(c: dict) -> object:
        return {"at_least": c["n"]}

    def scope(s: dict) -> object:
        return {"sections": s["names"]} if s["type"] == "sections" else s["type"]

    return {
        "name": bundle["name"],
        "version": bundle["version"],
        "license": bundle["license"],
        "provenance": bundle["provenance"],
        "rules": [
            {
                "id": r["id"],
                "description": r["description"],
                "tags": r["tags"],
                "condition": cond(r["condition"]),
                "scope": scope(r["scope"]),
                "strings": [pat(p) for p in r["patterns"]],
            }
            for r in bundle["rules"]
        ],
    }


def _ranges(scope: dict, size: int, sections: list[dict]) -> list[tuple[int, int]]:
    if scope["type"] == "file":
        return [(0, size)]
    out = []
    for s in sections:
        fb = s.get("file_backed")
        if isinstance(fb, dict):
            off, length = fb["offset"], fb["length"]
        elif fb is True:
            off, length = s["offset"], s["size"]
        else:
            continue
        if scope["type"] == "executable_sections" and "x" not in s.get("permissions", ""):
            continue
        if scope["type"] == "sections" and s.get("name") not in scope["names"]:
            continue
        out.append((off, off + length))
    return out


def run_rules(data: bytes, bundle: dict, sections: list[dict] | None = None, budget_s: float = DEFAULT_BUDGET_S) -> dict:
    """Return {matches, evaluated, not_evaluated, truncated}. Never raises on a timeout."""
    deadline = time.monotonic() + budget_s
    results, not_evaluated, total = [], [], 0
    truncated = False
    for r in bundle["rules"]:
        if time.monotonic() > deadline:
            not_evaluated.append(r["id"])
            continue
        ranges = _ranges(r["scope"], len(data), sections or [])
        hits = {}
        for p in r["patterns"]:
            rx = _regex(p)
            offs: list[int] = []
            for start, end in ranges:
                for m in rx.finditer(data, start, end):
                    if len(offs) >= MAX_MATCHES_PER_PATTERN:
                        truncated = True
                        break
                    offs.append(m.start())
                if len(offs) >= MAX_MATCHES_PER_PATTERN:
                    break
            if offs:
                hits[p["id"]] = {"offsets": offs, "length": p["length"], "truncated": len(offs) >= MAX_MATCHES_PER_PATTERN}
        if len(hits) >= r["condition"]["n"]:
            total += sum(len(h["offsets"]) for h in hits.values())
            if total > MAX_TOTAL_MATCHES:
                truncated = True
                not_evaluated.append(r["id"])
                continue
            results.append({"rule": r["id"], "description": r["description"], "tags": r["tags"], "patterns": hits})
    return {
        "matches": results,
        "evaluated": len(bundle["rules"]) - len(not_evaluated),
        "not_evaluated": not_evaluated,
        "truncated": truncated,
    }
