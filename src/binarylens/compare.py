"""Compare two analyses (plan C014).

Collections are compared by stable keys, never by serialization order. A stage
that is incomplete on either side is reported as not comparable, so a missing
result is never mistaken for a removed one. A different rule bundle is
labelled as such instead of being read as a change in the binary.
"""

from __future__ import annotations

from collections import Counter


def _stage_ok(result: dict, stage: str) -> bool:
    return any(s["id"] == stage and s["status"] == "COMPLETE" for s in result["stages"])


def _obs(result: dict, kind: str) -> list[dict]:
    return [o["value"] for o in result["observations"] if o["kind"] == kind]


def _keyed_sections(result: dict) -> dict[str, dict]:
    seen: Counter = Counter()
    out = {}
    ent = {s["name"]: s.get("entropy") for s in (result.get("entropy") or {}).get("sections", [])}
    for s in _obs(result, "section"):
        seen[s["name"]] += 1
        key = s["name"] if seen[s["name"]] == 1 else f"{s['name']}#{seen[s['name']]}"
        size = s.get("raw_size", s.get("size"))
        out[key] = {"size": size, "permissions": s["permissions"], "entropy": ent.get(s["name"])}
    return out


def _symbol_key(v: dict) -> str:
    lib = v.get("library", "")
    name = v.get("name") or f"#{v.get('ordinal')}"
    return f"{lib}!{name}" if lib else name


def _version_info(result: dict) -> dict:
    for v in _obs(result, "pe.version_info"):
        out = {k: str(x) for k, x in (v.get("strings") or {}).items()}
        out.setdefault("FileVersion", str(v.get("file_version")))
        out.setdefault("ProductVersion", str(v.get("product_version")))
        return out
    return {}


def _overlay(result: dict) -> dict:
    ov = ((result.get("details") or {}).get("layout") or {}).get("overlay")
    return {"overlay": f"{ov['length']} bytes at offset {ov['offset']}"} if ov else {"overlay": "none"}


def _resource_keys(result: dict) -> set[str]:
    return {f"{v.get('type')}/{v.get('name')}/{v.get('language')}" for v in _obs(result, "pe.resource")}


def _certificate(result: dict) -> str:
    c = _obs(result, "certificate")
    return "absent" if not c or not c[0].get("present") else f"present ({len(c[0].get('entries', []))} entries)"


def _components(result: dict) -> dict:
    out = {}
    for c in (result.get("components") or {}).get("components", []):
        out[f"{c.get('ecosystem')}:{c.get('name')}"] = c.get("version") or "(no version)"
    return out


def compare(a: dict, b: dict) -> dict:
    ra, rb = a["result"], b["result"]
    changes: list[dict] = []
    notes: list[str] = []

    def add(area: str, change: str, key: str, before=None, after=None) -> None:
        changes.append({"area": area, "change": change, "key": key, "before": before, "after": after})

    def diff_sets(area: str, before: set, after: set) -> None:
        for k in sorted(after - before):
            add(area, "added", k)
        for k in sorted(before - after):
            add(area, "removed", k)

    def diff_maps(area: str, before: dict, after: dict) -> None:
        diff_sets(area, set(before), set(after))
        for k in sorted(set(before) & set(after)):
            x, y = before[k], after[k]
            if isinstance(x, dict) and isinstance(y, dict):
                for f in sorted(set(x) | set(y)):
                    if x.get(f) != y.get(f):
                        add(area, "changed", f"{k} {f}", x.get(f), y.get(f))
            elif x != y:
                add(area, "changed", k, x, y)

    same_bytes = ra["artifact"]["sha256"] == rb["artifact"]["sha256"]
    if ra["summary"]["format"] != rb["summary"]["format"]:
        notes.append("the two files have different formats; only size and hash are compared")
    else:
        fa = {v["name"]: v.get("raw", v.get("text")) for v in _obs(ra, "header.field") if v["name"] != "timestamp"}
        fb = {v["name"]: v.get("raw", v.get("text")) for v in _obs(rb, "header.field") if v["name"] != "timestamp"}
        diff_maps("header", fa, fb)
        if _stage_ok(ra, "sections") and _stage_ok(rb, "sections"):
            diff_maps("section", _keyed_sections(ra), _keyed_sections(rb))
        else:
            notes.append("sections: not comparable (stage incomplete in one analysis)")
        if _stage_ok(ra, "imports") and _stage_ok(rb, "imports"):
            diff_sets(
                "library", {v["library"] for v in _obs(ra, "import.library")}, {v["library"] for v in _obs(rb, "import.library")}
            )
            diff_sets(
                "import", {_symbol_key(v) for v in _obs(ra, "import.symbol")}, {_symbol_key(v) for v in _obs(rb, "import.symbol")}
            )
            diff_sets(
                "export", {_symbol_key(v) for v in _obs(ra, "export.symbol")}, {_symbol_key(v) for v in _obs(rb, "export.symbol")}
            )
        else:
            notes.append("imports/exports: not comparable (stage incomplete in one analysis)")
        diff_maps(
            "mitigation",
            {v["name"]: v["state"] for v in _obs(ra, "mitigation")},
            {v["name"]: v["state"] for v in _obs(rb, "mitigation")},
        )
        diff_maps("overlay", _overlay(ra), _overlay(rb))
        diff_maps("version info", _version_info(ra), _version_info(rb))
        diff_sets("resource", _resource_keys(ra), _resource_keys(rb))
        ca, cb = _certificate(ra), _certificate(rb)
        if ca != cb:
            add("certificate", "changed", "certificate table", ca, cb)
    if _stage_ok(ra, "components") and _stage_ok(rb, "components"):
        diff_maps("component", _components(ra), _components(rb))
    elif ra.get("components") or rb.get("components"):
        notes.append("components: not comparable (stage incomplete in one analysis)")
    da, db = (ra.get("rules") or {}).get("digest"), (rb.get("rules") or {}).get("digest")
    if da and db and da != db:
        notes.append("rule matches: not comparable (different rule bundles were used)")
    elif da and db:
        diff_sets("rule", {m["rule"] for m in ra["rules"]["matches"]}, {m["rule"] for m in rb["rules"]["matches"]})
    size_a, size_b = int(ra["artifact"]["size_decimal"]), int(rb["artifact"]["size_decimal"])
    stats = {
        "size": [size_a, size_b],
        "file_entropy": [ra["summary"].get("file_entropy"), rb["summary"].get("file_entropy")],
        "strings": [ra["summary"].get("strings"), rb["summary"].get("strings")],
    }
    return {
        "a": {"analysis": a["id"], "name": a["name"], "sha256": ra["artifact"]["sha256"]},
        "b": {"analysis": b["id"], "name": b["name"], "sha256": rb["artifact"]["sha256"]},
        "identical_bytes": same_bytes,
        "same_profile": ra["profile_digest"] == rb["profile_digest"],
        "changes": changes,
        "statistics": stats,
        "notes": notes,
    }
