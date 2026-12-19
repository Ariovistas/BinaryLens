"""Static analysis pipeline. Pure function: bytes + request -> result envelope.

Runs inside the worker process. It reads bytes only; it never executes, loads
or maps the sample, and it makes no network calls.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from . import SCHEMA_VERSION, __version__
from .composition import collect_components
from .content import entropy_profile, extract_strings
from .elf import ELFImage
from .errors import BinaryLensError
from .evidence import FACT, HEURISTIC, Collector
from .formats import ELF, PE, detect
from .pe import PEImage
from .ranges import ByteView
from .rules import run_rules

STAGES = [
    "format",
    "headers",
    "sections",
    "imports",
    "metadata",
    "resources",
    "certificate",
    "strings",
    "entropy",
    "components",
    "rules",
]


def analyze(data: bytes, request: dict, rules: dict) -> dict:
    view = ByteView(data)
    col = Collector(view)
    stages: dict[str, dict] = {}
    extra: dict = {}

    def run(stage: str, fn: Callable[[], object], requires: list[str] | None = None) -> object:
        for dep in requires or []:
            if stages.get(dep, {}).get("status") not in ("COMPLETE", "PARTIAL"):
                stages[stage] = {"id": stage, "status": "NOT_AVAILABLE", "elapsed_ms": 0, "reason": f"depends on {dep}"}
                return None
        t0 = time.perf_counter()
        n_diag = len(col.diagnostics)
        try:
            out = fn()
            status = (
                "PARTIAL"
                if any(d["stage"] == stage and d["severity"] == "warning" for d in col.diagnostics[n_diag:])
                else "COMPLETE"
            )
            stages[stage] = {"id": stage, "status": status}
        except BinaryLensError as e:  # checked-range failure: degrade this stage only
            col.diag(stage, e.code, e.message, "error")
            stages[stage] = {"id": stage, "status": "FAILED", "error": e.code}
            out = None
        stages[stage]["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 3)
        return out

    fmt, reason = detect(view)
    col.observe("format", {"format": fmt, "reason": reason}, [view.span(0, min(view.size, 4))], "magic", FACT, "format")
    stages["format"] = {"id": "format", "status": "COMPLETE" if fmt in (PE, ELF) else "UNSUPPORTED", "elapsed_ms": 0}
    img = None
    sections: list[dict] = []
    if fmt == PE:
        img = run("headers", lambda: PEImage(view, col), ["format"])
        if img:

            def pe_sections() -> None:
                img.parse_sections()
                extra["layout"] = img.layout_checks()

            run("sections", pe_sections, ["headers"])
            sections = img.sections
            extra["imports"] = run(
                "imports", lambda: {"libraries": img.parse_imports(), "exports": img.parse_exports()}, ["sections"]
            )

            def pe_meta() -> None:
                extra["rich"] = _soft(col, "metadata", img.parse_rich)
                extra["debug"] = _soft(col, "metadata", img.parse_debug)
                extra["tls"] = _soft(col, "metadata", img.parse_tls)
                extra["checksum"] = img.checksum()
                img.mitigations()

            run("metadata", pe_meta, ["headers"])
            extra["resources"] = run("resources", img.parse_resources, ["sections"])
            run("certificate", img.parse_certificate, ["headers"])
    elif fmt == ELF:
        img = run("headers", lambda: ELFImage(view, col), ["format"])
        if img:

            def secs() -> None:
                img.parse_segments()
                img.parse_sections()
                img.entry_check()

            run("sections", secs, ["headers"])
            sections = img.sections

            def imps() -> None:
                img.parse_dynamic()
                img.parse_dynsym()
                _soft(col, "imports", img.parse_verneed)

            run("imports", imps, ["sections"])

            def elf_meta() -> None:
                extra["notes"] = _soft(col, "metadata", img.parse_notes)
                extra["comment"] = img.parse_comment()
                img.mitigations()

            run("metadata", elf_meta, ["sections"])
            stages["resources"] = {
                "id": "resources",
                "status": "NOT_APPLICABLE",
                "elapsed_ms": 0,
                "reason": "ELF has no Windows resource tree",
            }
            stages["certificate"] = {
                "id": "certificate",
                "status": "NOT_APPLICABLE",
                "elapsed_ms": 0,
                "reason": "ELF has no embedded certificate table",
            }

    if fmt in (PE, ELF):
        extra["strings"] = run("strings", lambda: extract_strings(view))
        extra["entropy"] = run("entropy", lambda: entropy_profile(view, sections))
        extra["components"] = run("components", lambda: collect_components(view, col, sections))
        if extra["components"]:
            for c in extra["components"]["components"]:
                c.pop("observation", None)
        budget = float(request.get("limits", {}).get("rules_budget_s", 5.0))
        rr = run("rules", lambda: run_rules(view.data, rules, sections, budget))
        if rr is not None:
            if rr["not_evaluated"]:
                col.diag(
                    "rules",
                    "BL_TIMEOUT",
                    f"{len(rr['not_evaluated'])} rule(s) not evaluated within the "
                    f"time or match budget; absence of a match is not a result for them",
                )
                stages["rules"]["status"] = "PARTIAL"
            for m in rr["matches"]:
                spans = [view.span(o, p["length"]) for p in m["patterns"].values() for o in p["offsets"][:8]]
                col.observe(
                    "rule.match",
                    {"rule": m["rule"], "description": m["description"], "patterns": sorted(m["patterns"])},
                    spans,
                    "local-rules",
                    HEURISTIC,
                    "rules",
                )
            extra["rules"] = {
                "bundle": rules["name"],
                "version": rules.get("version"),
                "digest": rules["digest"],
                "matches": rr["matches"],
                "evaluated": rr["evaluated"],
                "not_evaluated": rr["not_evaluated"],
                "truncated": rr["truncated"],
            }
    for s in STAGES:
        stages.setdefault(
            s,
            {
                "id": s,
                "status": "NOT_AVAILABLE",
                "elapsed_ms": 0,
                "reason": "format not supported" if fmt not in (PE, ELF) else "not run",
            },
        )

    summary = _summary(fmt, img, col, extra)
    return {
        "schema_version": SCHEMA_VERSION,
        "job_id": request["job_id"],
        "nonce": request["nonce"],
        "artifact": dict(request["artifact"]),
        "profile_digest": request["profile_digest"],
        "tool_manifest": [
            {"name": "binarylens-core", "version": __version__},
            {"name": "rules", "version": rules["digest"][:16]},
        ],
        "summary": summary,
        "stages": [stages[s] for s in STAGES],
        "observations": col.observations,
        "diagnostics": col.diagnostics,
        "strings": extra.get("strings"),
        "entropy": extra.get("entropy"),
        "rules": extra.get("rules"),
        "components": extra.get("components"),
        "details": {
            k: extra.get(k)
            for k in ("layout", "rich", "debug", "tls", "checksum", "resources", "notes", "comment")
            if extra.get(k) is not None
        },
    }


def _soft(col: Collector, stage: str, fn: Callable[[], object]) -> object:
    """Run one sub-step; a checked-range failure is a warning for the stage, not a stage failure."""
    try:
        return fn()
    except BinaryLensError as e:
        col.diag(stage, e.code, e.message)
        return None


def _summary(fmt: str, img, col: Collector, extra: dict) -> dict:
    s: dict = {"format": fmt}
    fields = {o["value"]["name"]: o["value"] for o in col.observations if o["kind"] == "header.field"}
    if fmt == PE and img is not None:
        s.update(
            {
                "class": img.kind,
                "machine": fields.get("machine", {}).get("text"),
                "kind": "DLL" if img.is_dll else "executable",
                "subsystem": fields.get("subsystem", {}).get("text"),
                "entry_point": f"0x{img.entry_rva:x} (RVA)",
                "timestamp": fields.get("timestamp", {}).get("interpreted"),
            }
        )
    elif fmt == ELF and img is not None:
        s.update(
            {
                "class": img.kind,
                "byte_order": "little-endian" if img.le else "big-endian",
                "machine": fields.get("machine", {}).get("text"),
                "kind": fields.get("type", {}).get("text"),
                "entry_point": f"0x{img.entry:x}",
                "interpreter": img.interp,
            }
        )
    by_kind: dict[str, int] = {}
    for o in col.observations:
        by_kind[o["kind"]] = by_kind.get(o["kind"], 0) + 1
    s["sections"] = by_kind.get("section", 0)
    s["segments"] = by_kind.get("segment", 0)
    s["libraries"] = by_kind.get("import.library", 0)
    s["imported_symbols"] = by_kind.get("import.symbol", 0)
    s["exported_symbols"] = by_kind.get("export.symbol", 0)
    s["rule_matches"] = len((extra.get("rules") or {}).get("matches", []))
    ent = extra.get("entropy")
    s["file_entropy"] = ent["file"] if ent else None
    s["strings"] = extra["strings"]["count"] if extra.get("strings") else None
    s["components"] = len((extra.get("components") or {}).get("components", []))
    s["anomalies"] = by_kind.get("structure.anomaly", 0)
    vi = (extra.get("resources") or {}).get("version") if isinstance(extra.get("resources"), dict) else None
    if vi:
        s["product"] = vi.get("strings", {}).get("ProductName")
        s["file_version"] = vi.get("strings", {}).get("FileVersion") or vi.get("file_version")
    for o in col.observations:
        if o["kind"] == "elf.glibc_min":
            s["glibc_min"] = o["value"]["version"]
        elif o["kind"] == "elf.note" and o["value"].get("kind") == "build-id":
            s["build_id"] = o["value"]["value"]
    s["diagnostics"] = len(col.diagnostics)
    return s
