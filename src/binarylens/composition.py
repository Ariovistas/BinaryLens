"""Software composition and component evidence (plan C011).

Identifies components only where the bytes themselves carry an identity:

* **Go build information** (``\\xff Go buildinf:``), written by the Go linker since 1.18 in its
  inline form. It names the main module, every dependency module with its version, and the Go
  toolchain version. Read from the bytes, never inferred.
* **Rust ``cargo auditable`` metadata** (a ``.dep-v0`` section holding zlib-compressed JSON),
  which lists every crate with its version and source.
* **Embedded version banners** for a few well-known C libraries (zlib, OpenSSL, libpng, SQLite).
  These are pattern matches on text and are labelled ``HEURISTIC`` with low confidence.

Declared linked libraries (DLL imports, ``DT_NEEDED``) are deliberately kept separate: a file
name such as ``libssl.so.3`` says which library the loader looks for, not which version is
installed, so no package or version is ever inferred from it.
"""

from __future__ import annotations

import json
import re
import zlib

from .evidence import DECLARED, HEURISTIC, Collector
from .ranges import ByteView, safe_text

GO_MAGIC = b"\xff Go buildinf:"
GO_SENTINEL_LEN = 16
MAX_GO_HITS = 4
MAX_COMPONENTS = 2000
MAX_DEP_V0_COMPRESSED = 4 * 1024 * 1024
MAX_DEP_V0_JSON = 8 * 1024 * 1024
GO_BUILD_KEYS = {
    "GOOS",
    "GOARCH",
    "GOAMD64",
    "GOARM",
    "GOARM64",
    "CGO_ENABLED",
    "-compiler",
    "-buildmode",
    "-trimpath",
    "-race",
    "vcs",
    "vcs.revision",
    "vcs.time",
    "vcs.modified",
    "DefaultGODEBUG",
}

BANNERS = [
    ("zlib", re.compile(rb"(?:in|de)flate ([0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2}){0,2}) Copyright")),
    ("openssl", re.compile(rb"OpenSSL ([0-9]\.[0-9]{1,2}\.[0-9]{1,2}[a-z]?)[ \x00]")),
    ("libpng", re.compile(rb"libpng version ([0-9]\.[0-9]{1,2}\.[0-9]{1,2})")),
    ("sqlite", re.compile(rb"SQLite version ([0-9]\.[0-9]{1,2}\.[0-9]{1,2})")),
]

_PURL_SAFE = re.compile(r"[^A-Za-z0-9.\-_~/]")


def _purl_part(text: str) -> str:
    return _PURL_SAFE.sub(lambda m: "%" + m.group(0).encode().hex().upper(), text)


def go_purl(path: str, version: str | None) -> str:
    base = f"pkg:golang/{_purl_part(path)}"
    return f"{base}@{_purl_part(version)}" if version and version != "(devel)" else base


def cargo_purl(name: str, version: str | None) -> str:
    base = f"pkg:cargo/{_purl_part(name)}"
    return f"{base}@{_purl_part(version)}" if version else base


def _uvarint(buf: bytes, pos: int) -> tuple[int, int]:
    result, shift = 0, 0
    for i in range(10):
        if pos + i >= len(buf):
            raise ValueError("varint runs past the end")
        b = buf[pos + i]
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos + i + 1
        shift += 7
    raise ValueError("varint too long")


def parse_go_modinfo(text: str) -> dict:
    """Parse the ``debug.BuildInfo`` text the Go linker embeds."""
    info: dict = {"path": None, "main": None, "deps": [], "settings": {}}
    last = None
    for line in text.splitlines()[:5000]:
        parts = line.split("\t")
        if parts[0] == "path" and len(parts) >= 2:
            info["path"] = parts[1]
        elif parts[0] in ("mod", "dep") and len(parts) >= 3:
            mod = {"path": parts[1], "version": parts[2], "sum": parts[3] if len(parts) > 3 else None}
            if parts[0] == "mod":
                info["main"] = mod
            else:
                info["deps"].append(mod)
            last = mod
        elif parts[0] == "=>" and len(parts) >= 2 and last is not None:
            last["replaced_by"] = {"path": parts[1], "version": parts[2] if len(parts) > 2 and parts[2] else None}
        elif parts[0] == "build" and len(parts) >= 2 and "=" in parts[1]:
            k, _, val = parts[1].partition("=")
            if k in GO_BUILD_KEYS:  # anything else (for example -ldflags) may carry secrets and is dropped
                info["settings"][k] = val[:120]
            else:
                info["settings_dropped"] = info.get("settings_dropped", 0) + 1
    return info


def normalize_go_version(v: str) -> str | None:
    """``go1.22.4`` -> ``1.22.4``; ``go1.21`` -> ``1.21.0``; ``go1.21rc2`` -> ``1.21.0-rc.2``."""
    m = re.fullmatch(r"go(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta)(\d+))?(?: .*)?", v.strip())
    if not m:
        return None
    major, minor, patch, pre, pre_n = m.groups()
    out = f"{major}.{minor}.{patch or 0}"
    return out + (f"-{pre}.{pre_n}" if pre else "")


def find_go_buildinfo(view: ByteView, col: Collector) -> list[dict]:
    data = view.data
    comps: list[dict] = []
    pos, hits = 0, 0
    while hits < MAX_GO_HITS:
        i = data.find(GO_MAGIC, pos)
        if i < 0:
            break
        pos = i + 1
        if i % 16:
            continue
        hits += 1
        if not view.contains(i, 32):
            col.diag("components", "BL_RANGE_INVALID", "Go build info header is truncated")
            continue
        flags = view.u8(i + 15)
        if not flags & 0x2:
            col.diag(
                "components",
                "BL_FORMAT_UNSUPPORTED",
                "Go build info uses the pre-1.18 pointer format; components NOT_SUPPORTED for this file",
                "info",
            )
            continue
        try:
            n, p = _uvarint(data, i + 32)
            if n > 256 or not view.contains(p, n):
                raise ValueError("bad Go version length")
            go_version = data[p : p + n].decode("ascii", "replace")
            p += n
            n, p = _uvarint(data, p)
            if n > MAX_DEP_V0_JSON or not view.contains(p, n):
                raise ValueError("bad module info length")
            mod_raw = data[p : p + n]
            end = p + n
        except ValueError as e:
            col.diag("components", "BL_RANGE_INVALID", f"Go build info: {e}")
            continue
        if len(mod_raw) >= 2 * GO_SENTINEL_LEN + 1:
            mod_raw = mod_raw[GO_SENTINEL_LEN:-GO_SENTINEL_LEN]
        info = parse_go_modinfo(mod_raw.decode("utf-8", "replace"))
        span = view.span(i, end - i)
        col.observe(
            "component.source",
            {
                "method": "go-buildinfo",
                "go_version": safe_text(go_version.encode()),
                "main_package": info["path"],
                "build_settings": info["settings"],
                "build_settings_dropped": info.get("settings_dropped", 0),
                "note": "settings outside a short allow-list (for example -ldflags) are dropped because they can carry secrets",
            },
            [span],
            "components.go",
            DECLARED,
            "components",
        )
        std = normalize_go_version(go_version)
        if std:
            comps.append(
                {
                    "ecosystem": "Go",
                    "name": "stdlib",
                    "version": std,
                    "purl": go_purl("stdlib", std),
                    "role": "toolchain",
                    "method": "go-buildinfo",
                    "confidence": "HIGH",
                    "evidence": [span.to_json()],
                }
            )
        if info["main"]:
            m = info["main"]
            comps.append(
                {
                    "ecosystem": "Go",
                    "name": m["path"],
                    "version": None if m["version"] == "(devel)" else m["version"],
                    "purl": go_purl(m["path"], m["version"]),
                    "role": "main",
                    "method": "go-buildinfo",
                    "confidence": "HIGH",
                    "evidence": [span.to_json()],
                }
            )
        for d in info["deps"]:
            target = d.get("replaced_by") or d
            comp = {
                "ecosystem": "Go",
                "name": d["path"],
                "version": d["version"],
                "purl": go_purl(d["path"], d["version"]),
                "role": "dependency",
                "method": "go-buildinfo",
                "confidence": "HIGH",
                "evidence": [span.to_json()],
            }
            if d.get("replaced_by"):
                comp["replaced_by"] = target
                comp["confidence"] = "MEDIUM"
                comp["note"] = "module was replaced at build time; the replacement's code is what was linked"
            if d.get("sum"):
                comp["hash"] = d["sum"][:100]
            comps.append(comp)
    return comps


def find_cargo_auditable(view: ByteView, col: Collector, sections: list[dict]) -> list[dict]:
    sec = next((s for s in sections if s.get("name") == ".dep-v0"), None)
    if sec is None:
        return []
    fb = sec.get("file_backed")
    if isinstance(fb, dict):
        off, length = fb["offset"], fb["length"]
    elif fb is True:
        off, length = sec["offset"], sec["size"]
    else:
        col.diag("components", "BL_RANGE_INVALID", ".dep-v0 section has no bytes in the file")
        return []
    if length > MAX_DEP_V0_COMPRESSED:
        col.diag("components", "BL_LIMIT", ".dep-v0 is larger than the 4 MiB limit")
        return []
    raw = view.read_at(off, length).rstrip(b"\x00")
    try:
        d = zlib.decompressobj()
        text = d.decompress(raw, MAX_DEP_V0_JSON)
        if d.unconsumed_tail:
            raise ValueError("decompressed data exceeds 8 MiB")
        doc = json.loads(text)
        packages = doc["packages"]
        if not isinstance(packages, list):
            raise ValueError("packages is not a list")
    except (zlib.error, ValueError, KeyError, TypeError) as e:
        col.diag("components", "BL_RANGE_INVALID", f".dep-v0 is not valid cargo-auditable data: {type(e).__name__}")
        return []
    span = view.span(off, length)
    comps: list[dict] = []
    for idx, p in enumerate(packages[:MAX_COMPONENTS]):
        if not isinstance(p, dict) or not isinstance(p.get("name"), str):
            continue
        name, version = p["name"][:200], str(p.get("version", ""))[:64] or None
        source = str(p.get("source", "unknown"))[:40]
        deps = [int(x) for x in p.get("dependencies", []) if isinstance(x, int) and 0 <= x < len(packages)][:500]
        comp = {
            "ecosystem": "crates.io" if source == "crates.io" else f"cargo:{source}",
            "name": name,
            "version": version,
            "purl": cargo_purl(name, version),
            "role": "main" if p.get("root") else ("build-dependency" if p.get("kind") == "build" else "dependency"),
            "method": "cargo-auditable",
            "confidence": "HIGH",
            "evidence": [span.to_json()],
            "index": idx,
            "depends_on": deps,
        }
        comps.append(comp)
    col.observe(
        "component.source",
        {"method": "cargo-auditable", "packages": len(comps)},
        [span],
        "components.cargo",
        DECLARED,
        "components",
    )
    return comps


def find_banners(view: ByteView, col: Collector) -> list[dict]:
    comps: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for name, rx in BANNERS:
        for m in rx.finditer(view.data):
            ver = m.group(1).decode()
            if (name, ver) in seen:
                continue
            seen.add((name, ver))
            span = view.span(m.start(), m.end() - m.start())
            comps.append(
                {
                    "ecosystem": "generic",
                    "name": name,
                    "version": ver,
                    "purl": f"pkg:generic/{name}@{ver}",
                    "role": "embedded",
                    "method": "version-banner",
                    "confidence": "LOW",
                    "evidence": [span.to_json()],
                    "note": "text banner match; a banner can be copied, stale or unrelated to linked code",
                }
            )
            if len(comps) >= 16:
                return comps
    return comps


def collect_components(view: ByteView, col: Collector, sections: list[dict]) -> dict:
    comps = find_go_buildinfo(view, col) + find_cargo_auditable(view, col, sections) + find_banners(view, col)
    comps = comps[:MAX_COMPONENTS]
    for c in comps:
        state = HEURISTIC if c["confidence"] == "LOW" else DECLARED
        spans = [view.span(int(e["offset"]), int(e["length"])) for e in c["evidence"]]
        value = {k: c[k] for k in ("ecosystem", "name", "version", "purl", "role", "method", "confidence")}
        c["observation"] = col.observe("component", value, spans, f"components.{c['method']}", state, "components")
    methods = sorted({c["method"] for c in comps})
    return {
        "components": comps,
        "methods": methods,
        "scope": "partial",
        "note": "an incomplete binary inventory cannot prove a dependency is absent",
    }
