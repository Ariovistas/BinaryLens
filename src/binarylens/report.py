"""JSON and HTML reports, report bundles and atomic writes (plan C017).

* Every value taken from a sample is HTML-escaped and nothing from a sample becomes a link.
* Extracted strings can hold secrets or personal data, so they are left out unless the operator
  passes ``include_strings``. PDB paths are reduced to a file name by the parser.
* Files are written to a temporary name and renamed, so a crash never leaves half a report.
* A bundle is a zip of the HTML report, the JSON report, a CycloneDX file and a manifest with the
  SHA-256 of every member; :func:`verify_bundle` checks it without trusting the zip's own listing.
"""

from __future__ import annotations

import copy
import hashlib
import html
import io
import json
import os
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from . import __version__, charts
from .cyclonedx import build_bom
from .errors import IntegrityError, InvalidArgument

REPORT_FORMAT = 2


# -- atomic writes ----------------------------------------------------------------------


def write_atomic(path: str | Path, data: bytes | str) -> Path:
    """Write ``data`` to ``path`` through a temporary file in the same folder, then rename."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".partial", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path


# -- JSON ------------------------------------------------------------------------------


def export_json(analysis: dict, include_strings: bool = False, view: dict | None = None) -> dict:
    result = copy.deepcopy(analysis["result"])
    if result.get("strings") and not include_strings:
        result["strings"] = {k: v for k, v in result["strings"].items() if k != "items"}
        result["strings"]["redacted"] = True
    result.pop("nonce", None)
    out = {
        "binarylens_export": REPORT_FORMAT,
        "tool_version": __version__,
        "analysis_id": analysis["id"],
        "artifact_name": analysis["name"],
        "status": analysis["status"],
        "result_digest": analysis["result_digest"],
        "completed_at": analysis["completed_at"],
        "strings_included": bool(include_strings),
        "result": result,
    }
    if view is not None:
        out["findings"] = [
            {k: f[k] for k in ("key", "kind", "title", "detail", "hint", "review", "review_reason")} for f in view["findings"]
        ]
        out["review_counts"] = view["review_counts"]
        adv = view.get("advisories")
        if adv:
            out["advisories"] = {
                k: adv[k] for k in ("snapshot", "results", "withdrawn", "warnings", "counts", "note") if k in adv
            }
    return out


# -- HTML ------------------------------------------------------------------------------


def _e(x: object) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _table(headers: list[str], rows: list[list[object]], empty: str = "None.") -> str:
    if not rows:
        return f"<p class='muted'>{_e(empty)}</p>"
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _obs(result: dict, kind: str) -> list[dict]:
    return [o["value"] for o in result["observations"] if o["kind"] == kind]


CSS = """
:root{--ink:#1d2330;--mut:#5a6478;--line:#e3e6ec;--bg:#f6f7f9;--nav:#14213d;--acc:#3a6ea5}
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:var(--bg);color:var(--ink)}
header{background:var(--nav);color:#fff;padding:24px 32px}header h1{margin:0;font-size:22px}
header p{margin:4px 0 0;opacity:.8}main{max-width:1040px;margin:0 auto;padding:24px 32px}
section{background:#fff;border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin-bottom:16px}
h2{font-size:16px;margin:0 0 10px}h3{font-size:14px;margin:14px 0 6px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #eef0f4;vertical-align:top}
th{color:var(--mut);font-weight:600}td{font-family:ui-monospace,Consolas,monospace;word-break:break-word}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px}
.kv{background:var(--bg);border-radius:6px;padding:8px 10px;font-family:ui-monospace,Consolas,monospace;word-break:break-all}
.kv b{display:block;font:500 12px system-ui,sans-serif;color:var(--mut)}
.muted{color:var(--mut)}.note{font-size:12px;color:var(--mut)}
.chart{width:100%;height:auto;display:block;margin:6px 0}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font:600 11px system-ui,sans-serif}
.attention{background:#fdecea;color:#a93226}.notice{background:#fff4e0;color:#9a5b00}.info{background:#eaf1f8;color:#2c5a85}
.UNREVIEWED{background:#eef0f4;color:#5a6478}.NEEDS_REVIEW{background:#fff4e0;color:#9a5b00}
.ACKNOWLEDGED{background:#e6f4ec;color:#1e7046}.DISMISSED{background:#eaf1f8;color:#2c5a85}
"""


def _findings_section(view: dict) -> str:
    f = view["findings"]
    counts = view["review_counts"]
    rows = "".join(
        f"<tr><td><span class='pill {_e(x['hint'])}'>{_e(x['hint'])}</span></td><td>{_e(x['title'])}"
        f"<div class='note'>{_e(x['detail'])}</div></td><td><span class='pill {_e(x['review'])}'>"
        f"{_e(x['review'].replace('_', ' ').lower())}</span>"
        + (f"<div class='note'>{_e(x['review_reason'])}</div>" if x.get("review_reason") else "")
        + "</td></tr>"
        for x in f
    )
    table = (
        f"<table><thead><tr><th>hint</th><th>finding</th><th>review</th></tr></thead><tbody>{rows}</tbody></table>"
        if f
        else "<p class='muted'>No findings.</p>"
    )
    return (
        "<section><h2>Findings and reviews</h2><p class='note'>Findings point at evidence worth a look. "
        "They are not verdicts and there is no overall risk score.</p>" + charts.review_bar(counts) + table + "</section>"
    )


def _components_section(result: dict, view: dict | None) -> str:
    comp = result.get("components") or {}
    items = comp.get("components", [])
    if not items:
        return (
            "<section><h2>Components</h2><p class='muted'>No embedded component metadata was found. "
            "That does not mean the file has no dependencies.</p></section>"
        )
    rows = [
        [c["ecosystem"], c["name"], c.get("version") or "(none)", c.get("role", ""), c["method"], c["confidence"]] for c in items
    ]
    out = (
        "<section><h2>Components</h2><p class='note'>Read from metadata embedded by the toolchain "
        "(Go build info, cargo-auditable) or from text banners (low confidence). The inventory is partial."
        "</p>" + _table(["ecosystem", "name", "version", "role", "found by", "confidence"], rows)
    )
    adv = (view or {}).get("advisories")
    if adv:
        snap = adv.get("snapshot") or {}
        arows = []
        for r in adv.get("results", []):
            for a in r.get("advisories", []):
                arows.append([a["status"], a["id"], r["component"], r.get("version") or "", a.get("why", "")])
        out += (
            f"<h3>Offline advisory matching</h3><p class='note'>Snapshot &ldquo;{_e(snap.get('source'))}&rdquo; "
            f"(fetched {_e(snap.get('fetched_at'))}, digest {_e((snap.get('digest') or '')[:16])}). "
            "No match in a snapshot does not mean a component is safe.</p>"
            + _table(["status", "advisory", "component", "version", "why"], arows, "No advisory matched.")
        )
        for w in adv.get("warnings", []):
            out += f"<p class='note'>Warning: {_e(w)}</p>"
        if adv.get("withdrawn"):
            out += (
                "<p class='note'>Withdrawn advisories (shown separately, never counted as matches): "
                + _e(", ".join(x["id"] for x in adv["withdrawn"]))
                + "</p>"
            )
    return out + "</section>"


def _pe_details(result: dict) -> str:
    out = []
    rich = _obs(result, "pe.rich")
    if rich and rich[0].get("present"):
        r = rich[0]
        out.append(
            "<h3>Rich header (linker records)</h3>"
            + _table(["product id", "build", "count"], [[e["product_id"], e["build"], e["count"]] for e in r["entries"]])
            + f"<p class='note'>Checksum consistent: {_e(r.get('checksum_consistent'))}. {_e(r.get('note'))}</p>"
        )
    dbg = _obs(result, "pe.debug")
    if dbg:
        out.append(
            "<h3>Debug directory</h3>"
            + _table(
                ["type", "format", "PDB name", "GUID", "age"],
                [[d.get("type"), d.get("format", ""), d.get("pdb_name", ""), d.get("guid", ""), d.get("age", "")] for d in dbg],
            )
        )
    vi = _obs(result, "pe.version_info")
    if vi:
        out.append(
            "<h3>Version information (declared by the file)</h3>"
            + _table(["field", "value"], [[k, v] for k, v in sorted((vi[0].get("strings") or {}).items())])
        )
    man = _obs(result, "pe.manifest")
    if man:
        m = man[0]
        out.append(
            "<h3>Application manifest</h3>"
            + _table(
                ["execution level", "uiAccess", "DPI aware"],
                [[m.get("requested_execution_level"), m.get("ui_access"), m.get("dpi_aware")]],
            )
        )
    res = _obs(result, "pe.resource")
    if res:
        out.append(
            "<h3>Resources</h3>"
            + _table(["type", "name", "language", "size"], [[r["type"], r["name"], r["language"], r["size"]] for r in res])
        )
    tls = _obs(result, "pe.tls")
    if tls:
        out.append(
            "<h3>TLS callbacks</h3>"
            + _table(["count", "callbacks"], [[t.get("count"), ", ".join(t.get("callbacks", []))] for t in tls])
        )
    ck = _obs(result, "pe.checksum")
    if ck:
        c = ck[0]
        out.append(
            f"<p class='note'>PE checksum: declared {_e(c['declared'])}, computed {_e(c['computed'])} "
            f"({_e(c['state'])}). {_e(c.get('note'))}</p>"
        )
    return "<section><h2>PE details</h2>" + "".join(out) + "</section>" if out else ""


def _elf_details(result: dict) -> str:
    out = []
    notes = _obs(result, "elf.note")
    if notes:
        out.append(
            "<h3>Notes</h3>"
            + _table(
                ["owner", "kind", "value"],
                [
                    [
                        n.get("owner"),
                        n.get("kind") or n.get("type"),
                        ", ".join(n["value"]) if isinstance(n.get("value"), list) else n.get("value", ""),
                    ]
                    for n in notes
                ],
            )
        )
    vn = _obs(result, "elf.version_need")
    if vn:
        out.append(
            "<h3>Required symbol versions</h3>"
            + _table(["library", "versions"], [[v["library"], ", ".join(v.get("versions", []))] for v in vn])
        )
    gm = _obs(result, "elf.glibc_min")
    if gm:
        out.append(f"<p class='note'>Minimum glibc implied by the version needs: <b>{_e(gm[0].get('version'))}</b>.</p>")
    cm = _obs(result, "toolchain.comment")
    if cm:
        out.append("<h3>Toolchain comments (.comment)</h3>" + _table(["text"], [[t] for c in cm for t in c.get("entries", [])]))
    return "<section><h2>ELF details</h2>" + "".join(out) + "</section>" if out else ""


def export_html(analysis: dict, include_strings: bool = False, view: dict | None = None) -> str:
    r = analysis["result"]
    s = r["summary"]
    kv = "".join(f"<div class='kv'><b>{_e(k.replace('_', ' '))}</b>{_e(v)}</div>" for k, v in s.items() if v not in (None, ""))
    parts = [
        f"<section><h2>Overview</h2><div class='grid'>{kv}</div>"
        f"<p class='note'>SHA-256 {_e(r['artifact']['sha256'])} &middot; {_e(r['artifact']['size_decimal'])} bytes"
        f" &middot; result digest {_e((analysis['result_digest'] or '')[:16])}</p></section>"
    ]
    if view is not None:
        parts.append(_findings_section(view))
    parts.append(
        "<section><h2>Analysis stages</h2>"
        + _table(
            ["stage", "status", "ms", "note"],
            [[x["id"], x["status"], x.get("elapsed_ms"), x.get("reason") or x.get("error") or ""] for x in r["stages"]],
        )
        + "</section>"
    )
    secs = _obs(r, "section")
    if secs:
        ent = {e["name"]: e.get("entropy") for e in (r.get("entropy") or {}).get("sections", [])}
        overlay = ((r.get("details") or {}).get("layout") or {}).get("overlay")
        rows = [
            [
                x["index"],
                x["name"],
                x.get("type", ""),
                x.get("virtual_address", x.get("addr")),
                x.get("raw_offset", x.get("offset")),
                x.get("raw_size", x.get("size")),
                x["permissions"],
                ent.get(x["name"]),
            ]
            for x in secs
        ]
        parts.append(
            "<section><h2>Layout</h2>"
            + charts.layout_map(int(r["artifact"]["size_decimal"]), secs, overlay)
            + _table(["#", "name", "type", "address", "file offset", "size", "perm", "entropy"], rows)
            + "</section>"
        )
    segs = _obs(r, "segment")
    if segs:
        parts.append(
            "<section><h2>Segments</h2>"
            + _table(
                ["#", "type", "offset", "vaddr", "filesz", "memsz", "perm"],
                [[x["index"], x["type"], x["offset"], hex(x["vaddr"]), x["filesz"], x["memsz"], x["permissions"]] for x in segs],
            )
            + "</section>"
        )
    libs = [x["library"] for x in _obs(r, "import.library")]
    imps = _obs(r, "import.symbol")
    exps = _obs(r, "export.symbol")
    parts.append(
        "<section><h2>Declared dependencies</h2><p class='note'>Declared imports are not a runtime call "
        "graph; nothing was loaded or resolved.</p>"
        + _table(["library"], [[x] for x in libs])
        + "<h3>Imported symbols</h3>"
        + _table(
            ["library", "symbol"], [[x.get("library", ""), x.get("name") or f"ordinal {x.get('ordinal')}"] for x in imps[:300]]
        )
        + (
            "<h3>Exported symbols</h3>" + _table(["symbol", "type"], [[x["name"], x.get("type", "")] for x in exps[:300]])
            if exps
            else ""
        )
        + "</section>"
    )
    mits = _obs(r, "mitigation")
    parts.append(
        "<section><h2>Hardening indicators</h2><p class='note'>Declared by the file's headers; this does "
        "not prove the protection is active at runtime.</p>"
        + charts.hardening_grid(mits)
        + _table(["indicator", "state", "note"], [[x["name"], x["state"], x.get("note", "")] for x in mits])
        + "</section>"
    )
    parts.append(_components_section(r, view))
    if s.get("format") == "PE":
        parts.append(_pe_details(r))
    elif s.get("format") == "ELF":
        parts.append(_elf_details(r))
    cert = _obs(r, "certificate")
    if cert:
        c = cert[0]
        parts.append(
            "<section><h2>Certificate table</h2>"
            + _table(["present", "entries", "trust"], [[c.get("present"), len(c.get("entries", [])), c.get("trust")]])
            + "<p class='note'>Structure only. BinaryLens does not verify signatures or say a file is trusted.</p>"
            "</section>"
        )
    ent = r.get("entropy")
    if ent:
        parts.append(
            f"<section><h2>Entropy</h2><p>Whole file: <b>{_e(ent['file'])}</b> bits/byte "
            f"({_e(ent['window_bytes'])}-byte windows; red bars are at or above 7.0)</p>"
            f"{charts.entropy_strip(ent['windows'])}<p class='note'>{_e(ent['note'])}</p></section>"
        )
    rules = r.get("rules")
    if rules:
        ne = rules.get("not_evaluated") or []
        parts.append(
            f"<section><h2>Local rule matches</h2><p class='note'>Bundle {_e(rules['bundle'])}. Matches are "
            "observations, not a diagnosis; no match is not a safety guarantee.</p>"
            + _table(
                ["rule", "description", "first offsets"],
                [
                    [m["rule"], m["description"], ", ".join(str(o) for p in m["patterns"].values() for o in p["offsets"][:3])]
                    for m in rules["matches"]
                ],
                "No rule matched.",
            )
            + (f"<p class='note'>Not evaluated (budget or limits): {_e(', '.join(ne))}</p>" if ne else "")
            + "</section>"
        )
    strings = r.get("strings")
    if strings:
        if include_strings and strings.get("items"):
            rows = [[x["offset"], x["encoding"], x["text"]] for x in strings["items"][:500]]
            parts.append(
                f"<section><h2>Strings ({_e(strings['count'])})</h2>"
                + _table(["offset", "encoding", "text"], rows)
                + "</section>"
            )
        else:
            parts.append(
                f"<section><h2>Strings</h2><p>{_e(strings['count'])} strings found. Left out of this report "
                "by default because they can hold secrets or personal data; export with "
                "<code>--include-strings</code> to add them.</p></section>"
            )
    if r["diagnostics"]:
        parts.append(
            "<section><h2>Diagnostics</h2>"
            + _table(
                ["stage", "code", "severity", "message"],
                [[d["stage"], d["code"], d["severity"], d["message"]] for d in r["diagnostics"]],
            )
            + "</section>"
        )
    return (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta http-equiv='Content-Security-Policy' "
        f"content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>BinaryLens report: {_e(analysis['name'])}</title><style>{CSS}</style></head><body><header>"
        f"<h1>BinaryLens report: {_e(analysis['name'])}</h1>"
        f"<p>Analysis {_e(analysis['id'])} &middot; {_e(analysis['status'])} &middot; {_e(analysis['completed_at'])}"
        f" &middot; static, read-only inspection</p></header><main>{''.join(parts)}"
        f"<p class='note'>Generated by BinaryLens {_e(__version__)}. The file was never executed.</p>"
        f"</main></body></html>"
    )


# -- bundles ---------------------------------------------------------------------------

BUNDLE_MEMBERS = ("report.html", "report.json", "sbom.cdx.json")


def build_bundle(analysis: dict, view: dict | None = None, include_strings: bool = False, pdf: bytes | None = None) -> bytes:
    members: dict[str, bytes] = {
        "report.html": export_html(analysis, include_strings, view).encode("utf-8"),
        "report.json": json.dumps(export_json(analysis, include_strings, view), indent=2, sort_keys=True).encode(),
        "sbom.cdx.json": json.dumps(build_bom(analysis), indent=2, sort_keys=True).encode(),
    }
    if pdf is not None:
        members["report.pdf"] = pdf
    manifest = {
        "binarylens_bundle": 1,
        "tool_version": __version__,
        "analysis_id": analysis["id"],
        "artifact_sha256": analysis["result"]["artifact"]["sha256"],
        "result_digest": analysis["result_digest"],
        "strings_included": bool(include_strings),
        "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)} for n, b in sorted(members.items())},
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(members.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
        info = zipfile.ZipInfo("manifest.json", date_time=(2026, 1, 1, 0, 0, 0))
        z.writestr(info, json.dumps(manifest, indent=2, sort_keys=True))
    return buf.getvalue()


def verify_bundle(path: str | Path, max_member_bytes: int = 64 * 1024 * 1024) -> dict:
    """Check a bundle: safe names, nothing unlisted, every digest matches."""
    try:
        z = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as e:
        raise InvalidArgument(f"not a readable bundle: {e}") from None
    with z:
        names = z.namelist()
        for n in names:
            p = PurePosixPath(n)
            if p.is_absolute() or ".." in p.parts or "\\" in n or n != p.name:
                raise IntegrityError(f"bundle member has an unsafe name: {n[:80]!r}")
        if "manifest.json" not in names:
            raise IntegrityError("bundle has no manifest.json")
        try:
            manifest = json.loads(z.read("manifest.json"))
            files = manifest["files"]
        except (ValueError, KeyError, TypeError):
            raise IntegrityError("bundle manifest is not valid") from None
        extra = sorted(set(names) - set(files) - {"manifest.json"})
        if extra:
            raise IntegrityError(f"bundle has files the manifest does not list: {', '.join(extra)}")
        problems = []
        for n, meta in sorted(files.items()):
            if n not in names:
                problems.append(f"{n}: missing")
                continue
            if z.getinfo(n).file_size > max_member_bytes:
                problems.append(f"{n}: too large")
                continue
            data = z.read(n)
            if hashlib.sha256(data).hexdigest() != meta.get("sha256"):
                problems.append(f"{n}: digest mismatch")
        if problems:
            raise IntegrityError("bundle failed verification: " + "; ".join(problems))
    return {
        "ok": True,
        "files": len(files),
        "analysis_id": manifest.get("analysis_id"),
        "artifact_sha256": manifest.get("artifact_sha256"),
        "strings_included": manifest.get("strings_included"),
    }
