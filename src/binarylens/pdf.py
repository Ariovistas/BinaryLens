"""PDF report (plan C017), built with ReportLab.

The PDF holds the same evidence as the HTML report, in print form. Strings stay out unless asked
for. Text from the sample is passed through ReportLab's escaping, so markup in a section name or
a version string is printed, not interpreted.
"""

from __future__ import annotations

import io
from xml.sax.saxutils import escape

from . import __version__

try:  # optional dependency: pip install "binarylens[pdf]"
    from reportlab.graphics.shapes import Drawing, Line, Rect
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    HAVE_REPORTLAB = True
except ImportError:  # pragma: no cover - exercised only without the extra
    HAVE_REPORTLAB = False


def available() -> bool:
    return HAVE_REPORTLAB


def _p(text: object, style) -> Paragraph:
    return Paragraph(escape("" if text is None else str(text)), style)


def _obs(result: dict, kind: str) -> list[dict]:
    return [o["value"] for o in result["observations"] if o["kind"] == kind]


def _table(headers: list[str], rows: list[list[object]], cell, widths=None):
    data = [[_p(h, cell) for h in headers]] + [[_p(c, cell) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef0f4")),
                ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#d5d9e0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return t


def _entropy_drawing(windows: list[dict], width: float, height: float = 60):
    d = Drawing(width, height)
    d.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#f3f5f8"), strokeColor=None))
    if windows:
        bw = width / len(windows)
        for i, w in enumerate(windows):
            e = w.get("entropy") or 0
            color = colors.HexColor("#c0392b") if e >= 7.0 else colors.HexColor("#3a6ea5")
            d.add(Rect(i * bw, 0, max(bw - 0.3, 0.3), height * e / 8, fillColor=color, strokeColor=None))
    y = height * 7 / 8
    d.add(Line(0, y, width, y, strokeColor=colors.HexColor("#c0392b"), strokeDashArray=[3, 2]))
    return d


def build_pdf(analysis: dict, view: dict | None = None, include_strings: bool = False) -> bytes:
    if not HAVE_REPORTLAB:
        from .errors import InvalidArgument

        raise InvalidArgument("PDF export needs ReportLab", 'install it with: pip install "binarylens[pdf]"')
    r = analysis["result"]
    s = r["summary"]
    ss = getSampleStyleSheet()
    h1, h2, body = ss["Title"], ss["Heading2"], ss["BodyText"]
    cell = ParagraphStyle("cell", parent=body, fontName="Courier", fontSize=7.5, leading=9)
    note = ParagraphStyle("note", parent=body, fontSize=8, textColor=colors.HexColor("#5a6478"))
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=f"BinaryLens report: {analysis['name']}",
        author="BinaryLens",
        creator=f"BinaryLens {__version__}",
        invariant=1,
    )
    width = doc.width
    st = [
        _p(f"BinaryLens report: {analysis['name']}", h1),
        _p(
            f"Analysis {analysis['id']} - {analysis['status']} - {analysis['completed_at']} - static, read-only "
            "inspection; the file was never executed.",
            note,
        ),
        Spacer(1, 6),
    ]
    st += [
        _p("Overview", h2),
        _table(
            ["field", "value"],
            [[k.replace("_", " "), v] for k, v in s.items() if v not in (None, "")],
            cell,
            [width * 0.3, width * 0.7],
        ),
        _p(f"SHA-256 {r['artifact']['sha256']} - {r['artifact']['size_decimal']} bytes", note),
    ]
    if view is not None:
        c = view["review_counts"]
        st += [
            _p("Findings and reviews", h2),
            _p(
                "Findings point at evidence worth a look. They are not verdicts. Review states: "
                + ", ".join(f"{k.lower().replace('_', ' ')} {v}" for k, v in c.items()),
                note,
            ),
            _table(
                ["hint", "finding", "review"],
                [
                    [
                        f["hint"],
                        f"{f['title']} - {f['detail']}".strip(" -"),
                        f["review"] + (f" ({f['review_reason']})" if f.get("review_reason") else ""),
                    ]
                    for f in view["findings"]
                ],
                cell,
                [width * 0.12, width * 0.63, width * 0.25],
            ),
        ]
    mits = _obs(r, "mitigation")
    if mits:
        st += [
            _p("Hardening indicators", h2),
            _p("Declared by headers; not proof of runtime behaviour.", note),
            _table(["indicator", "state"], [[m["name"], m["state"]] for m in mits], cell, [width * 0.6, width * 0.4]),
        ]
    comps = (r.get("components") or {}).get("components", [])
    if comps:
        st += [
            _p("Components (partial inventory)", h2),
            _table(
                ["ecosystem", "name", "version", "found by", "confidence"],
                [[c["ecosystem"], c["name"], c.get("version") or "", c["method"], c["confidence"]] for c in comps],
                cell,
            ),
        ]
        adv = (view or {}).get("advisories")
        if adv:
            rows = [
                [a["status"], a["id"], x["component"], x.get("version") or ""]
                for x in adv.get("results", [])
                for a in x.get("advisories", [])
            ]
            st += [
                _p(f"Offline advisories (snapshot: {(adv.get('snapshot') or {}).get('source')})", ss["Heading3"]),
                _table(["status", "advisory", "component", "version"], rows, cell)
                if rows
                else _p("No advisory matched. That is not a safety verdict.", note),
            ]
            for w in adv.get("warnings", []):
                st.append(_p(f"Warning: {w}", note))
    secs = _obs(r, "section")
    if secs:
        st += [
            _p("Sections", h2),
            _table(
                ["#", "name", "file offset", "size", "perm"],
                [
                    [
                        x["index"],
                        x["name"],
                        x.get("raw_offset", x.get("offset")),
                        x.get("raw_size", x.get("size")),
                        x["permissions"],
                    ]
                    for x in secs
                ],
                cell,
            ),
        ]
    libs = [x["library"] for x in _obs(r, "import.library")]
    if libs:
        st += [_p("Declared libraries", h2), _p(", ".join(libs), body)]
    ent = r.get("entropy")
    if ent:
        st += [
            _p(f"Entropy (whole file {ent['file']} bits/byte)", h2),
            _entropy_drawing(ent["windows"], width),
            _p(ent["note"], note),
        ]
    rules = r.get("rules")
    if rules:
        st += [
            _p(f"Local rule matches (bundle {rules['bundle']})", h2),
            _table(["rule", "description"], [[m["rule"], m["description"]] for m in rules["matches"]], cell)
            if rules["matches"]
            else _p("No rule matched. That is not a safety guarantee.", note),
        ]
    strings = r.get("strings")
    if strings:
        if include_strings and strings.get("items"):
            st += [
                _p(f"Strings ({strings['count']}, first 200)", h2),
                _table(
                    ["offset", "enc", "text"],
                    [[x["offset"], x["encoding"], x["text"][:120]] for x in strings["items"][:200]],
                    cell,
                    [width * 0.15, width * 0.1, width * 0.75],
                ),
            ]
        else:
            st.append(_p(f"{strings['count']} strings found; left out by default because they can hold secrets.", note))
    if r["diagnostics"]:
        st += [
            _p("Diagnostics", h2),
            _table(["stage", "code", "message"], [[d["stage"], d["code"], d["message"]] for d in r["diagnostics"]], cell),
        ]
    st += [Spacer(1, 8), _p(f"Generated by BinaryLens {__version__}.", note)]
    doc.build(st)
    return buf.getvalue()
