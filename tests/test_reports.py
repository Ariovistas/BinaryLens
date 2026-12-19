"""Reports: deterministic JSON, inert HTML, opt-in strings, PDF, atomic writes and tamper-evident
bundles (plan C017, T018, T048-T051)."""

import io
import json
import os
import zipfile

import pytest

from binarylens import pdf
from binarylens.charts import entropy_strip, hardening_grid, layout_map, review_bar
from binarylens.errors import IntegrityError, InvalidArgument
from binarylens.report import build_bundle, export_html, export_json, verify_bundle, write_atomic
from binarylens.service import analysis_view


@pytest.fixture(scope="module")
def view(demo_store):
    s, ids = demo_store
    return analysis_view(s, ids["hello-win64-v2.exe"])


@pytest.fixture(scope="module")
def go_view(demo_store):
    s, ids = demo_store
    return analysis_view(s, ids["go-inventory-linux"])


@pytest.mark.tid("T049")
def test_json_export_is_deterministic_and_redacts_strings(view):
    a = view["analysis"]
    one = json.dumps(export_json(a, view=view), sort_keys=True)
    two = json.dumps(export_json(a, view=view), sort_keys=True)
    assert one == two
    doc = json.loads(one)
    assert doc["binarylens_export"] == 2
    assert doc["result"]["strings"]["redacted"] is True and "items" not in doc["result"]["strings"]
    assert export_json(a, include_strings=True)["result"]["strings"]["items"]


@pytest.mark.tid("T050")
def test_html_report_is_self_contained_and_inert(view):
    html = export_html(view["analysis"], view=view)
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    lowered = html.lower().replace("xmlns='http://www.w3.org/2000/svg'", "")
    for bad in ("<script", "<iframe", "<a ", "http://", "https://", "javascript:", "<link"):
        assert bad not in lowered, bad
    assert "Left out of this report" in html  # strings are opt-in
    assert "Hello Demo" in html and "1.1.0.0" in html


@pytest.mark.tid("T018", "T050")
def test_hostile_text_from_a_binary_is_escaped(view):
    a = json.loads(json.dumps(view["analysis"]))
    a["name"] = "<script>alert(1)</script>.exe"
    for o in a["result"]["observations"]:
        if o["kind"] == "pe.version_info":
            o["value"]["strings"]["FileDescription"] = '<img src=x onerror="alert(1)">'
    a["result"]["strings"]["items"][0]["text"] = "<b>bold</b>"
    html = export_html(a, include_strings=True)
    assert "<script>alert" not in html and "<img src=x" not in html and "<b>bold</b>" not in html
    assert "&lt;script&gt;" in html


def test_components_and_advisories_appear_in_reports(go_view):
    html = export_html(go_view["analysis"], view=go_view)
    assert "example.com/acme/logfmt" in html and "BLDEMO-2026-0001" in html
    doc = export_json(go_view["analysis"], view=go_view)
    assert doc["advisories"]["counts"]["MATCH"] >= 1


@pytest.mark.tid("T051")
@pytest.mark.skipif(not pdf.available(), reason="reportlab not installed")
def test_pdf_renders_and_is_stable(view):
    one = pdf.build_pdf(view["analysis"], view=view)
    two = pdf.build_pdf(view["analysis"], view=view)
    assert one.startswith(b"%PDF-") and b"%%EOF" in one[-64:]
    assert one == two  # invariant mode: same input, same bytes


@pytest.mark.tid("T051")
def test_atomic_write_replaces_whole_files_only(tmp_path):
    p = tmp_path / "out" / "r.html"
    write_atomic(p, "first")
    write_atomic(p, b"second")
    assert p.read_bytes() == b"second"
    assert [x.name for x in p.parent.iterdir()] == ["r.html"]  # no temp files left


@pytest.mark.tid("T051")
def test_bundle_manifest_hashes_every_member(view, tmp_path):
    data = build_bundle(view["analysis"], view=view, pdf=pdf.build_pdf(view["analysis"], view=view) if pdf.available() else None)
    p = tmp_path / "b.zip"
    p.write_bytes(data)
    out = verify_bundle(p)
    assert out["ok"] and out["files"] == (4 if pdf.available() else 3) and not out["strings_included"]
    names = set(zipfile.ZipFile(p).namelist())
    assert {"manifest.json", "report.html", "report.json", "sbom.cdx.json"} <= names
    assert data == build_bundle(
        view["analysis"], view=view, pdf=pdf.build_pdf(view["analysis"], view=view) if pdf.available() else None
    )


@pytest.mark.tid("T051")
def test_tampered_or_padded_bundles_fail_verification(view, tmp_path):
    good = build_bundle(view["analysis"], view=view)
    zin = zipfile.ZipFile(io.BytesIO(good))

    def rewrite(name, mutate):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for n in zin.namelist():
                d = zin.read(n)
                z.writestr(n, mutate(n, d))
            if name:
                z.writestr(name, b"extra")
        p = tmp_path / f"{len(os.listdir(tmp_path))}.zip"
        p.write_bytes(buf.getvalue())
        return p

    with pytest.raises(IntegrityError):
        verify_bundle(rewrite(None, lambda n, d: d + b" " if n == "report.html" else d))
    with pytest.raises((IntegrityError, InvalidArgument)):
        verify_bundle(rewrite("notes.txt", lambda n, d: d))
    with pytest.raises((IntegrityError, InvalidArgument)):
        verify_bundle(rewrite("../escape.txt", lambda n, d: d))


@pytest.mark.parametrize("fn,arg", [
    (entropy_strip, [{"offset": 0, "length": 10, "entropy": 7.5}, {"offset": 10, "length": 10, "entropy": None}]),
    (hardening_grid, [{"name": "<ASLR>", "state": "DECLARED"}, {"name": "NX", "state": "NOT_DECLARED"}]),
    (review_bar, {"UNREVIEWED": 2, "ACKNOWLEDGED": 1, "DISMISSED": 0, "NEEDS_REVIEW": 1}),
])  # fmt: skip
def test_charts_are_plain_escaped_svg(fn, arg):
    svg = fn(arg)
    assert svg.startswith("<svg") and svg.rstrip().endswith("</svg>")
    assert "<script" not in svg and "<ASLR>" not in svg


def test_layout_map_handles_empty_and_overlay():
    svg = layout_map(1000, [{"name": ".text<x>", "offset": 0, "size": 400, "permissions": "r-x"}], {"offset": 900, "length": 100})
    assert "&lt;x&gt;" in svg and "overlay" in svg.lower()
    assert layout_map(0, []) in ("",) or layout_map(0, []).startswith("<svg")  # nothing to draw
