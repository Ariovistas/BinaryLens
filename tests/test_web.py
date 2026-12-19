"""Local web workbench: security headers, CSRF, Host and Origin checks, upload, isolation,
reviews, exports and bounded views (plan C018, T046-T048, T050)."""

import json
import re

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from binarylens.errors import InvalidArgument  # noqa: E402
from binarylens.fixtures import samples  # noqa: E402
from binarylens.web import create_app, serve  # noqa: E402

pytestmark = pytest.mark.tid("T046")
S = samples()


@pytest.fixture()
def client(tmp_path):
    c = TestClient(create_app(tmp_path / "ws"), follow_redirects=False)
    c.get("/")  # receive the form-token cookie
    return c


def token(c):
    return c.cookies.get("bl_csrf")


def post(c, url, data=None, files=None, **kw):
    return c.post(url, data={"csrf": token(c), **(data or {})}, files=files, **kw)


def new_case(c, name="web case"):
    r = post(c, "/cases", {"name": name})
    assert r.status_code == 303
    return int(re.search(r"/cases/(\d+)", r.headers["location"]).group(1))


def upload(c, case, name, data, origin="own", analyze=True):
    form = {"origin": origin}
    if analyze:
        form["analyze"] = "1"
    return post(c, f"/cases/{case}/upload", form, files={"file": (name, data, "application/octet-stream")})


def test_every_page_sends_strict_security_headers(client):
    for url in ("/", "/advisories", "/jobs", "/health", "/healthz"):
        r = client.get(url)
        assert r.status_code == 200, url
        csp = r.headers["content-security-policy"]
        assert "default-src 'none'" in csp and "script-src" not in csp and "frame-ancestors 'none'" in csp
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["referrer-policy"] == "no-referrer"
    assert "<script" not in client.get("/").text.lower()


def test_healthz_reports_store_state(client):
    j = client.get("/healthz").json()
    assert j["ok"] is True and j["schema_version"] == 2


def test_form_posts_need_the_token(client):
    assert client.post("/cases", data={"name": "x"}).status_code == 403
    assert client.post("/cases", data={"name": "x", "csrf": "wrong" * 9}).status_code == 403
    assert post(client, "/cases", {"name": "x"}).status_code == 303


def test_unknown_host_and_cross_origin_posts_are_refused(client):
    assert client.get("/", headers={"host": "evil.example"}).status_code == 400
    r = post(client, "/cases", {"name": "x"}, headers={"origin": "http://evil.example"})
    assert r.status_code == 403
    assert post(client, "/cases", {"name": "x"}, headers={"origin": "null"}).status_code == 403
    assert post(client, "/cases", {"name": "x"}, headers={"origin": "http://testserver"}).status_code == 303


def test_upload_analyse_and_browse_every_tab(client):
    case = new_case(client)
    r = upload(client, case, "hello-win64-v2.exe", S["hello-win64-v2.exe"])
    assert r.status_code == 303
    aid = int(re.search(r"/analyses/(\d+)", r.headers["location"]).group(1))
    for tab in (
        "overview",
        "findings",
        "layout",
        "imports",
        "hardening",
        "components",
        "rules",
        "entropy",
        "strings",
        "hex",
        "diagnostics",
        "evidence",
    ):
        page = client.get(f"/analyses/{aid}?tab={tab}")
        assert page.status_code == 200, tab
        assert "<script" not in page.text.lower()
    assert "Hello Demo" in client.get(f"/analyses/{aid}").text
    assert client.get(f"/cases/{case}").status_code == 200


@pytest.mark.tid("T048")
def test_strings_are_hidden_until_asked_for(client):
    case = new_case(client)
    aid = int(re.search(r"/analyses/(\d+)", upload(client, case, "h.exe", S["hello-win64.exe"]).headers["location"]).group(1))
    hidden = client.get(f"/analyses/{aid}?tab=strings").text
    shown = client.get(f"/analyses/{aid}?tab=strings&show=1").text
    assert "This program cannot be run in DOS mode." not in hidden
    assert "This program cannot be run in DOS mode." in shown


@pytest.mark.tid("T047")
def test_hex_view_is_bounded(client):
    case = new_case(client)
    aid = int(re.search(r"/analyses/(\d+)", upload(client, case, "h.exe", S["hello-win64.exe"]).headers["location"]).group(1))
    for q in ("offset=-5&length=99999999", "offset=999999999&length=1", "offset=64&length=0"):
        assert client.get(f"/analyses/{aid}?tab=hex&{q}").status_code == 200
    big = client.get(f"/analyses/{aid}?tab=hex&offset=0&length=99999999").text
    assert big.count("<tr") <= 4096 // 16 + 5


def test_unknown_origin_is_stored_only_and_refused_for_analysis(client):
    case = new_case(client)
    r = upload(client, case, "x.exe", S["hello-win64.exe"], origin="unknown")
    assert r.status_code == 303 and "unknown" in r.headers["location"]
    refused = post(client, "/artifacts/1/analyze")
    assert refused.status_code == 409 and "BL_ISOLATION_REQUIRED" in refused.text


def test_review_flow_and_validation(client):
    case = new_case(client)
    aid = int(re.search(r"/analyses/(\d+)", upload(client, case, "v2.exe", S["hello-win64-v2.exe"]).headers["location"]).group(1))
    page = client.get(f"/analyses/{aid}?tab=findings").text
    key = re.search(r'name="key" value="([^"]+)"', page).group(1)
    assert post(client, f"/analyses/{aid}/review", {"key": key, "state": "DISMISSED"}).status_code == 400
    assert post(client, f"/analyses/{aid}/review", {"key": key, "state": "DISMISSED", "reason": "known"}).status_code == 303
    assert "DISMISSED" in client.get(f"/analyses/{aid}?tab=findings").text
    assert post(client, f"/analyses/{aid}/review", {"key": "no-such-finding", "state": "ACKNOWLEDGED"}).status_code in (400, 404)


@pytest.mark.parametrize("fmt,ctype,magic", [
    ("html", "text/html", b"<!doctype html"),
    ("json", "application/json", b"{"),
    ("cyclonedx", "application/vnd.cyclonedx+json", b"{"),
    ("pdf", "application/pdf", b"%PDF-"),
    ("bundle", "application/zip", b"PK"),
])  # fmt: skip
def test_exports_are_downloads_never_inline(client, fmt, ctype, magic):
    if fmt == "pdf":
        pytest.importorskip("reportlab")
    case = new_case(client)
    aid = int(re.search(r"/analyses/(\d+)", upload(client, case, "g", S["go-inventory-linux"]).headers["location"]).group(1))
    r = client.get(f"/analyses/{aid}/export/{fmt}")
    assert r.status_code == 200 and r.headers["content-type"].startswith(ctype)
    assert r.headers["content-disposition"].startswith("attachment;")
    assert r.content[:20].lower().startswith(magic.lower())
    if fmt == "json":
        assert json.loads(r.content)["result"]["strings"]["redacted"] is True
    assert client.get(f"/analyses/{aid}/export/exe").status_code == 400


def test_compare_advisories_and_jobs_pages(client):
    case = new_case(client)
    a = int(re.search(r"/analyses/(\d+)", upload(client, case, "v1", S["hello-win64.exe"]).headers["location"]).group(1))
    b = int(re.search(r"/analyses/(\d+)", upload(client, case, "v2", S["hello-win64-v2.exe"]).headers["location"]).group(1))
    cmp = client.get(f"/compare?a={a}&b={b}")
    assert cmp.status_code == 200 and "ADVAPI32.dll" in cmp.text
    from pathlib import Path

    snap = (Path(__file__).resolve().parents[1] / "examples" / "advisories" / "demo-osv-snapshot.json").read_bytes()
    r = post(client, "/advisories", files={"file": ("s.json", snap, "application/json")})
    assert r.status_code == 303 and "rejected" in r.headers["location"]
    assert "BinaryLens demo data" in client.get("/advisories").text
    bad = post(client, "/advisories", files={"file": ("s.json", b"{nope", "application/json")})
    assert bad.status_code == 400
    assert client.get("/jobs").status_code == 200


def test_missing_things_give_clean_errors(client):
    assert client.get("/analyses/999").status_code == 404
    assert client.get("/cases/999").status_code == 404
    assert client.get("/compare?a=1&b=2").status_code == 404
    r = client.get("/analyses/999")
    assert "Traceback" not in r.text and "<script" not in r.text.lower()


def test_upload_limit_is_enforced(tmp_path):
    c = TestClient(create_app(tmp_path / "ws", max_upload=1024), follow_redirects=False)
    c.get("/")
    case = new_case(c)
    r = upload(c, case, "big.bin", b"\0" * 4096)
    assert r.status_code == 422


def test_delete_needs_explicit_confirmation(client):
    case = new_case(client)
    assert post(client, f"/cases/{case}/delete").status_code == 400
    assert post(client, f"/cases/{case}/delete", {"confirm": "yes"}).status_code == 303
    assert client.get(f"/cases/{case}").status_code == 404


def test_hostile_file_names_render_inert(client):
    case = new_case(client)
    upload(client, case, "<img src=x onerror=alert(1)>.exe", S["hello-win64.exe"])
    page = client.get(f"/cases/{case}").text
    assert "<img src=x" not in page and "&lt;img src=x" in page


def test_serve_refuses_non_loopback_without_opt_in(tmp_path):
    with pytest.raises(InvalidArgument):
        serve(tmp_path, host="0.0.0.0")  # noqa: S104 - the point of the test


def test_templates_have_no_inline_styles():
    """The CSP forbids inline styles, so templates must use classes only."""
    from pathlib import Path

    import binarylens

    tdir = Path(binarylens.__file__).parent / "templates"
    for t in tdir.glob("*.html"):
        assert "style=" not in t.read_text(encoding="utf-8"), t.name
