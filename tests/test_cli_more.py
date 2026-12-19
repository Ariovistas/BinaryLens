"""Every CLI command end to end, with stable exit codes (plan C018, T046)."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from binarylens.cli import app
from binarylens.fixtures import write_samples

pytestmark = pytest.mark.tid("T046")
runner = CliRunner()
SNAPSHOT = Path(__file__).resolve().parents[1] / "examples" / "advisories" / "demo-osv-snapshot.json"


def bl(ws, *args):
    return runner.invoke(app, ["-w", str(ws), *map(str, args)])


@pytest.fixture()
def ws(tmp_path):
    w = tmp_path / "ws"
    files = {p.name: p for p in write_samples(tmp_path / "s")}
    assert bl(w, "case", "create", "--name", "cli").exit_code == 0
    r = bl(w, "import", "--case", 1, files["go-inventory-linux"], files["hello-win64.exe"], files["hello-win64-v2.exe"])
    assert r.exit_code == 0, r.output
    for art in (1, 2, 3):
        assert bl(w, "analyze", "--artifact", art).exit_code == 0
    return w, files


def test_case_list_and_artifacts(ws):
    w, _ = ws
    assert "cli" in bl(w, "case", "list").output
    out = bl(w, "artifacts").output
    assert "go-inventory-linux" in out and "own" in out


def test_components_and_advisory_match(ws):
    w, _ = ws
    comps = json.loads(bl(w, "components", "--analysis", 1, "--json").output)
    assert any(c["name"] == "example.com/acme/logfmt" for c in comps["components"])
    none = bl(w, "advisories", "match", "--analysis", 1)
    assert none.exit_code == 0 and "NOT_RUN" in none.output  # no snapshot yet: says so, never "clean"
    imp = bl(w, "advisories", "import", SNAPSHOT)
    assert imp.exit_code == 0 and "rejected" in imp.output
    again = bl(w, "advisories", "import", SNAPSHOT)
    assert again.exit_code == 0  # same digest: reused, not duplicated
    assert bl(w, "advisories", "list").output.count("BinaryLens demo data") == 1
    m = json.loads(bl(w, "advisories", "match", "--analysis", 1, "--json").output)
    assert m["counts"]["MATCH"] >= 1
    assert any(a["id"] == "BLDEMO-2026-0001" for r in m["results"] for a in r["advisories"])


def test_findings_and_reviews(ws):
    w, _ = ws
    found = json.loads(bl(w, "findings", "--analysis", 3, "--json").output)
    key = found["findings"][0]["key"] if isinstance(found, dict) else found[0]["key"]
    r = bl(w, "review", "--analysis", 3, "--key", key, "--state", "DISMISSED")
    assert r.exit_code != 0  # a reason is required
    r = bl(w, "review", "--analysis", 3, "--key", key, "--state", "DISMISSED", "--reason", "expected")
    assert r.exit_code == 0, r.output
    assert bl(w, "analyze", "--artifact", 3).exit_code == 0
    after = bl(w, "findings", "--analysis", 4, "--json").output
    assert "DISMISSED" in after


@pytest.mark.parametrize("fmt", ["json", "html", "cyclonedx", "bundle", "pdf"])
def test_every_export_format(ws, tmp_path, fmt):
    if fmt == "pdf":
        pytest.importorskip("reportlab")
    w, _ = ws
    out = tmp_path / f"r.{fmt}"
    r = bl(w, "export", "--analysis", 1, "--format", fmt, "--out", out)
    assert r.exit_code == 0, r.output
    assert out.stat().st_size > 100
    if fmt == "bundle":
        v = bl(w, "verify-bundle", out)
        assert v.exit_code == 0 and "ok" in v.output.lower()


def test_tampered_bundle_exits_6(ws, tmp_path):
    import zipfile

    w, _ = ws
    out = tmp_path / "b.zip"
    bl(w, "export", "--analysis", 2, "--format", "bundle", "--out", out)
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(out) as src, zipfile.ZipFile(bad, "w") as dst:
        for n in src.namelist():
            dst.writestr(n, src.read(n) + (b"!" if n == "report.json" else b""))
    assert bl(w, "verify-bundle", bad).exit_code == 6


def test_unknown_origin_refused_with_exit_5(ws):
    w, files = ws
    assert bl(w, "import", "--case", 1, "--origin", "unknown", files["mathlib-win32.dll"]).exit_code == 0
    r = bl(w, "analyze", "--artifact", 4)
    assert r.exit_code == 5 and "BL_ISOLATION_REQUIRED" in r.output
    jobs = bl(w, "jobs", "list").output
    assert "REFUSED" in jobs


def test_jobs_retry_rejects_done_jobs(ws):
    w, _ = ws
    assert bl(w, "jobs", "retry", 1).exit_code == 2
    assert bl(w, "jobs", "retry", 999).exit_code == 2


def test_backup_create_verify_restore(ws, tmp_path):
    w, _ = ws
    b = tmp_path / "backup.zip"
    assert bl(w, "backup", "create", b).exit_code == 0
    assert bl(w, "backup", "verify", b).exit_code == 0
    target = tmp_path / "restored"
    assert bl(w, "backup", "restore", b, "--to", target).exit_code == 0
    assert "go-inventory-linux" in bl(target, "artifacts").output
    assert bl(w, "backup", "restore", b, "--to", target).exit_code != 0  # never over an existing workspace


def test_doctor_audit_and_case_delete(ws):
    w, _ = ws
    d = json.loads(bl(w, "doctor", "--json").output)
    assert d["ok"] and d["audit"]["ok"]
    assert "artifact.imported" in bl(w, "audit", "--limit", 50).output
    assert bl(w, "case", "delete", "--case", 1).exit_code != 0  # needs --yes
    assert bl(w, "case", "delete", "--case", 1, "--yes").exit_code == 0
    assert bl(w, "artifacts").output.count("hello-win64") == 0
    assert json.loads(bl(w, "doctor", "--json").output)["ok"]


def test_rules_check(tmp_path):
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"rules": [{"id": "x", "patterns": [{"ascii": "abc"}]}]}))
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"rules": [{"id": "x", "patterns": [{"ascii": "abc"}]}], "include": ["y"]}))
    assert bl(tmp_path / "w", "rules", "check", good).exit_code == 0
    assert bl(tmp_path / "w", "rules", "check", bad).exit_code == 2


def test_serve_refuses_remote_bind_without_flag(tmp_path):
    r = bl(tmp_path / "w", "serve", "--host", "0.0.0.0")  # noqa: S104 - the point of the test
    assert r.exit_code == 2


def test_hex_is_bounded(ws):
    w, _ = ws
    assert bl(w, "hex", "--analysis", 2, "--offset", 0, "--length", 64).exit_code == 0
    assert bl(w, "hex", "--analysis", 2, "--offset", 10**9, "--length", 16).exit_code != 0


def test_demo_runs_end_to_end(tmp_path):
    r = runner.invoke(app, ["demo", "--out", str(tmp_path / "demo")])
    assert r.exit_code == 0, r.output[-2000:]
    for word in ("BLDEMO-2026-0001", "ACKNOWLEDGED", "BL_ISOLATION_REQUIRED", ".pdf" if _has_pdf() else ".html"):
        assert word in r.output
    reports = tmp_path / "demo" / "reports"
    assert (reports / "hello-win64-v2.html").exists() and (reports / "go-inventory.cdx.json").exists()


def _has_pdf():
    try:
        import reportlab  # noqa: F401

        return True
    except ImportError:
        return False
