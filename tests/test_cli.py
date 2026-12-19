import hashlib
import json
import os
import stat

import pytest
from typer.testing import CliRunner

from binarylens.cli import app
from binarylens.fixtures import write_samples

runner = CliRunner()


def bl(ws, *args):
    return runner.invoke(app, ["-w", str(ws), *args])


@pytest.mark.tid("T001", "T013", "T046")
def test_end_to_end_case_import_analyze_inspect_compare_export(tmp_path):
    ws, samples = tmp_path / "ws", write_samples(tmp_path / "s")
    paths = {p.name: p for p in samples}
    before = hashlib.sha256(paths["hello-win64.exe"].read_bytes()).hexdigest()

    assert bl(ws, "case", "create", "--name", "release audit").stdout.strip() == "1"
    out = bl(ws, "import", "--case", "1", str(paths["hello-win64.exe"]), str(paths["hello-win64-v2.exe"]))
    assert out.exit_code == 0, out.stdout
    r = bl(ws, "analyze", "--artifact", "1", "--json")
    assert r.exit_code == 0, r.stdout
    overview = json.loads(r.stdout)
    assert overview["status"] == "COMPLETE" and overview["artifact"]["sha256"] == before
    assert bl(ws, "analyze", "--artifact", "2").exit_code == 0

    imports = json.loads(bl(ws, "inspect", "--analysis", "1", "--view", "imports", "--json").stdout)
    assert any(o["value"].get("name") == "WriteFile" for o in imports)
    diff = json.loads(bl(ws, "compare", "1", "2", "--json").stdout)
    keys = {(c["area"], c["change"], c["key"]) for c in diff["changes"]}
    assert ("library", "added", "ADVAPI32.dll") in keys
    assert ("mitigation", "changed", "DEP (NX_COMPAT)") in keys

    same = json.loads(bl(ws, "compare", "1", "1", "--json").stdout)
    assert same["changes"] == [] and same["identical_bytes"]

    report = tmp_path / "r.html"
    assert bl(ws, "export", "--analysis", "2", "--format", "html", "--out", str(report)).exit_code == 0
    html = report.read_text()
    assert "ADVAPI32.dll" in html and "Left out of this report" in html and "<a " not in html
    exported = tmp_path / "r.json"
    bl(ws, "export", "--analysis", "2", "--format", "json", "--out", str(exported))
    assert json.loads(exported.read_text())["result"]["strings"]["redacted"] is True

    # intake never modifies the original, and the stored copy is read-only
    assert hashlib.sha256(paths["hello-win64.exe"].read_bytes()).hexdigest() == before
    blob = ws / "blobs" / before[:2] / before
    assert blob.exists() and not (os.stat(blob).st_mode & stat.S_IWUSR)


@pytest.mark.tid("T004")
def test_unsupported_input_keeps_hash_only_and_exits_3(tmp_path):
    f = tmp_path / "x.exe"  # the extension is ignored
    f.write_bytes(b"<html>not an executable</html>")
    r = bl(tmp_path / "ws", "scan", str(f))
    assert r.exit_code == 3
    assert "UNSUPPORTED" in r.stdout


@pytest.mark.tid("T046")
def test_strict_mode_fails_on_partial_analysis(tmp_path):
    paths = {p.name: p for p in write_samples(tmp_path / "s")}
    assert bl(tmp_path / "ws", "scan", str(paths["broken-section.exe"])).exit_code == 0
    assert bl(tmp_path / "ws", "scan", "--strict", str(paths["broken-section.exe"])).exit_code == 4


@pytest.mark.tid("T046")
def test_missing_ids_give_clean_errors(tmp_path):
    r = bl(tmp_path / "ws", "inspect", "--analysis", "99")
    assert r.exit_code == 2 and "BL_NOT_FOUND" in r.output
