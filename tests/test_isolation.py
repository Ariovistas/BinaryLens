"""The worker boundary under stress: time, memory and output limits, forged results and the
no-network rule (plan C015, S04, T038, T043-T045)."""

import ast
import copy
import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

from binarylens.errors import AnalysisTimeout, BinaryLensError, ResultInvalid
from binarylens.protocol import build_request, run_worker, validate_result
from binarylens.rules import load_rules

SRC = Path(__file__).resolve().parents[1] / "src" / "binarylens"
ANALYSIS_MODULES = [
    "analyzer", "pe", "elf", "formats", "content", "rules", "composition", "evidence", "ranges", "worker", "protocol",
]  # fmt: skip


@pytest.fixture()
def request_for(tmp_path, sample_bytes):
    rules = load_rules()

    def make(name="hello-linux-x64", **limits):
        data = sample_bytes[name]
        p = tmp_path / name
        p.write_bytes(data)
        return build_request(hashlib.sha256(data).hexdigest(), len(data), str(p), rules, limits or None)

    return make


@pytest.mark.tid("T044")
def test_timeout_kills_the_worker(request_for):
    with pytest.raises(AnalysisTimeout) as e:
        run_worker(request_for(total_timeout_s=0.01))
    assert "total_timeout_s" in e.value.hint


@pytest.mark.tid("T044")
@pytest.mark.skipif(sys.platform == "win32", reason="memory rlimits are POSIX only")
def test_memory_limit_stops_the_worker_cleanly(request_for):
    with pytest.raises(BinaryLensError):
        run_worker(request_for(max_memory_bytes=8 * 1024 * 1024))


@pytest.mark.tid("T045")
def test_oversized_output_is_refused(request_for):
    with pytest.raises(ResultInvalid):
        run_worker(request_for(max_output_bytes=512))


def test_file_over_the_limit_is_refused_by_the_worker(request_for):
    with pytest.raises(BinaryLensError) as e:
        run_worker(request_for(max_file_bytes=100))
    assert "max_file_bytes" in str(e.value)


@pytest.mark.tid("T038", "T045")
def test_forged_results_are_rejected(request_for):
    req = request_for()
    good = run_worker(req)
    forged = []
    for path, value in [
        (("job_id",), "j-stale"),
        (("artifact", "sha256"), "0" * 64),
        (("artifact", "size_decimal"), "1"),
        (("profile_digest",), "x"),
        (("schema_version",), 999),
    ]:
        doc = copy.deepcopy(good)
        tgt = doc
        for k in path[:-1]:
            tgt = tgt[k]
        tgt[path[-1]] = value
        forged.append(doc)
    neg = copy.deepcopy(good)
    neg["observations"][0]["evidence"] = [{"offset": "-1", "length": "4"}]
    forged.append(neg)
    state = copy.deepcopy(good)
    state["observations"][0]["state"] = "VERIFIED_SAFE"
    forged.append(state)
    deep = copy.deepcopy(good)
    nest: dict = {}
    cur = nest
    for _ in range(200):
        cur["x"] = {}
        cur = cur["x"]
    deep["details"] = nest
    forged.append(deep)
    for doc in forged:
        with pytest.raises(ResultInvalid):
            validate_result(doc, req)


@pytest.mark.tid("T045")
def test_a_result_for_another_request_is_rejected(request_for):
    a, b = request_for(), request_for()
    with pytest.raises(ResultInvalid):
        validate_result(run_worker(a), b)  # same bytes, different job and nonce


@pytest.mark.tid("T043")
def test_worker_environment_carries_no_proxy_or_credentials(request_for, monkeypatch):
    seen = {}
    real = subprocess.run

    def spy(*args, **kw):
        seen.update(kw.get("env") or {})
        seen["_argv"] = args[0]
        return real(*args, **kw)

    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("BL_FAKE_TOKEN", "fake-test-value-not-a-secret")
    monkeypatch.setattr(subprocess, "run", spy)
    run_worker(request_for())
    assert set(seen) - {"_argv"} <= {"PATH", "PYTHONDONTWRITEBYTECODE", "PYTHONHASHSEED", "SYSTEMROOT"}
    assert "-I" in seen["_argv"]  # isolated mode: no user site, no PYTHON* variables


@pytest.mark.tid("T043")
@pytest.mark.parametrize("module", ANALYSIS_MODULES)
def test_analysis_code_imports_no_network_or_process_modules(module):
    banned = {"socket", "ssl", "urllib", "http", "requests", "httpx", "ftplib", "smtplib", "asyncio", "ctypes"}
    if module != "protocol":
        banned |= {"subprocess", "multiprocessing"}
    tree = ast.parse((SRC / f"{module}.py").read_text())
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names = [node.module or ""]
        for n in names:
            assert n.split(".")[0] not in banned, f"{module} imports {n}"


def test_analysis_code_never_evaluates_or_executes(module_names=ANALYSIS_MODULES):
    for module in module_names:
        tree = ast.parse((SRC / f"{module}.py").read_text())
        calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        assert not calls & {"eval", "exec", "compile", "__import__"}, module
