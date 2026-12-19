"""Remaining plan checks: directory exceptions (T009), import/export parity (T013), damaged
tables (T015), entropy windows (T020, T021) and evidence references (T037)."""

import struct

import pytest

from binarylens.content import entropy_profile, shannon
from binarylens.findings import findings_for
from binarylens.fixtures import build_elf, build_pe
from binarylens.ranges import ByteView
from conftest import by_kind, stage, values


def _set_import_rva(data: bytes, rva: int) -> bytes:
    buf = bytearray(data)
    pe = struct.unpack_from("<I", buf, 0x3C)[0]
    opt = pe + 24
    dd = opt + (112 if struct.unpack_from("<H", buf, opt)[0] == 0x20B else 96)
    struct.pack_into("<I", buf, dd + 8, rva)  # directory 1 = imports
    return bytes(buf)


@pytest.mark.tid("T009")
def test_directory_pointing_nowhere_degrades_only_imports(run, sample_bytes):
    data = _set_import_rva(sample_bytes["hello-win64.exe"], 0x7FFFFFF0)
    r = run(data)
    assert stage(r, "imports") in ("PARTIAL", "FAILED")
    assert stage(r, "headers") == "COMPLETE" and stage(r, "sections") == "COMPLETE"
    assert r["diagnostics"]
    for o in r["observations"]:
        for ev in o["evidence"]:
            assert int(ev["offset"]) + int(ev["length"]) <= len(data)


@pytest.mark.tid("T013")
def test_imports_and_exports_match_what_the_fixture_declared(run):
    data = build_pe(
        pe32plus=False,
        machine=0x14C,
        dll=True,
        sections=[(".text", b"\xc3" * 64, 0x60000020), (".rdata", b"\0" * 512, 0x40000040)],
        imports={"KERNEL32.dll": ["GetTickCount", "Sleep"], "USER32.dll": [5]},
        exports=["blAdd", "blMul"],
        dll_name="bltest.dll",
    )
    r = run(data)
    assert {v["library"] for v in values(r, "import.library")} == {"KERNEL32.dll", "USER32.dll"}
    syms = {(v["library"], v.get("name") or v.get("ordinal")) for v in values(r, "import.symbol")}
    assert ("KERNEL32.dll", "GetTickCount") in syms and ("USER32.dll", 5) in syms
    assert {v["name"] for v in values(r, "export.symbol")} == {"blAdd", "blMul"}


@pytest.mark.tid("T015")
def test_looping_resource_tree_is_partial_with_a_diagnostic(run):
    data = build_pe(sections=[(".text", b"\xc3" * 32, 0x60000020)], resources=[(10, 101, 1033, b"x" * 16)], resource_loop=True)
    r = run(data)
    assert stage(r, "resources") == "PARTIAL"
    assert r["diagnostics"] or values(r, "structure.anomaly")


@pytest.mark.tid("T015")
def test_duplicate_needed_entries_do_not_crash(run):
    r = run(build_elf(interp="/lib/ld.so", needed=["libc.so.6", "libc.so.6"], imports=["puts"]))
    libs = [v["library"] for v in values(r, "import.library")]
    assert set(libs) == {"libc.so.6"}
    assert stage(r, "imports") in ("COMPLETE", "PARTIAL")


@pytest.mark.tid("T020")
def test_window_entropy_equals_reference_on_each_slice(sample_bytes):
    data = sample_bytes["hello-win64-v2.exe"]
    prof = entropy_profile(ByteView(data), [])
    for w in prof["windows"]:
        ref = shannon(data[w["offset"] : w["offset"] + w["length"]])
        assert abs(w["entropy"] - ref) <= 1e-9
    assert sum(w["length"] for w in prof["windows"]) == len(data)


@pytest.mark.tid("T021")
def test_entropy_series_is_capped_and_empty_input_is_none():
    big = ByteView(bytes(range(256)) * (5 * 1024 * 1024 // 256))
    prof = entropy_profile(big, [])
    assert len(prof["windows"]) <= 1024
    empty = entropy_profile(ByteView(b""), [{"name": ".bss", "file_backed": False}])
    assert empty["file"] is None and empty["windows"] == [] and empty["sections"][0]["entropy"] is None


@pytest.mark.tid("T037")
@pytest.mark.parametrize("name", ["hello-win64-v2.exe", "go-inventory-linux", "bad-resources.exe", "hello-linux-x64"])
def test_every_finding_points_to_a_real_observation_inside_the_file(run, sample_bytes, name):
    data = sample_bytes[name]
    r = run(data)
    ids = {o["id"] for o in r["observations"]}
    for f in findings_for(r):
        assert f["observation"] is None or f["observation"] in ids
    for o in r["observations"]:
        assert o["state"] in ("FACT", "DECLARED", "HEURISTIC", "UNKNOWN")
        for ev in o["evidence"]:
            assert 0 <= int(ev["offset"]) <= int(ev["offset"]) + int(ev["length"]) <= len(data)


@pytest.mark.tid("T037")
def test_no_overall_verdict_anywhere(run, sample_bytes):
    import json

    text = json.dumps(run(sample_bytes["hello-win64-v2.exe"])).lower()
    for word in ('"malicious"', '"safe"', '"clean"', '"risk_score"', '"verdict"'):
        assert word not in text


def test_observation_ids_are_content_derived(run, sample_bytes):
    a = run(sample_bytes["hello-linux-x64"])
    b = run(sample_bytes["hello-linux-x64"])
    assert [o["id"] for o in by_kind(a, "section")] == [o["id"] for o in by_kind(b, "section")]
