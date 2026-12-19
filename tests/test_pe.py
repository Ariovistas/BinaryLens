import pytest

from binarylens.fixtures import build_pe
from conftest import stage, values


@pytest.mark.tid("T004")
def test_pe32plus_headers_sections_and_imports(run, sample_bytes):
    r = run(sample_bytes["hello-win64.exe"])
    assert r["summary"]["format"] == "PE"
    assert r["summary"]["class"] == "PE32+" and r["summary"]["machine"] == "x86-64"
    assert all(s["status"] in ("COMPLETE", "NOT_APPLICABLE") for s in r["stages"])
    assert [s["name"] for s in values(r, "section")] == [".text", ".rdata", ".data", ".idata", ".rsrc", ".reloc"]
    libs = [v["library"] for v in values(r, "import.library")]
    assert libs == ["KERNEL32.dll", "msvcrt.dll"]
    names = {(v["library"], v.get("name")) for v in values(r, "import.symbol")}
    assert ("KERNEL32.dll", "ExitProcess") in names and ("msvcrt.dll", "printf") in names
    mit = {v["name"]: v["state"] for v in values(r, "mitigation")}
    assert mit["DEP (NX_COMPAT)"] == "DECLARED" and mit["Control Flow Guard"] == "DECLARED"


@pytest.mark.tid("T004", "T013")
def test_pe32_dll_exports_and_ordinal_imports(run, sample_bytes):
    r = run(sample_bytes["mathlib-win32.dll"])
    assert r["summary"]["class"] == "PE32" and r["summary"]["kind"] == "DLL"
    assert sorted(v["name"] for v in values(r, "export.symbol")) == ["add_numbers", "library_version", "subtract_numbers"]
    ords = [v["ordinal"] for v in values(r, "import.symbol") if v["type"] == "ordinal"]
    assert ords == [3, 23]
    mit = {v["name"]: v["state"] for v in values(r, "mitigation")}
    assert mit["High-entropy ASLR"] == "NOT_APPLICABLE"


@pytest.mark.tid("T025", "T027")
def test_certificate_presence_is_never_a_trust_verdict(run, sample_bytes):
    r = run(sample_bytes["hello-win64-v2.exe"])
    cert = values(r, "certificate")[0]
    assert cert["present"] and cert["trust"] == "NOT_EVALUATED"
    assert cert["entries"][0]["type"] == "PKCS_SIGNED_DATA"
    unsigned = values(run(sample_bytes["hello-win64.exe"]), "certificate")[0]
    assert unsigned == {"present": False, "trust": "NOT_EVALUATED"}


@pytest.mark.tid("T008")
def test_section_pointing_outside_file_degrades_only_that_section(run, sample_bytes):
    r = run(sample_bytes["broken-section.exe"])
    assert stage(r, "sections") == "PARTIAL"
    assert any(d["code"] == "BL_RANGE_INVALID" and ".data" in d["message"] for d in r["diagnostics"])
    assert [v["library"] for v in values(r, "import.library")] == ["KERNEL32.dll"]  # other stages still ran


@pytest.mark.tid("T005")
def test_truncation_at_every_header_boundary_never_crashes(run, sample_bytes):
    full = sample_bytes["hello-win64-v2.exe"]
    for cut in list(range(0, 0x400, 7)) + [len(full) - 1]:
        r = run(full[:cut])
        size = len(full[:cut])
        for o in r["observations"]:
            for ev in o["evidence"]:
                assert int(ev["offset"]) + int(ev["length"]) <= size


@pytest.mark.tid("T012", "T017")
def test_huge_declared_section_count_is_refused(run):
    data = bytearray(build_pe(sections=[(".text", b"\xc3", 0x60000020)]))
    data[0x86:0x88] = (0xFFFF).to_bytes(2, "little")  # NumberOfSections
    r = run(bytes(data))
    assert stage(r, "sections") == "FAILED"
    assert any(d["code"] in ("BL_LIMIT", "BL_RANGE_INVALID") for d in r["diagnostics"])
