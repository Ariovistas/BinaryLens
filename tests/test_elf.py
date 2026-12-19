import re
import shutil
import subprocess
import sys

import pytest

from conftest import stage, values


@pytest.mark.tid("T004", "T024")
def test_elf64_pie_dynamic_linking_and_hardening(run, sample_bytes):
    r = run(sample_bytes["hello-linux-x64"])
    s = r["summary"]
    assert (s["class"], s["byte_order"], s["machine"]) == ("ELF64", "little-endian", "x86-64")
    assert s["interpreter"] == "/lib64/ld-linux-x86-64.so.2"
    assert [v["library"] for v in values(r, "import.library")] == ["libc.so.6", "libm.so.6"]
    assert "main" in [v["name"] for v in values(r, "export.symbol")]
    mit = {v["name"]: v["state"] for v in values(r, "mitigation")}
    assert mit == {
        "Non-executable stack": "DECLARED",
        "RELRO": "FULL",
        "PIE": "PIE_CANDIDATE",
        "Stack protector indicator": "INDICATOR_PRESENT",
        "FORTIFY_SOURCE indicator": "INDICATOR_PRESENT",
        "CET indirect branch tracking (IBT)": "DECLARED",
        "CET shadow stack (SHSTK)": "DECLARED",
    }


@pytest.mark.tid("T010")
def test_big_endian_aarch64(run, sample_bytes):
    r = run(sample_bytes["hello-aarch64be"])
    assert r["summary"]["byte_order"] == "big-endian" and r["summary"]["machine"] == "AArch64"
    assert [v["library"] for v in values(r, "import.library")] == ["libc.so.6"]
    mit = {v["name"]: v["state"] for v in values(r, "mitigation")}
    assert mit["Non-executable stack"] == "NOT_DECLARED" and mit["RELRO"] == "ABSENT" and mit["PIE"] == "NOT_PIE"
    assert any(v["what"].startswith("writable and executable") for v in values(r, "structure.anomaly")) is False


@pytest.mark.tid("T004", "T011")
def test_elf32_static_without_dynamic_or_stack_header(run, sample_bytes):
    r = run(sample_bytes["tiny-linux-i386"])
    assert r["summary"]["class"] == "ELF32" and r["summary"]["libraries"] == 0
    assert values(r, "elf.linking")[0]["dynamic"] is False
    mit = {v["name"]: v["state"] for v in values(r, "mitigation")}
    assert mit["Non-executable stack"] == "UNKNOWN"  # absent is not reported as safe or unsafe


@pytest.mark.skipif(
    sys.platform != "linux" or not (shutil.which("gcc") and shutil.which("readelf")),
    reason="needs gcc and readelf producing ELF (Linux only)",
)
@pytest.mark.tid("T007")
def test_parity_with_readelf_on_a_self_compiled_program(run, tmp_path):
    src = tmp_path / "hello.c"
    src.write_text('#include <stdio.h>\nint main(void){puts("BinaryLens fixture: compiled hello");return 0;}\n')
    exe = tmp_path / "hello"
    subprocess.run(["gcc", "-O1", "-o", str(exe), str(src)], check=True)  # compiled here, never run
    r = run(exe.read_bytes())
    assert stage(r, "sections") == "COMPLETE"
    out = subprocess.run(["readelf", "-W", "-S", "-d", str(exe)], capture_output=True, text=True, check=True).stdout
    theirs = re.findall(r"\]\s+(\.\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", out)
    ours = [(v["name"], v["addr"], v["offset"], v["size"]) for v in values(r, "section")]
    assert [(n, int(a, 16), int(o, 16), int(s, 16)) for n, a, o, s in theirs] == ours
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[(.+?)\]", out)
    assert [v["library"] for v in values(r, "import.library")] == needed
    assert "puts" in {v["name"] for v in values(r, "import.symbol")}
    assert any(m["rule"] == "gcc_build_comment" for m in r["rules"]["matches"])
