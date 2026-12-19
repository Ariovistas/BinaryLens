"""Real compiler output checked against reference tools (plan T007, T022, T031, T032).

These build tiny programs with the local gcc and go, then compare BinaryLens against readelf and
`go version -m`. They are skipped where a toolchain is missing, so CI without Go still passes."""

import hashlib
import re
import shutil
import subprocess

import pytest

from conftest import stage, values

pytestmark = [pytest.mark.toolchain, pytest.mark.tid("T007")]

GCC = shutil.which("gcc")
GO = shutil.which("go")
READELF = shutil.which("readelf")

C_SRC = (
    "#include <stdio.h>\n#include <math.h>\n"
    'int main(int c, char **v) { char buf[64]; snprintf(buf, sizeof buf, "%f %s", sqrt(c), v[0]); puts(buf); return 0; }\n'
)


def _readelf(path, flag):
    return subprocess.run([READELF, flag, "-W", str(path)], capture_output=True, text=True, check=True).stdout


@pytest.fixture(scope="module")
def c_binaries(tmp_path_factory):
    if not (GCC and READELF):
        pytest.skip("gcc and readelf are needed")
    d = tmp_path_factory.mktemp("c")
    (d / "m.c").write_text(C_SRC)
    out = {}
    variants = {
        "pie-relro": ["-O1", "-fPIE", "-pie", "-Wl,-z,relro,-z,now", "-fstack-protector-strong"],
        "nopie-norelro": ["-O0", "-no-pie", "-Wl,-z,norelro", "-fno-stack-protector"],
        "stripped": ["-O1", "-s"],
    }
    for name, flags in variants.items():
        exe = d / name
        r = subprocess.run([GCC, *flags, str(d / "m.c"), "-o", str(exe), "-lm"], capture_output=True, text=True)
        if r.returncode:
            pytest.skip(f"gcc could not build {name}: {r.stderr[:200]}")
        out[name] = exe
    return out


@pytest.mark.parametrize("variant", ["pie-relro", "nopie-norelro", "stripped"])
def test_needed_libraries_and_interpreter_match_readelf(c_binaries, run, variant):
    exe = c_binaries[variant]
    r = run(exe.read_bytes())
    dyn = _readelf(exe, "-d")
    expected = set(re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", dyn))
    assert {v["library"] for v in values(r, "import.library")} == expected
    interp = re.search(r"Requesting program interpreter: ([^\]]+)\]", _readelf(exe, "-l"))
    assert values(r, "elf.interpreter")[0]["path"] == interp.group(1)
    assert stage(r, "headers") == "COMPLETE" and stage(r, "sections") == "COMPLETE"


def test_section_names_and_offsets_match_readelf(c_binaries, run):
    exe = c_binaries["pie-relro"]
    r = run(exe.read_bytes())
    ours = {v["name"]: v for v in values(r, "section") if v.get("name")}
    for m in re.finditer(r"\]\s+(\.\S+)\s+\S+\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)", _readelf(exe, "-S")):
        name, off, size = m.group(1), int(m.group(2), 16), int(m.group(3), 16)
        assert name in ours, name
        assert int(ours[name]["offset"]) == off and int(ours[name]["size"]) == size


@pytest.mark.tid("T022")
def test_compiler_flags_change_the_hardening_view(c_binaries, run):
    hard = {v["name"]: v["state"] for v in values(run(c_binaries["pie-relro"].read_bytes()), "mitigation")}
    soft = {v["name"]: v["state"] for v in values(run(c_binaries["nopie-norelro"].read_bytes()), "mitigation")}
    assert hard["RELRO"] == "FULL" and soft["RELRO"] != "FULL"
    assert hard["PIE"] != soft["PIE"]
    assert hard["Stack protector indicator"] == "INDICATOR_PRESENT"


@pytest.mark.tid("T032")
def test_stripped_binary_keeps_dependencies_and_says_little_about_components(c_binaries, run):
    r = run(c_binaries["stripped"].read_bytes())
    assert {v["library"] for v in values(r, "import.library")} >= {"libc.so.6"}
    assert r["components"]["components"] == [] or all(c["confidence"] != "HIGH" for c in r["components"]["components"])


@pytest.fixture(scope="module")
def go_binary(tmp_path_factory):
    if not GO:
        pytest.skip("go is not installed")
    d = tmp_path_factory.mktemp("go")
    (d / "go.mod").write_text("module example.com/blfixture/hello\n\ngo 1.21\n")
    (d / "main.go").write_text('package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("hello") }\n')
    env = {"GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOPROXY": "off"}
    import os

    r = subprocess.run([GO, "build", "-o", "hello", "."], cwd=d, env={**os.environ, **env}, capture_output=True, text=True)
    if r.returncode:
        pytest.skip(f"go build failed: {r.stderr[:200]}")
    return d / "hello"


@pytest.mark.tid("T031")
def test_go_build_info_matches_go_version_m(go_binary, run):
    ref = subprocess.run([GO, "version", "-m", str(go_binary)], capture_output=True, text=True, check=True).stdout
    toolchain = ref.split(":", 1)[1].split()[0].removeprefix("go")
    main_path = re.search(r"^\s*path\s+(\S+)", ref, re.M).group(1)
    r = run(go_binary.read_bytes())
    comps = r["components"]["components"]
    std = next(c for c in comps if c["name"] == "stdlib")
    assert std["version"] == toolchain and std["confidence"] == "HIGH"
    main = next(c for c in comps if c["role"] == "main")
    assert main["name"] == main_path
    for c in comps:  # evidence spans point inside the file
        for ev in c["evidence"]:
            assert int(ev["offset"]) + int(ev["length"]) <= go_binary.stat().st_size


def test_analysis_of_real_binary_is_deterministic(c_binaries, run):
    data = c_binaries["pie-relro"].read_bytes()
    a, b = run(data), run(data)
    assert [o["id"] for o in a["observations"]] == [o["id"] for o in b["observations"]]
    assert a["artifact"]["sha256"] == hashlib.sha256(data).hexdigest()
