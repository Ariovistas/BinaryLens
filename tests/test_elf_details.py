"""ELF details: notes, symbol versions, glibc floor, .comment, endianness, stripped and
sectionless files (plan C005, T010, T011, T014, T022)."""

import pytest

from binarylens.fixtures import build_elf
from conftest import stage, values


def test_gnu_notes_build_id_abi_and_properties(run, sample_bytes):
    notes = {n["kind"]: n for n in values(run(sample_bytes["hello-linux-x64"]), "elf.note")}
    assert len(notes["build-id"]["value"]) == 40
    assert notes["abi-tag"]["value"].startswith("Linux ")
    assert set(notes["gnu-property"]["value"]) == {"IBT", "SHSTK"}


def test_symbol_versions_give_a_glibc_floor(run, sample_bytes):
    r = run(sample_bytes["hello-linux-x64"])
    needs = {v["library"]: v["versions"] for v in values(r, "elf.version_need")}
    assert "GLIBC_2.34" in needs["libc.so.6"]
    (floor,) = values(r, "elf.glibc_min")
    assert floor["version"] == "2.34"


def test_comment_section_is_labelled_as_unverified_text(run, sample_bytes):
    (c,) = values(run(sample_bytes["hello-linux-x64"]), "toolchain.comment")
    assert c["entries"] == ["GCC: (BinaryLens fixture) 13.2.0"]
    assert "anything" in c["note"]


@pytest.mark.tid("T010")
@pytest.mark.parametrize("is64,le", [(True, True), (True, False), (False, True), (False, False)])
def test_all_four_elf_classes_and_byte_orders(run, is64, le):
    data = build_elf(is64=is64, le=le, machine=62 if le else 183, interp="/lib/ld.so", needed=["libc.so.6"], imports=["puts"])
    r = run(data)
    assert stage(r, "headers") == "COMPLETE" and stage(r, "imports") == "COMPLETE"
    assert [v["library"] for v in values(r, "import.library")] == ["libc.so.6"]
    assert values(r, "elf.interpreter")[0]["path"] == "/lib/ld.so"


@pytest.mark.tid("T011")
def test_static_executable_reports_linking_not_missing_imports(run, sample_bytes):
    r = run(sample_bytes["tiny-linux-i386"])
    assert values(r, "import.library") == []
    assert values(r, "elf.linking")
    assert stage(r, "imports") == "COMPLETE"


@pytest.mark.tid("T014")
def test_stripped_dynamic_binary_still_lists_dependencies(run):
    data = build_elf(interp="/lib64/ld-linux-x86-64.so.2", needed=["libz.so.1", "libc.so.6"], imports=["inflate"])
    r = run(data)
    assert {v["library"] for v in values(r, "import.library")} == {"libz.so.1", "libc.so.6"}


@pytest.mark.tid("T024")
def test_missing_stack_header_is_unknown_not_executable(run):
    r = run(build_elf(gnu_stack=None, relro=False, bind_now=False, interp="/lib/ld.so", needed=["libc.so.6"]))
    m = {v["name"]: v for v in values(r, "mitigation")}
    assert m["Non-executable stack"]["state"] == "UNKNOWN"  # absent header is not the same as "executable"
    assert m["RELRO"]["state"] in ("NONE", "ABSENT", "NOT_SEEN")
    rwx = run(build_elf(gnu_stack="rwx", interp="/lib/ld.so", needed=["libc.so.6"]))
    assert {v["name"]: v for v in values(rwx, "mitigation")}["Non-executable stack"]["state"] == "NOT_DECLARED"


def test_partial_relro_without_bind_now(run):
    r = run(build_elf(relro=True, bind_now=False, pie_flag=False, interp="/lib/ld.so", needed=["libc.so.6"]))
    assert {v["name"]: v for v in values(r, "mitigation")}["RELRO"]["state"] == "PARTIAL"


def test_big_endian_aarch64_sample(run, sample_bytes):
    r = run(sample_bytes["hello-aarch64be"])
    assert r["summary"]["format"] == "ELF"
    assert stage(r, "sections") == "COMPLETE"
