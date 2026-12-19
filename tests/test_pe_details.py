"""PE metadata beyond headers: Rich header, debug directory, TLS, checksum, overlay, version info,
manifest, resources and the certificate table (plan C006-C008, T022-T027)."""

import pytest

from binarylens.fixtures import build_pe
from conftest import by_kind, stage, values

pytestmark = pytest.mark.tid("T022", "T023", "T024", "T025", "T026", "T027")


def test_rich_header_is_parsed_and_checksum_consistent(run, sample_bytes):
    r = run(sample_bytes["hello-win64.exe"])
    (rich,) = values(r, "pe.rich")
    assert rich["present"] and rich["key"].startswith("0x")
    assert all({"product_id", "build", "count"} <= set(e) for e in rich["entries"])
    assert r["details"]["rich"]["checksum_consistent"] is True


def test_codeview_debug_entry_reports_pdb_and_guid(run, sample_bytes):
    debug = values(run(sample_bytes["hello-win64-v2.exe"]), "pe.debug")
    cv = next(d for d in debug if d["type"] == "CODEVIEW")
    assert cv["format"] == "RSDS" and cv["pdb_name"] == "hello-v2.pdb"
    assert len(cv["guid"]) == 36 and cv["age"] == 2


def test_tls_callbacks_are_listed_never_run(run, sample_bytes):
    (tls,) = values(run(sample_bytes["hello-win64-v2.exe"]), "pe.tls")
    assert tls["count"] == len(tls["callbacks"]) == 1
    assert "never run" in tls["note"]
    assert values(run(sample_bytes["hello-win64.exe"]), "pe.tls") == []


def test_checksum_unset_is_a_state_not_an_error(run, sample_bytes):
    (ck,) = values(run(sample_bytes["hello-win64.exe"]), "pe.checksum")
    assert ck["state"] in ("NOT_SET", "MATCH", "MISMATCH")
    assert ck["declared"].startswith("0x") and ck["computed"].startswith("0x")


def test_overlay_found_only_where_bytes_follow_the_image(run, sample_bytes):
    v2 = run(sample_bytes["hello-win64-v2.exe"])
    (ov,) = values(v2, "pe.overlay")
    (cert,) = values(v2, "certificate")
    # the overlay stops where the certificate table starts; the table is never counted as overlay
    assert ov["offset"] + ov["length"] + sum(e["length"] for e in cert["entries"]) == len(sample_bytes["hello-win64-v2.exe"])
    assert v2["details"]["layout"]["overlay"]["offset"] == ov["offset"]
    assert values(run(sample_bytes["hello-win64.exe"]), "pe.overlay") == []


def test_version_info_and_manifest(run, sample_bytes):
    r = run(sample_bytes["hello-win64-v2.exe"])
    (vi,) = values(r, "pe.version_info")
    assert vi["file_version"] == "1.1.0.0" and vi["strings"]["FileDescription"] == "Hello Demo"
    (man,) = values(r, "pe.manifest")
    assert man["requested_execution_level"] == "asInvoker"
    assert r["summary"]["product"] == "Hello Demo" and r["summary"]["file_version"] == "1.1.0.0"


def test_resources_are_typed_and_bounded(run, sample_bytes):
    r = run(sample_bytes["hello-win64-v2.exe"])
    types = {v["type"] for v in values(r, "pe.resource")}
    assert {"RCDATA"} <= types
    for o in by_kind(r, "pe.resource"):
        for ev in o["evidence"]:
            assert int(ev["offset"]) + int(ev["length"]) <= len(sample_bytes["hello-win64-v2.exe"])


def test_bad_resource_tree_is_partial_with_an_anomaly(run, sample_bytes):
    r = run(sample_bytes["bad-resources.exe"])
    assert stage(r, "resources") == "PARTIAL"
    assert values(r, "structure.anomaly")
    assert stage(r, "headers") == "COMPLETE"  # one bad area does not sink the rest


@pytest.mark.parametrize("name", ["hello-win64.exe", "hello-win64-v2.exe", "mathlib-win32.dll"])
def test_certificate_is_never_reported_as_trusted(run, sample_bytes, name):
    (cert,) = values(run(sample_bytes[name]), "certificate")
    assert cert["trust"] == "NOT_EVALUATED"
    assert "trust" not in cert.get("note", "").lower() or "not" in cert["note"].lower()


def test_mitigations_keep_declared_and_absent_apart(run):
    data = build_pe(dll_chars=0x0000, sections=[(".text", b"\xc3" * 64, 0x60000020)])
    r = run(data)
    names = {v["name"]: v for v in values(r, "mitigation")}
    aslr = names["ASLR (DYNAMIC_BASE)"]
    assert aslr["declared"] is False and aslr["state"] != "DECLARED"
    on = {v["name"]: v for v in values(run(build_pe(sections=[(".text", b"\xc3" * 64, 0x60000020)])), "mitigation")}
    assert on["ASLR (DYNAMIC_BASE)"]["state"] == "DECLARED"


def test_32bit_dll_exports_are_listed(run, sample_bytes):
    r = run(sample_bytes["mathlib-win32.dll"])
    assert r["summary"]["class"] == "PE32" and r["summary"]["kind"].lower() == "dll"
    assert len(values(r, "export.symbol")) == 3


def test_missing_optional_metadata_is_not_an_error(run):
    r = run(build_pe(sections=[(".text", b"\xc3" * 32, 0x60000020)]))
    assert values(r, "pe.version_info") == [] and values(r, "pe.manifest") == []
    assert stage(r, "metadata") == "COMPLETE"
    assert not [d for d in r["diagnostics"] if d.get("severity") == "error"]
