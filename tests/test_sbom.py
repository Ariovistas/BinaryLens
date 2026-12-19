"""Component inventory and CycloneDX output (plan C011, T031-T033)."""

import json

import pytest

from binarylens.cyclonedx import build_bom, validate_bom
from binarylens.errors import InvalidArgument
from conftest import values

pytestmark = pytest.mark.tid("T031", "T033")


def _analysis(result, status="COMPLETE"):
    return {
        "id": 1,
        "name": "sample",
        "status": status,
        "result_digest": "d" * 64,
        "completed_at": "2026-12-01T00:00:00Z",
        "result": result,
    }


def test_go_build_info_components(run, sample_bytes):
    r = run(sample_bytes["go-inventory-linux"])
    comps = {c["name"]: c for c in r["components"]["components"]}
    assert comps["stdlib"]["version"] == "1.22.4" and comps["stdlib"]["role"] == "toolchain"
    assert comps["example.com/acme/logfmt"]["purl"] == "pkg:golang/example.com/acme/logfmt@v1.4.2"
    assert all(c["method"] == "go-buildinfo" for c in comps.values())
    assert len(values(r, "component")) == len(comps)


def test_rust_cargo_auditable_components(run, sample_bytes):
    comps = run(sample_bytes["rust-tool-win64.exe"])["components"]["components"]
    cargo = [c for c in comps if c["ecosystem"].startswith("cargo") or c["ecosystem"] == "crates.io"]
    assert cargo and all(c["purl"].startswith("pkg:cargo/") for c in cargo)
    # a version banner found in strings is kept, but marked as weaker evidence than the dependency list
    banner = [c for c in comps if c["ecosystem"] == "generic"]
    assert all(c["confidence"] != "HIGH" for c in banner)
    assert any(c["name"] == "bl-demo-parser" for c in comps)


@pytest.mark.tid("T032")
def test_plain_c_binary_has_no_invented_components(run, sample_bytes):
    assert run(sample_bytes["hello-linux-x64"])["components"]["components"] == []


@pytest.mark.parametrize("name", ["go-inventory-linux", "rust-tool-win64.exe", "hello-win64.exe", "hello-linux-x64"])
def test_cyclonedx_bom_validates(run, sample_bytes, name):
    bom = build_bom(_analysis(run(sample_bytes[name])))
    validate_bom(bom)
    json.dumps(bom)  # serialisable
    assert bom["metadata"]["component"]["hashes"][0]["content"] == run(sample_bytes[name])["artifact"]["sha256"]


def test_bom_lists_declared_libraries_as_properties(run, sample_bytes):
    bom = build_bom(_analysis(run(sample_bytes["hello-linux-x64"])))
    libs = {p["value"] for p in bom["metadata"]["component"]["properties"] if p["name"] == "binarylens:declared-library"}
    assert libs == {"libc.so.6", "libm.so.6"}


def test_bom_composition_is_honest_about_completeness(run, sample_bytes):
    go = build_bom(_analysis(run(sample_bytes["go-inventory-linux"])))
    c = build_bom(_analysis(run(sample_bytes["hello-linux-x64"])))
    assert go["compositions"][0]["aggregate"] in ("complete", "incomplete")
    assert c["compositions"][0]["aggregate"] in ("unknown", "incomplete")


def test_validator_rejects_broken_documents(run, sample_bytes):
    bom = build_bom(_analysis(run(sample_bytes["go-inventory-linux"])))
    for breaker in (
        lambda b: b.update(specVersion="1.2"),
        lambda b: b["components"][0].update(purl="not a purl"),
        lambda b: b["components"].append(dict(b["components"][0])),
        lambda b: b["dependencies"].append({"ref": "missing", "dependsOn": []}),
    ):
        broken = json.loads(json.dumps(bom))
        breaker(broken)
        with pytest.raises(InvalidArgument):
            validate_bom(broken)
