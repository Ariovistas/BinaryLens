"""Compare two analyses (plan C014, T040-T042)."""

import copy

import pytest

from binarylens.compare import compare


def wrap(result, i=1, name="x"):
    return {"id": i, "name": name, "result": result}


@pytest.fixture(scope="module")
def pair(run, sample_bytes):
    return run(sample_bytes["hello-win64.exe"]), run(sample_bytes["hello-win64-v2.exe"])


@pytest.mark.tid("T040")
def test_identical_inputs_have_no_changes(pair):
    a, _ = pair
    d = compare(wrap(a, 1), wrap(copy.deepcopy(a), 2))
    assert d["identical_bytes"] and d["same_profile"] and d["changes"] == [] and d["notes"] == []


@pytest.mark.tid("T041")
def test_v1_to_v2_reports_each_kind_of_change(pair):
    d = compare(wrap(pair[0], 1), wrap(pair[1], 2))
    areas = {c["area"] for c in d["changes"]}
    assert {"library", "import", "mitigation", "overlay", "version info", "resource", "rule"} <= areas
    vi = {c["key"]: (c["before"], c["after"]) for c in d["changes"] if c["area"] == "version info"}
    assert vi["FileVersion"] == ("1.0.0.0", "1.1.0.0")
    ov = next(c for c in d["changes"] if c["area"] == "overlay")
    assert ov["before"] == "none" and "bytes at offset" in ov["after"]
    reverse = compare(wrap(pair[1], 2), wrap(pair[0], 1))
    added = {(c["area"], c["key"]) for c in d["changes"] if c["change"] == "added"}
    removed = {(c["area"], c["key"]) for c in reverse["changes"] if c["change"] == "removed"}
    assert added == removed  # compare is symmetric


def test_timestamp_alone_is_not_a_change(pair):
    a = pair[0]
    b = copy.deepcopy(a)
    for o in b["observations"]:
        if o["kind"] == "header.field" and o["value"]["name"] == "timestamp":
            o["value"]["text"] = "2030-01-01 00:00:00 UTC"
    assert compare(wrap(a), wrap(b))["changes"] == []


@pytest.mark.tid("T042")
def test_incomplete_stages_are_not_compared(pair, run, sample_bytes):
    broken = run(sample_bytes["broken-section.exe"])
    d = compare(wrap(pair[0]), wrap(broken))
    assert any("sections: not comparable" in n for n in d["notes"])
    assert not [c for c in d["changes"] if c["area"] == "section"]


@pytest.mark.tid("T042")
def test_different_formats_compare_only_size_and_hash(pair, run, sample_bytes):
    d = compare(wrap(pair[0]), wrap(run(sample_bytes["hello-linux-x64"])))
    assert any("different formats" in n for n in d["notes"])
    assert not [c for c in d["changes"] if c["area"] in ("section", "import", "header")]


@pytest.mark.tid("T042")
def test_different_rule_bundles_are_not_compared(pair):
    b = copy.deepcopy(pair[1])
    b["rules"]["digest"] = "0" * 64
    d = compare(wrap(pair[0]), wrap(b))
    assert any("different rule bundles" in n for n in d["notes"])
    assert not [c for c in d["changes"] if c["area"] == "rule"]


def test_component_versions_are_compared(run, sample_bytes):
    a = run(sample_bytes["go-inventory-linux"])
    b = copy.deepcopy(a)
    for c in b["components"]["components"]:
        if c["name"] == "example.com/acme/logfmt":
            c["version"] = "v1.4.3"
    d = compare(wrap(a), wrap(b))
    (ch,) = [c for c in d["changes"] if c["area"] == "component"]
    assert ch["before"] == "v1.4.2" and ch["after"] == "v1.4.3"
