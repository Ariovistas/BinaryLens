"""Marker rules: positives and negatives, wildcards, scopes, budgets and reproducible digests
(plan C010, T028-T030)."""

import pytest

from binarylens.errors import InvalidArgument, LimitExceeded
from binarylens.rules import load_rules, run_rules, to_document, validate_rules
from conftest import values


def bundle(*rules, **kw):
    return validate_rules({"name": "t", "version": "1", "rules": list(rules), **kw})


@pytest.mark.tid("T028")
def test_wide_nocase_and_wildcard_hex_patterns():
    b = bundle(
        {"id": "wide", "patterns": [{"wide": "Hello"}]},
        {"id": "nocase", "patterns": [{"ascii": "binarylens", "nocase": True}]},
        {"id": "wild", "patterns": [{"hex": "4D 5A ?? 00"}]},
        {"id": "two_of_three", "condition": {"at_least": 2}, "patterns": [{"ascii": "a1"}, {"ascii": "b2"}, {"ascii": "c3"}]},
    )
    data = b"MZ\x90\x00" + "Hello".encode("utf-16-le") + b"..BinaryLENS..a1..c3"
    got = {m["rule"]: m for m in run_rules(data, b)["matches"]}
    assert set(got) == {"wide", "nocase", "wild", "two_of_three"}
    assert got["wild"]["patterns"]["p0"]["offsets"] == [0]
    assert got["wide"]["patterns"]["p0"]["offsets"] == [4]
    assert not run_rules(b"MZ\x90\x01 hello a1", b)["matches"]


@pytest.mark.tid("T028")
def test_section_scope_only_looks_inside_named_sections(run, sample_bytes):
    data = sample_bytes["hello-win64.exe"]
    sections = values(run(data), "section")
    anywhere = bundle({"id": "dos", "patterns": [{"ascii": "This program cannot be run"}]})
    text_only = bundle({"id": "dos", "scope": {"sections": [".text"]}, "patterns": [{"ascii": "This program cannot be run"}]})
    exec_only = bundle({"id": "dos", "scope": "executable_sections", "patterns": [{"ascii": "This program cannot be run"}]})
    assert run_rules(data, anywhere, sections)["matches"]
    assert not run_rules(data, text_only, sections)["matches"]  # the DOS stub sits in the header, not in .text
    assert not run_rules(data, exec_only, sections)["matches"]


def test_match_counts_are_capped_and_flagged():
    b = bundle({"id": "many", "patterns": [{"ascii": "ab"}]})
    out = run_rules(b"ab" * 1000, b)
    assert len(out["matches"][0]["patterns"]["p0"]["offsets"]) == 32
    assert out["truncated"] and out["matches"][0]["patterns"]["p0"]["truncated"]


@pytest.mark.tid("T029")
def test_a_spent_budget_reports_rules_as_not_evaluated():
    b = bundle({"id": "r1", "patterns": [{"ascii": "x"}]}, {"id": "r2", "patterns": [{"ascii": "y"}]})
    out = run_rules(b"xy" * 10, b, budget_s=-1)
    assert out["matches"] == [] and out["not_evaluated"] == ["r1", "r2"] and out["evaluated"] == 0


@pytest.mark.tid("T029")
@pytest.mark.parametrize(
    "doc",
    [
        {"rules": [{"id": "x", "patterns": [{"ascii": "a"}]}], "include": ["other.yar"]},
        {"rules": [{"id": "x", "patterns": [{"ascii": "a"}], "imports": ["pe"]}]},
        {"rules": [{"id": "x", "patterns": [{"ascii": "a"}], "unknown_field": 1}]},
        {"rules": [{"id": "x", "patterns": [{"hex": "4G"}]}]},
        {"rules": [{"id": "x", "patterns": [{"hex": "??"}]}]},
        {"rules": [{"id": "x", "patterns": [{"ascii": "a"}]}, {"id": "x", "patterns": [{"ascii": "b"}]}]},
        {"rules": [{"id": "x", "patterns": [{"ascii": "a"}], "scope": "everywhere"}]},
        {"rules": [{"id": "x", "patterns": [{"ascii": "a"}], "condition": {"at_least": 5}}]},
        {"rules": [{"id": "x", "patterns": [{"ascii": "a" * 300}]}]},
        {"rules": [{"id": "x", "patterns": [{"ascii": "a"}] * 17}]},
        {"rules": "not a list"},
    ],
)
def test_invalid_rule_bundles_are_refused(doc):
    with pytest.raises((InvalidArgument, LimitExceeded)):
        validate_rules(doc)


def test_too_many_rules_is_a_limit():
    with pytest.raises(LimitExceeded):
        validate_rules({"rules": [{"id": f"r{i}", "patterns": [{"ascii": "a"}]} for i in range(201)]})


@pytest.mark.tid("T030")
def test_digest_is_reproducible_and_survives_the_worker_round_trip():
    a = load_rules()
    b = validate_rules(to_document(a))
    assert a["digest"] == b["digest"]
    changed = to_document(a)
    changed["rules"][0]["description"] = "edited"
    assert validate_rules(changed)["digest"] != a["digest"]


@pytest.mark.tid("T030")
def test_rule_offsets_point_at_the_pattern_bytes(run, sample_bytes):
    data = sample_bytes["hello-win64-v2.exe"]
    r = run(data)
    for m in r["rules"]["matches"]:
        for p in m["patterns"].values():
            for off in p["offsets"]:
                assert off >= 0 and off + p["length"] <= len(data)
    assert r["rules"]["digest"] == load_rules()["digest"]
