"""Offline OSV matching: SemVer order, ranges, withdrawn and malformed records, stale snapshots
(plan C012, T034-T036). All advisories here are fictional."""

import datetime as dt
import json

import pytest

from binarylens.errors import InvalidArgument
from binarylens.osv import SemVer, in_range, load_snapshot, match_components, snapshot_age_days, validate_snapshot

NOW = dt.datetime(2026, 12, 10, tzinfo=dt.UTC)


def snap(records, fetched="2026-12-01T00:00:00Z"):
    return validate_snapshot({"source": "test", "fetched_at": fetched, "advisories": records})


def rec(rid, name, events=None, versions=None, eco="Go", **kw):
    aff = {"package": {"ecosystem": eco, "name": name}}
    if events:
        aff["ranges"] = [{"type": "SEMVER", "events": events}]
    if versions:
        aff["versions"] = versions
    return {"id": rid, "summary": f"fictional {rid}", "affected": [aff], **kw}


def comp(name, version, eco="Go"):
    return {"ecosystem": eco, "name": name, "version": version, "purl": f"pkg:x/{name}"}


@pytest.mark.parametrize(
    "lower,higher",
    [
        ("1.0.0-alpha", "1.0.0-alpha.1"),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta"),
        ("1.0.0-alpha.beta", "1.0.0-beta"),
        ("1.0.0-beta.2", "1.0.0-beta.11"),
        ("1.0.0-rc.1", "1.0.0"),
        ("1.9.0", "1.10.0"),
        ("v1.2.3", "v1.2.4"),
    ],
)
def test_semver_precedence(lower, higher):
    assert SemVer(lower) < SemVer(higher) and not SemVer(higher) < SemVer(lower)


def test_semver_ignores_build_metadata_and_incompatible_suffix():
    assert SemVer("1.2.3+build.5") == SemVer("1.2.3")
    assert SemVer("v2.0.0+incompatible") == SemVer("2.0.0")
    with pytest.raises(ValueError):
        SemVer("1.2")


@pytest.mark.tid("T034")
@pytest.mark.parametrize(
    "version,events,expected",
    [
        ("1.4.2", [{"introduced": "0"}, {"fixed": "1.4.3"}], True),
        ("1.4.3", [{"introduced": "0"}, {"fixed": "1.4.3"}], False),
        ("0.9.0", [{"introduced": "1.0.0"}, {"fixed": "1.0.5"}], False),
        ("1.0.0", [{"introduced": "1.0.0"}, {"fixed": "1.0.5"}], True),
        ("1.0.5-rc.1", [{"introduced": "1.0.0"}, {"fixed": "1.0.5"}], True),  # prerelease of the fix is still affected
        ("2.0.0", [{"introduced": "1.0.0"}, {"last_affected": "2.0.0"}], True),
        ("2.0.1", [{"introduced": "1.0.0"}, {"last_affected": "2.0.0"}], False),
        ("1.5.0", [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {"introduced": "1.4.0"}, {"fixed": "1.6.0"}], True),
        ("1.3.0", [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {"introduced": "1.4.0"}, {"fixed": "1.6.0"}], False),
    ],
)
def test_range_evaluation(version, events, expected):
    assert in_range(SemVer(version), events) is expected


@pytest.mark.tid("T034")
def test_match_outcomes_and_counts():
    s = snap([rec("BLTEST-1", "example.com/a", [{"introduced": "0"}, {"fixed": "1.2.0"}])])
    out = match_components(
        [comp("example.com/a", "v1.1.0"), comp("example.com/a", "v1.2.0"), comp("example.com/b", "v1.0.0")], s, now=NOW
    )
    assert [r["outcome"] for r in out["results"]] == ["MATCH", "NO_MATCH_IN_SNAPSHOT", "NO_MATCH_IN_SNAPSHOT"]
    assert out["counts"]["MATCH"] == 1 and out["counts"]["NO_MATCH_IN_SNAPSHOT"] == 2
    assert "not a safety verdict" in out["note"]
    assert out["results"][0]["advisories"][0]["fixed"] == ["1.2.0"]


def test_listed_versions_match_exactly():
    s = snap([rec("BLTEST-2", "bl-demo-x", versions=["0.3.0", "0.3.1"], eco="crates.io")])
    res = match_components([comp("BL-Demo-X", "0.3.1", "crates.io"), comp("bl-demo-x", "0.3.2", "crates.io")], s, now=NOW)
    assert [r["outcome"] for r in res["results"]] == ["MATCH", "NO_MATCH_IN_SNAPSHOT"]  # crate names fold case


@pytest.mark.tid("T035")
def test_unsupported_ecosystem_and_missing_version_are_not_run():
    s = snap([rec("BLTEST-3", "x", [{"introduced": "0"}])])
    res = match_components([comp("x", "1.0.0", "npm"), comp("x", None)], s, now=NOW)
    assert [r["outcome"] for r in res["results"]] == ["NOT_RUN", "NOT_RUN"]


@pytest.mark.tid("T035")
def test_unparseable_version_is_unknown_not_safe():
    s = snap([rec("BLTEST-4", "example.com/q", [{"introduced": "0"}, {"fixed": "2.0.0"}])])
    res = match_components([comp("example.com/q", "v0.0.0-20240101-abcdef")], s, now=NOW)
    assert res["results"][0]["outcome"] in ("MATCH", "UNKNOWN")
    bad = match_components([comp("example.com/q", "not-a-version")], s, now=NOW)
    assert bad["results"][0]["outcome"] == "UNKNOWN"


@pytest.mark.tid("T035")
def test_withdrawn_records_are_reported_but_never_matched():
    s = snap([rec("BLTEST-5", "example.com/w", [{"introduced": "0"}], withdrawn="2026-11-30T00:00:00Z")])
    res = match_components([comp("example.com/w", "v1.0.0")], s, now=NOW)
    assert res["results"][0]["outcome"] == "NO_MATCH_IN_SNAPSHOT"
    assert res["withdrawn"][0]["id"] == "BLTEST-5"


@pytest.mark.tid("T035")
def test_malformed_records_are_rejected_one_by_one():
    s = snap(
        [
            rec("BLTEST-6", "example.com/ok", [{"introduced": "0"}]),
            {"id": "bad id with spaces", "affected": []},
            {"id": "BLTEST-7", "affected": [{"package": {"ecosystem": "Go"}}]},
            {
                "id": "BLTEST-8",
                "affected": [{"package": {"ecosystem": "Go", "name": "x"}, "ranges": [{"type": "WEIRD", "events": [{}]}]}],
            },
            rec("BLTEST-6", "example.com/dup", [{"introduced": "0"}]),
            "not an object",
        ]
    )
    assert [r["id"] for r in s["records"]] == ["BLTEST-6"]
    assert len(s["rejected"]) == 5
    res = match_components([], s, now=NOW)
    assert any("rejected" in w for w in res["warnings"])


def test_snapshot_must_have_an_advisory_list(tmp_path):
    with pytest.raises(InvalidArgument):
        validate_snapshot({"records": []})
    p = tmp_path / "s.json"
    p.write_text("{not json")
    with pytest.raises(InvalidArgument):
        load_snapshot(p)


@pytest.mark.tid("T036")
def test_stale_and_undated_snapshots_warn():
    old = match_components([], snap([], fetched="2026-01-01T00:00:00Z"), now=NOW)
    assert any("days old" in w for w in old["warnings"])
    undated = match_components([], snap([], fetched=""), now=NOW)
    assert any("age is unknown" in w for w in undated["warnings"])
    fresh = match_components([], snap([], fetched="2026-12-09T00:00:00Z"), now=NOW)
    assert fresh["warnings"] == [] and fresh["snapshot"]["age_days"] == 1
    assert snapshot_age_days("garbage", NOW) is None


def test_snapshot_digest_is_stable_and_content_addressed():
    a = snap([rec("BLTEST-9", "example.com/a", [{"introduced": "0"}])])
    b = snap([rec("BLTEST-9", "example.com/a", [{"introduced": "0"}])])
    c = snap([rec("BLTEST-9", "example.com/a", [{"introduced": "1.0.0"}])])
    assert a["digest"] == b["digest"] != c["digest"]


def test_shipped_demo_snapshot_is_fictional_and_valid():
    from pathlib import Path

    p = Path(__file__).resolve().parents[1] / "examples" / "advisories" / "demo-osv-snapshot.json"
    s = load_snapshot(p)
    assert all(r["id"].startswith("BLDEMO-") for r in s["records"])
    # the demo file carries one deliberately broken record to show per-record rejection
    assert [x["reason"].split(":")[0] for x in s["rejected"]] == ["BLDEMO-2026-0006"]
    assert "fictional" in json.loads(p.read_text())["source"].lower()
