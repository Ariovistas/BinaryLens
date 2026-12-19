import pytest

from binarylens.content import extract_strings, shannon
from binarylens.errors import InvalidArgument
from binarylens.ranges import ByteView
from binarylens.rules import run_rules, validate_rules


@pytest.mark.tid("T019")
def test_entropy_reference_values():
    assert shannon(b"\x00" * 1000) == 0
    assert shannon(bytes(range(256))) == 8.0
    assert shannon(b"") is None


@pytest.mark.tid("T016")
def test_strings_have_exact_offsets_for_both_encodings_and_alignments():
    data = b"\x01\x02ABCD\x00" + b"\x09" + "wide".encode("utf-16-le") + b"\x00\x00" + "odd!".encode("utf-16-le")
    items = extract_strings(ByteView(data))["items"]
    got = {(i["encoding"], i["text"], int(i["offset"])) for i in items}
    assert ("ascii", "ABCD", 2) in got
    assert ("utf16le", "wide", 8) in got
    assert ("utf16le", "odd!", 18) in got


@pytest.mark.tid("T028", "T029")
def test_rules_report_offsets_and_reject_bad_input():
    bundle = validate_rules(
        {
            "rules": [
                {"id": "both", "condition": "all", "patterns": [{"ascii": "alpha"}, {"hex": "beef"}]},
                {"id": "any_one", "patterns": [{"ascii": "zzz"}, {"ascii": "alpha"}]},
            ]
        }
    )
    m = run_rules(b"..alpha..\xbe\xef", bundle)["matches"]
    assert [x["rule"] for x in m] == ["both", "any_one"]
    assert m[0]["patterns"]["p0"]["offsets"] == [2]
    assert run_rules(b"alpha", bundle)["matches"][0]["rule"] == "any_one"  # 'all' needs both
    for bad in [
        {"rules": [{"id": "x y", "patterns": [{"ascii": "a"}]}]},
        {"rules": [{"id": "x", "patterns": []}]},
        {"rules": [{"id": "x", "patterns": [{"ascii": "a"}], "condition": "majority"}]},
    ]:
        with pytest.raises(InvalidArgument):
            validate_rules(bad)
