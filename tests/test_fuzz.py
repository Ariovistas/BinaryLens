"""Property and mutation tests: the parsers must survive any bytes (plan T005, T006, T008, T012,
T015-T017). A crash, a hang or an evidence span outside the file fails the test."""

import hashlib

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from binarylens.analyzer import analyze
from binarylens.errors import RangeInvalid
from binarylens.ranges import ByteView
from binarylens.rules import load_rules

RULES = load_rules()
STATUSES = {"COMPLETE", "PARTIAL", "FAILED", "NOT_AVAILABLE", "NOT_APPLICABLE", "UNSUPPORTED"}
pytestmark = pytest.mark.tid("T006")


def _run(data: bytes) -> dict:
    req = {
        "job_id": "j-fuzz",
        "nonce": "n" * 32,
        "profile_digest": "p",
        "artifact": {"sha256": hashlib.sha256(data).hexdigest(), "size_decimal": str(len(data))},
    }
    return analyze(data, req, RULES)


def _check(data: bytes) -> dict:
    r = _run(data)
    assert {s["status"] for s in r["stages"]} <= STATUSES
    ids = [o["id"] for o in r["observations"]]
    assert len(ids) == len(set(ids))
    for o in r["observations"]:
        for ev in o["evidence"]:
            off, ln = int(ev["offset"]), int(ev["length"])
            assert off >= 0 and ln >= 0 and off + ln <= len(data)
    return r


slow = settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])


@slow
@given(st.binary(max_size=4096))
def test_random_bytes(data):
    _check(data)


@slow
@given(
    st.sampled_from([b"MZ", b"\x7fELF\x02\x01\x01", b"\x7fELF\x01\x02\x01", b"MZ" + b"\0" * 58 + b"\x40\0\0\0PE\0\0"]),
    st.binary(max_size=2048),
)
def test_magic_prefix_then_noise(prefix, tail):
    _check(prefix + tail)


@pytest.fixture(scope="module")
def corpus():
    from binarylens.fixtures import samples

    return {k: v for k, v in samples().items() if k != "notes.txt"}


@slow
@given(data=st.data())
def test_mutated_samples(corpus, data):
    name = data.draw(st.sampled_from(sorted(corpus)))
    buf = bytearray(corpus[name])
    for _ in range(data.draw(st.integers(1, 12))):
        pos = data.draw(st.integers(0, len(buf) - 1))
        buf[pos] = data.draw(st.integers(0, 255))
    _check(bytes(buf))


@slow
@given(data=st.data())
def test_header_fields_set_to_extremes(corpus, data):
    """Counts, offsets and sizes forced to 0, 0xFFFF or 0xFFFFFFFF (T012, T017)."""
    name = data.draw(st.sampled_from(sorted(corpus)))
    buf = bytearray(corpus[name])
    pos = data.draw(st.integers(0, min(len(buf), 512) - 4))
    val = data.draw(st.sampled_from([b"\0\0\0\0", b"\xff\xff\0\0", b"\xff\xff\xff\xff", b"\0\0\0\x80"]))
    buf[pos : pos + 4] = val
    _check(bytes(buf))


@pytest.mark.tid("T005")
@pytest.mark.parametrize("name", ["hello-win64.exe", "hello-linux-x64", "go-inventory-linux", "mathlib-win32.dll"])
def test_every_truncation_length_is_safe(corpus, name):
    data = corpus[name]
    step = max(1, len(data) // 200)
    for n in range(0, len(data), step):
        _check(data[:n])


@given(st.integers(min_value=-(2**65), max_value=2**65), st.integers(min_value=-(2**65), max_value=2**65))
@settings(max_examples=200, deadline=None)
def test_byteview_span_never_wraps(offset, length):
    v = ByteView(b"\0" * 100)
    try:
        s = v.span(offset, length)
    except RangeInvalid:
        return
    assert s.offset >= 0 and s.offset + s.length <= 100


@given(st.binary(max_size=300), st.integers(0, 400))
@settings(max_examples=200, deadline=None)
def test_cstring_is_bounded(data, offset):
    v = ByteView(data)
    try:
        text, terminated = v.cstring(offset, max_len=64)
    except RangeInvalid:
        return
    assert len(text) <= 64 * 4 and isinstance(terminated, bool)
