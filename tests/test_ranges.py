import pytest

from binarylens.errors import LimitExceeded, RangeInvalid
from binarylens.ranges import U64_MAX, ByteView, checked_add, checked_mul, safe_text


@pytest.mark.tid("T006")
def test_span_accepts_exact_end_and_rejects_past_end():
    v = ByteView(b"0123456789")
    assert v.span(10, 0).length == 0
    assert v.span(0, 10).end == 10
    for off, length in [(11, 0), (0, 11), (5, 6), (-1, 2), (2, -1)]:
        with pytest.raises(RangeInvalid):
            v.span(off, length)


@pytest.mark.tid("T006")
def test_huge_offsets_never_wrap():
    v = ByteView(b"abc")
    with pytest.raises(RangeInvalid):
        v.span(U64_MAX, 1)
    with pytest.raises(RangeInvalid):
        checked_add(U64_MAX, 1)
    with pytest.raises(RangeInvalid):
        checked_mul(1 << 40, 1 << 40)


@pytest.mark.tid("T012")
def test_array_span_checks_declared_count_before_use():
    v = ByteView(bytes(100))
    assert v.array_span(0, 10, 10, 50).length == 100
    with pytest.raises(LimitExceeded):
        v.array_span(0, 51, 1, 50)
    with pytest.raises(RangeInvalid):
        v.array_span(0, 11, 10, 50)


@pytest.mark.tid("T010")
def test_endian_reads():
    v = ByteView(bytes([1, 2, 3, 4, 5, 6, 7, 8]))
    assert v.u16(0) == 0x0201 and v.u16(0, little=False) == 0x0102
    assert v.u32(0, little=False) == 0x01020304
    assert v.u64(0) == 0x0807060504030201
    with pytest.raises(RangeInvalid):
        v.u32(6)


@pytest.mark.tid("T018")
def test_strings_are_rendered_inert():
    assert safe_text(b"ok<script>\x00\x1b[31m\\") == "ok<script>\\x00\\x1b[31m\\\\"
    text, terminated = ByteView(b"abc\x00def").cstring(0)
    assert (text, terminated) == ("abc", True)
    assert ByteView(b"abc").cstring(0) == ("abc", False)
