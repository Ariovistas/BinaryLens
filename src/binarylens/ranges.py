"""Checked byte-range reader (plan C002).

Every read is bounds-checked against the immutable buffer before any slicing.
Nothing here casts bytes into native structs: fields are decoded one at a time
with an explicit byte order. A failed check raises ``RangeInvalid`` instead of
returning partial or wrapped values.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import LimitExceeded, RangeInvalid

U64_MAX = (1 << 64) - 1


def checked_add(a: int, b: int) -> int:
    if a < 0 or b < 0:
        raise RangeInvalid(f"negative operand in add ({a}, {b})")
    r = a + b
    if r > U64_MAX:
        raise RangeInvalid("u64 overflow in add")
    return r


def checked_mul(a: int, b: int) -> int:
    if a < 0 or b < 0:
        raise RangeInvalid(f"negative operand in mul ({a}, {b})")
    r = a * b
    if r > U64_MAX:
        raise RangeInvalid("u64 overflow in mul")
    return r


@dataclass(frozen=True)
class Span:
    """A validated file interval: 0 <= offset <= size and 0 <= length <= size - offset."""

    offset: int
    length: int

    @property
    def end(self) -> int:
        return self.offset + self.length

    def to_json(self) -> dict:
        # Decimal strings, as the plan's interchange contract requires.
        return {"offset": str(self.offset), "length": str(self.length)}


class ByteView:
    """Bounded, read-only view over a sample's bytes."""

    __slots__ = ("_data", "size")

    def __init__(self, data: bytes) -> None:
        self._data = bytes(data)
        self.size = len(self._data)

    # -- spans -----------------------------------------------------------
    def span(self, offset: int, length: int) -> Span:
        if offset < 0 or length < 0:
            raise RangeInvalid(f"negative interval ({offset}, {length})")
        if offset > self.size or length > self.size - offset:
            raise RangeInvalid(f"interval [{offset}, +{length}) is outside the {self.size}-byte file")
        return Span(offset, length)

    def contains(self, offset: int, length: int) -> bool:
        return 0 <= offset <= self.size and 0 <= length <= self.size - offset

    def array_span(self, offset: int, count: int, item_size: int, max_count: int) -> Span:
        """Span for ``count`` fixed-size records, refusing counts above ``max_count``.

        The declared count is never used to allocate memory before it is checked
        against both the cap and the bytes actually present.
        """
        if count > max_count:
            raise LimitExceeded(f"declared table count {count} exceeds limit {max_count}")
        return self.span(offset, checked_mul(count, item_size))

    def read_at(self, offset: int, length: int) -> bytes:
        s = self.span(offset, length)
        return self._data[s.offset : s.end]

    # -- integers --------------------------------------------------------
    def _uint(self, offset: int, width: int, little: bool) -> int:
        return int.from_bytes(self.read_at(offset, width), "little" if little else "big")

    def u8(self, offset: int) -> int:
        return self._uint(offset, 1, True)

    def u16(self, offset: int, little: bool = True) -> int:
        return self._uint(offset, 2, little)

    def u32(self, offset: int, little: bool = True) -> int:
        return self._uint(offset, 4, little)

    def u64(self, offset: int, little: bool = True) -> int:
        return self._uint(offset, 8, little)

    def cstring(self, offset: int, max_len: int = 512) -> tuple[str, bool]:
        """Read a NUL-terminated string. Returns (text, terminated).

        Bytes outside printable ASCII are escaped, so the result is always safe to
        display and never interpreted.
        """
        self.span(offset, 0)
        end_limit = min(self.size, offset + max_len)
        raw = self._data[offset:end_limit]
        nul = raw.find(b"\x00")
        terminated = nul != -1
        if terminated:
            raw = raw[:nul]
        return safe_text(raw), terminated

    @property
    def data(self) -> bytes:
        return self._data


def safe_text(raw: bytes) -> str:
    """Render bytes as inert text: printable ASCII kept, everything else escaped."""
    out = []
    for b in raw:
        if 0x20 <= b < 0x7F and b != 0x5C:
            out.append(chr(b))
        elif b == 0x5C:
            out.append("\\\\")
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)
