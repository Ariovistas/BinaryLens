"""Strings and entropy over checked spans (plan C006, C007)."""

from __future__ import annotations

import math
import re

from .ranges import ByteView, safe_text

MIN_LEN = 4
PREVIEW = 256
MAX_PER_ENCODING = 50_000

_ASCII = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_LEN)
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_LEN)


def extract_strings(view: ByteView) -> dict:
    """Printable ASCII and UTF-16LE strings with exact offsets.

    The UTF-16LE scan runs at every byte position, so both alignments are found.
    Text is kept inert: it is escaped, capped at 256 characters, and never
    interpreted or rendered as markup.
    """
    data = view.data
    out: list[dict] = []
    truncated = {"ascii": False, "utf16le": False}
    for enc, rx, width in (("ascii", _ASCII, 1), ("utf16le", _UTF16, 2)):
        n = 0
        for m in rx.finditer(data):
            if n >= MAX_PER_ENCODING:
                truncated[enc] = True
                break
            raw = m.group(0) if width == 1 else m.group(0)[::2]
            out.append(
                {
                    "offset": str(m.start()),
                    "length": str(m.end() - m.start()),
                    "encoding": enc,
                    "chars": len(raw),
                    "text": safe_text(raw[:PREVIEW]),
                    "truncated": len(raw) > PREVIEW,
                }
            )
            n += 1
    out.sort(key=lambda s: (int(s["offset"]), s["encoding"]))
    return {"min_length": MIN_LEN, "count": len(out), "capped": truncated, "items": out}


def shannon(data: bytes) -> float | None:
    """Shannon entropy in bits per byte (0..8). Empty input gives None."""
    if not data:
        return None
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    h = -sum((c / n) * math.log2(c / n) for c in counts if c)
    return round(h + 0.0, 6)


def entropy_profile(view: ByteView, sections: list[dict]) -> dict:
    """Whole-file, per-section and windowed entropy.

    These are descriptive statistics. High entropy is common in compressed or
    encrypted data and is not a verdict about the file.
    """
    size = view.size
    window = 4096
    if size > 4 * 1024 * 1024:
        window = -(-size // 1024)  # ceil so we never exceed 1,024 points
    points = []
    for off in range(0, size, window):
        chunk = view.read_at(off, min(window, size - off))
        points.append({"offset": off, "length": len(chunk), "entropy": shannon(chunk)})
    per_section = []
    for s in sections:
        fb = s.get("file_backed")
        if isinstance(fb, dict):
            off, length = fb["offset"], fb["length"]
        elif fb is True:
            off, length = s["offset"], s["size"]
        else:
            per_section.append({"name": s["name"], "entropy": None, "reason": "no file-backed bytes"})
            continue
        per_section.append({"name": s["name"], "offset": off, "length": length, "entropy": shannon(view.read_at(off, length))})
    return {
        "file": shannon(view.data),
        "window_bytes": window,
        "windows": points,
        "sections": per_section,
        "note": "descriptive only; high entropy is not a packed or malicious verdict",
    }
