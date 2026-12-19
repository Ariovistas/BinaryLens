"""Format recognition by validated magic and minimum header structure (plan C002).

File extensions are never consulted.
"""

from __future__ import annotations

from .ranges import ByteView

PE, ELF, UNSUPPORTED, TRUNCATED, MALFORMED = "PE", "ELF", "UNSUPPORTED", "TRUNCATED", "MALFORMED"


def detect(view: ByteView) -> tuple[str, str]:
    """Return (format, reason)."""
    if view.size >= 4 and view.read_at(0, 4) == b"\x7fELF":
        if view.size < 52:
            return TRUNCATED, "ELF magic present but the file is shorter than an ELF32 header"
        cls = view.u8(4)
        if cls == 2 and view.size < 64:
            return TRUNCATED, "ELF64 header is incomplete"
        if cls not in (1, 2) or view.u8(5) not in (1, 2):
            return MALFORMED, "ELF identification bytes are invalid"
        return ELF, "ELF magic and identification bytes"
    if view.size >= 2 and view.read_at(0, 2) == b"MZ":
        if view.size < 0x40:
            return TRUNCATED, "MZ header is incomplete"
        lfanew = view.u32(0x3C)
        if not view.contains(lfanew, 4):
            return TRUNCATED, "e_lfanew points past the end of the file"
        if view.read_at(lfanew, 4) != b"PE\x00\x00":
            return UNSUPPORTED, "MZ header without a PE signature (DOS-only or other format)"
        if not view.contains(lfanew + 4, 22):
            return TRUNCATED, "COFF or optional header is incomplete"
        return PE, "MZ header and PE signature at e_lfanew"
    return UNSUPPORTED, "no PE or ELF signature (only the hash and size are kept)"
