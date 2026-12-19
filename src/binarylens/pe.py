"""PE32 / PE32+ structure reader (plan C003, C005, C008, C009).

Reads headers, the section table, the import and export directories and the
certificate table using only checked ranges. It never maps, loads or runs the
file, and it never claims that the Windows loader would accept it.
"""

from __future__ import annotations

import datetime as _dt

from .errors import LimitExceeded, RangeInvalid
from .evidence import DECLARED, FACT, HEURISTIC, Collector
from .ranges import ByteView, safe_text

MACHINES = {
    0x014C: "i386",
    0x8664: "x86-64",
    0xAA64: "AArch64",
    0x01C0: "ARM",
    0x01C4: "ARMv7 (Thumb-2)",
}
SUPPORTED_MACHINES = {0x014C, 0x8664, 0xAA64}
SUBSYSTEMS = {1: "native", 2: "windows-gui", 3: "windows-console", 9: "windows-ce-gui", 10: "efi-application"}
DIRECTORY_NAMES = [
    "export",
    "import",
    "resource",
    "exception",
    "certificate",
    "base-relocation",
    "debug",
    "architecture",
    "global-ptr",
    "tls",
    "load-config",
    "bound-import",
    "iat",
    "delay-import",
    "clr-runtime",
    "reserved",
]
DLLCHAR_FLAGS = {
    0x0020: "HIGH_ENTROPY_VA",
    0x0040: "DYNAMIC_BASE",
    0x0080: "FORCE_INTEGRITY",
    0x0100: "NX_COMPAT",
    0x0200: "NO_ISOLATION",
    0x0400: "NO_SEH",
    0x0800: "NO_BIND",
    0x1000: "APPCONTAINER",
    0x2000: "WDM_DRIVER",
    0x4000: "GUARD_CF",
    0x8000: "TERMINAL_SERVER_AWARE",
}
COFF_FLAGS = {0x0002: "EXECUTABLE_IMAGE", 0x0020: "LARGE_ADDRESS_AWARE", 0x0100: "32BIT_MACHINE", 0x2000: "DLL"}

MAX_SECTIONS = 96
MAX_IMPORT_DLLS = 512
MAX_THUNKS = 4096
MAX_EXPORTS = 8192
MAX_CERT_ENTRIES = 16
MAX_DEBUG_ENTRIES = 32
MAX_RICH_ENTRIES = 128
MAX_RESOURCE_ENTRIES = 4096
MAX_RESOURCE_DEPTH = 3
MAX_TLS_CALLBACKS = 64
MAX_VERSION_STRINGS = 64

DEBUG_TYPES = {
    1: "COFF",
    2: "CODEVIEW",
    4: "MISC",
    9: "BORLAND",
    12: "VC_FEATURE",
    13: "POGO",
    14: "ILTCG",
    16: "REPRO",
    20: "EX_DLLCHARACTERISTICS",
}
RESOURCE_TYPES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGETABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
    24: "MANIFEST",
}
VERSION_KEYS = {
    "CompanyName",
    "FileDescription",
    "FileVersion",
    "InternalName",
    "LegalCopyright",
    "OriginalFilename",
    "ProductName",
    "ProductVersion",
    "Comments",
}


def flags(value: int, table: dict[int, str]) -> list[str]:
    return [name for bit, name in sorted(table.items()) if value & bit]


class PEImage:
    """Parsed PE headers plus a checked RVA -> file-offset mapper."""

    def __init__(self, view: ByteView, col: Collector) -> None:
        self.v = view
        self.col = col
        self.sections: list[dict] = []
        self.directories: list[dict] = []
        self.size_of_headers = 0
        self.debug_entries: list[dict] = []
        self._parse_headers()

    # -- headers ------------------------------------------------------------
    def _parse_headers(self) -> None:
        v, col = self.v, self.col
        self.e_lfanew = v.u32(0x3C)
        sig = v.read_at(self.e_lfanew, 4)
        if sig != b"PE\x00\x00":
            raise RangeInvalid("PE signature not found at e_lfanew")
        coff = self.e_lfanew + 4
        self.coff = coff
        self.machine = v.u16(coff)
        self.nsections = v.u16(coff + 2)
        self.timestamp = v.u32(coff + 4)
        self.opt_size = v.u16(coff + 16)
        self.characteristics = v.u16(coff + 18)
        opt = coff + 20
        self.opt = opt
        v.span(opt, self.opt_size)
        magic = v.u16(opt)
        if magic == 0x10B:
            self.kind, self.ptr = "PE32", 4
            self.image_base = v.u32(opt + 28)
            nrva_off, dd_off = 92, 96
        elif magic == 0x20B:
            self.kind, self.ptr = "PE32+", 8
            self.image_base = v.u64(opt + 24)
            nrva_off, dd_off = 108, 112
        else:
            raise RangeInvalid(f"unknown optional header magic 0x{magic:x}")
        if self.opt_size < dd_off:
            raise RangeInvalid("optional header is smaller than its fixed fields")
        self.entry_rva = v.u32(opt + 16)
        self.section_align = v.u32(opt + 32)
        self.file_align = v.u32(opt + 36)
        self.size_of_image = v.u32(opt + 56)
        self.size_of_headers = v.u32(opt + 60)
        self.subsystem = v.u16(opt + 68)
        self.dll_chars = v.u16(opt + 70)
        nrva = v.u32(opt + nrva_off)
        fits = (self.opt_size - dd_off) // 8
        count = min(nrva, 16, fits)
        if nrva > count:
            col.diag("headers", "BL_LIMIT", f"NumberOfRvaAndSizes={nrva}, reading {count} that fit")
        for i in range(count):
            off = opt + dd_off + i * 8
            rva, size = v.u32(off), v.u32(off + 4)
            self.directories.append(
                {"index": i, "name": DIRECTORY_NAMES[i], "address": rva, "size": size, "span": v.span(off, 8)}
            )

        hdr_span = v.span(coff, 20)
        col.observe(
            "header.field",
            {"name": "machine", "raw": self.machine, "text": MACHINES.get(self.machine, "unknown")},
            [v.span(coff, 2)],
            "pe.coff",
            FACT,
            "headers",
        )
        if self.machine not in SUPPORTED_MACHINES:
            col.diag(
                "headers",
                "BL_FORMAT_UNSUPPORTED",
                f"machine 0x{self.machine:04x} is outside the supported profile; fields kept as raw values",
            )
        col.observe("header.field", {"name": "class", "text": self.kind}, [v.span(opt, 2)], "pe.optional", FACT, "headers")
        col.observe(
            "header.field",
            {"name": "characteristics", "raw": self.characteristics, "flags": flags(self.characteristics, COFF_FLAGS)},
            [v.span(coff + 18, 2)],
            "pe.coff",
            DECLARED,
            "headers",
        )
        col.observe(
            "header.field",
            {
                "name": "timestamp",
                "raw": self.timestamp,
                "interpreted": _ts(self.timestamp),
                "note": "build timestamps can be set to any value",
            },
            [v.span(coff + 4, 4)],
            "pe.coff",
            DECLARED,
            "headers",
        )
        col.observe(
            "header.field",
            {"name": "entry_point_rva", "raw": self.entry_rva, "text": f"0x{self.entry_rva:x}"},
            [v.span(opt + 16, 4)],
            "pe.optional",
            DECLARED,
            "headers",
        )
        col.observe(
            "header.field",
            {"name": "image_base", "raw": self.image_base, "text": f"0x{self.image_base:x}"},
            [hdr_span],
            "pe.optional",
            DECLARED,
            "headers",
        )
        col.observe(
            "header.field",
            {"name": "subsystem", "raw": self.subsystem, "text": SUBSYSTEMS.get(self.subsystem, "other")},
            [v.span(opt + 68, 2)],
            "pe.optional",
            DECLARED,
            "headers",
        )
        for d in self.directories:
            if d["address"] or d["size"]:
                col.observe(
                    "pe.directory",
                    {
                        "name": d["name"],
                        "address": d["address"],
                        "size": d["size"],
                        "address_kind": "file-offset" if d["name"] == "certificate" else "rva",
                    },
                    [d["span"]],
                    "pe.optional",
                    DECLARED,
                    "headers",
                )

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & 0x2000)

    # -- sections -----------------------------------------------------------
    def parse_sections(self) -> None:
        v, col = self.v, self.col
        table = self.opt + self.opt_size
        v.array_span(table, self.nsections, 40, MAX_SECTIONS)
        for i in range(self.nsections):
            off = table + i * 40
            raw_name = v.read_at(off, 8).rstrip(b"\x00")
            vsize, va = v.u32(off + 8), v.u32(off + 12)
            raw_size, raw_ptr = v.u32(off + 16), v.u32(off + 20)
            chars = v.u32(off + 36)
            perms = (
                ("r" if chars & 0x40000000 else "-") + ("w" if chars & 0x80000000 else "-") + ("x" if chars & 0x20000000 else "-")
            )
            sec = {
                "index": i,
                "name": safe_text(raw_name),
                "virtual_address": va,
                "virtual_size": vsize,
                "raw_offset": raw_ptr,
                "raw_size": raw_size,
                "characteristics": chars,
                "permissions": perms,
                "file_backed": None,
            }
            spans = [v.span(off, 40)]
            if raw_size and v.contains(raw_ptr, raw_size):
                sec["file_backed"] = {"offset": raw_ptr, "length": raw_size}
                spans.append(v.span(raw_ptr, raw_size))
            elif raw_size:
                col.diag(
                    "sections",
                    "BL_RANGE_INVALID",
                    f"section {i} ({sec['name']}) declares raw bytes outside the file; no byte range shown",
                )
            if perms == "rwx" or ("w" in perms and "x" in perms):
                col.observe(
                    "structure.anomaly",
                    {"what": "writable and executable section", "section": sec["name"]},
                    [spans[0]],
                    "pe.section",
                    DECLARED,
                    "sections",
                )
            self.sections.append(sec)
            col.observe(
                "section",
                {
                    k: sec[k]
                    for k in ("index", "name", "virtual_address", "virtual_size", "raw_offset", "raw_size", "permissions")
                },
                spans,
                "pe.section",
                FACT,
                "sections",
            )
        self._check_overlaps()

    def _check_overlaps(self) -> None:
        backed = sorted((s for s in self.sections if s["file_backed"]), key=lambda s: s["raw_offset"])
        for a, b in zip(backed, backed[1:], strict=False):
            if a["raw_offset"] + a["raw_size"] > b["raw_offset"]:
                self.col.diag("sections", "BL_OVERLAP", f"sections {a['name']} and {b['name']} overlap in the file")

    def rva_to_offset(self, rva: int, length: int) -> int:
        """Map an RVA interval to a file offset, only if exactly one backed range holds it."""
        if rva + length <= self.size_of_headers and self.v.contains(rva, length):
            return rva
        hits = []
        for s in self.sections:
            if not s["file_backed"]:
                continue
            backed = min(s["raw_size"], s["virtual_size"]) if s["virtual_size"] else s["raw_size"]
            if s["virtual_address"] <= rva and rva + length <= s["virtual_address"] + backed:
                hits.append(s["raw_offset"] + (rva - s["virtual_address"]))
        if len(set(hits)) != 1:
            why = "no file-backed section" if not hits else "more than one section"
            raise RangeInvalid(f"RVA 0x{rva:x} (+{length}) maps to {why}")
        self.v.span(hits[0], length)
        return hits[0]

    def rva_cstring(self, rva: int, max_len: int = 256) -> tuple[str, int]:
        off = self.rva_to_offset(rva, 1)
        text, terminated = self.v.cstring(off, max_len)
        if not terminated:
            raise RangeInvalid(f"unterminated string at RVA 0x{rva:x}")
        return text, off

    def directory(self, name: str) -> dict | None:
        for d in self.directories:
            if d["name"] == name and (d["address"] or d["size"]):
                return d
        return None

    # -- imports ------------------------------------------------------------
    def parse_imports(self) -> list[dict]:
        v, col = self.v, self.col
        d = self.directory("import")
        libs: list[dict] = []
        if not d:
            return libs
        desc_off = self.rva_to_offset(d["address"], 20)
        for n in range(MAX_IMPORT_DLLS + 1):
            if n == MAX_IMPORT_DLLS:
                raise LimitExceeded("too many import descriptors")
            off = desc_off + n * 20
            raw = v.read_at(off, 20)
            if raw == b"\x00" * 20:
                break
            oft, name_rva, ft = v.u32(off), v.u32(off + 12), v.u32(off + 16)
            name, name_off = self.rva_cstring(name_rva)
            lib = {"library": name, "symbols": []}
            col.observe(
                "import.library",
                {"library": name},
                [v.span(off, 20), v.span(name_off, len(name) + 1)],
                "pe.import",
                DECLARED,
                "imports",
            )
            thunk_rva = oft or ft
            for i in range(MAX_THUNKS + 1):
                if i == MAX_THUNKS:
                    col.diag("imports", "BL_LIMIT", f"{name}: more than {MAX_THUNKS} imports, list truncated")
                    break
                t_off = self.rva_to_offset(thunk_rva + i * self.ptr, self.ptr)
                val = v.u32(t_off) if self.ptr == 4 else v.u64(t_off)
                if val == 0:
                    break
                ordinal_bit = 1 << (self.ptr * 8 - 1)
                if val & ordinal_bit:
                    sym = {"type": "ordinal", "ordinal": val & 0xFFFF}
                    spans = [v.span(t_off, self.ptr)]
                else:
                    hint_off = self.rva_to_offset(val & 0x7FFFFFFF, 2)
                    sym_name, s_off = self.rva_cstring((val & 0x7FFFFFFF) + 2)
                    sym = {"type": "name", "name": sym_name, "hint": v.u16(hint_off)}
                    spans = [v.span(t_off, self.ptr), v.span(s_off, len(sym_name) + 1)]
                lib["symbols"].append(sym)
                col.observe("import.symbol", {"library": name, **sym}, spans, "pe.import", DECLARED, "imports")
            libs.append(lib)
        return libs

    # -- exports ------------------------------------------------------------
    def parse_exports(self) -> list[dict]:
        v, col = self.v, self.col
        d = self.directory("export")
        out: list[dict] = []
        if not d:
            return out
        base = self.rva_to_offset(d["address"], 40)
        n_funcs, n_names = v.u32(base + 20), v.u32(base + 24)
        funcs_rva, names_rva, ords_rva = v.u32(base + 28), v.u32(base + 32), v.u32(base + 36)
        if n_names > MAX_EXPORTS or n_funcs > MAX_EXPORTS:
            raise LimitExceeded("export table too large for this profile")
        if n_names:
            names_off = self.rva_to_offset(names_rva, n_names * 4)
            ords_off = self.rva_to_offset(ords_rva, n_names * 2)
            funcs_off = self.rva_to_offset(funcs_rva, n_funcs * 4) if n_funcs else None
            for i in range(n_names):
                name, s_off = self.rva_cstring(v.u32(names_off + i * 4))
                idx = v.u16(ords_off + i * 2)
                entry = {"name": name, "ordinal_index": idx, "type": "name"}
                if funcs_off is not None and idx < n_funcs:
                    frva = v.u32(funcs_off + idx * 4)
                    if d["address"] <= frva < d["address"] + d["size"]:
                        entry["type"] = "forwarded"
                    entry["rva"] = frva
                out.append(entry)
                col.observe(
                    "export.symbol",
                    entry,
                    [v.span(names_off + i * 4, 4), v.span(s_off, len(name) + 1)],
                    "pe.export",
                    DECLARED,
                    "imports",
                )
        return out

    # -- certificate table (structure only, never trust) ------------------------
    def parse_certificate(self) -> dict:
        v, col = self.v, self.col
        d = self.directory("certificate")
        if not d:
            col.observe("certificate", {"present": False, "trust": "NOT_EVALUATED"}, [], "pe.certificate", FACT, "certificate")
            return {"present": False}
        off, size = d["address"], d["size"]  # this directory holds a FILE OFFSET, not an RVA
        if not v.contains(off, size):
            col.diag("certificate", "BL_RANGE_INVALID", "certificate table points outside the file")
            return {"present": True, "readable": False}
        entries, pos = [], off
        while pos < off + size and len(entries) < MAX_CERT_ENTRIES:
            if pos + 8 > off + size:
                col.diag("certificate", "BL_RANGE_INVALID", "truncated certificate entry header")
                break
            length, rev, ctype = v.u32(pos), v.u16(pos + 4), v.u16(pos + 6)
            if length < 8 or pos + length > off + size:
                col.diag("certificate", "BL_RANGE_INVALID", f"invalid certificate entry length {length}")
                break
            entries.append(
                {
                    "length": length,
                    "revision": f"0x{rev:04x}",
                    "type": {1: "X509", 2: "PKCS_SIGNED_DATA", 4: "TS_STACK_SIGNED"}.get(ctype, f"0x{ctype:x}"),
                }
            )
            pos += (length + 7) & ~7
        info = {
            "present": True,
            "readable": True,
            "entries": entries,
            "trust": "NOT_EVALUATED",
            "note": "a certificate table being present does not prove who signed the file or that it is trusted",
        }
        col.observe("certificate", info, [v.span(off, size)], "pe.certificate", FACT, "certificate")
        return info

    # -- mitigation indicators ------------------------------------------------
    def mitigations(self) -> list[dict]:
        v, col = self.v, self.col
        span = v.span(self.opt + 70, 2)
        rows = []
        has_reloc = self.directory("base-relocation") is not None
        for flag, label in [
            (0x0040, "ASLR (DYNAMIC_BASE)"),
            (0x0020, "High-entropy ASLR"),
            (0x0100, "DEP (NX_COMPAT)"),
            (0x4000, "Control Flow Guard"),
            (0x0400, "NO_SEH"),
        ]:
            declared = bool(self.dll_chars & flag)
            row = {"name": label, "declared": declared, "state": "DECLARED" if declared else "NOT_DECLARED"}
            if flag == 0x0020 and self.kind == "PE32":
                row["state"] = "NOT_APPLICABLE"
            rows.append(row)
        cet = next((e for e in self.debug_entries if "cet_compat" in e), None)
        rows.append(
            {
                "name": "CET shadow stack compatible",
                "declared": bool(cet and cet["cet_compat"]),
                "state": "DECLARED" if cet and cet["cet_compat"] else "NOT_DECLARED",
            }
        )
        rows.append({"name": "Base relocations present", "declared": has_reloc, "state": "PRESENT" if has_reloc else "ABSENT"})
        if self.directory("clr-runtime"):
            col.diag("metadata", "BL_FORMAT_UNSUPPORTED", "managed (.NET) metadata found; only ordinary PE structures are read")
        for r in rows:
            col.observe("mitigation", r, [span], "pe.dllcharacteristics", DECLARED, "metadata")
        return rows

    # -- PE checksum (declared vs computed) -------------------------------------
    def checksum(self) -> dict:
        """Recompute the optional-header CheckSum. A mismatch is common and is not a verdict."""
        v = self.v
        field = self.opt + 64
        declared = v.u32(field)
        data = v.data
        total = 0
        n = len(data)
        padded = data + (b"\x00" if n % 2 else b"")
        for i in range(0, len(padded), 2):
            if field <= i < field + 4:
                continue
            total += padded[i] | (padded[i + 1] << 8)
            total = (total & 0xFFFF) + (total >> 16)
        total = (total & 0xFFFF) + (total >> 16)
        computed = (total + n) & 0xFFFFFFFF
        info = {
            "declared": f"0x{declared:08x}",
            "computed": f"0x{computed:08x}",
            "state": "NOT_SET" if declared == 0 else ("MATCH" if declared == computed else "MISMATCH"),
            "note": "many linkers leave the checksum unset; it only matters for drivers and boot files",
        }
        self.col.observe("pe.checksum", info, [v.span(field, 4)], "pe.optional", FACT, "metadata")
        return info

    # -- Rich header (undocumented linker metadata between DOS stub and PE header) --
    def parse_rich(self) -> dict | None:
        v, col = self.v, self.col
        end = min(self.e_lfanew, v.size)
        region = v.read_at(0, end)
        pos = region.find(b"Rich", 0x40)
        if pos < 0 or pos + 8 > end:
            col.observe("pe.rich", {"present": False}, [], "pe.rich", FACT, "metadata")
            return None
        key = v.u32(pos + 4)
        start = None
        for off in range(pos - 4, 0x3F, -4):
            if v.u32(off) ^ key == 0x536E6144:  # "DanS"
                start = off
                break
        if start is None:
            col.diag("metadata", "BL_RANGE_INVALID", "Rich trailer found without a matching DanS start marker")
            return None
        entries = []
        for off in range(start + 16, pos, 8):
            if len(entries) >= MAX_RICH_ENTRIES:
                col.diag("metadata", "BL_LIMIT", f"more than {MAX_RICH_ENTRIES} Rich entries; list truncated")
                break
            comp = v.u32(off) ^ key
            count = v.u32(off + 4) ^ key
            entries.append({"product_id": comp >> 16, "build": comp & 0xFFFF, "count": count})
        csum = start
        for i in range(start):
            if 0x3C <= i < 0x40:
                continue
            b = region[i]
            csum = (csum + (((b << (i % 32)) | (b >> (32 - (i % 32)))) & 0xFFFFFFFF)) & 0xFFFFFFFF
        for e in entries:
            comp = (e["product_id"] << 16) | e["build"]
            r = e["count"] % 32
            csum = (csum + (((comp << r) | (comp >> (32 - r))) & 0xFFFFFFFF if r else comp)) & 0xFFFFFFFF
        info = {
            "present": True,
            "key": f"0x{key:08x}",
            "entries": entries,
            "checksum_consistent": csum == key,
            "note": "linker toolchain records; product IDs are shown raw and are not identity proof",
        }
        col.observe("pe.rich", info, [v.span(start, pos + 8 - start)], "pe.rich", DECLARED, "metadata")
        return info

    # -- debug directory ---------------------------------------------------------
    def parse_debug(self) -> list[dict]:
        v, col = self.v, self.col
        d = self.directory("debug")
        out: list[dict] = []
        if not d:
            return out
        count = d["size"] // 28
        if count > MAX_DEBUG_ENTRIES:
            col.diag("metadata", "BL_LIMIT", f"{count} debug entries declared; reading {MAX_DEBUG_ENTRIES}")
            count = MAX_DEBUG_ENTRIES
        base = self.rva_to_offset(d["address"], count * 28)
        for i in range(count):
            off = base + i * 28
            dtype, size, raw_ptr = v.u32(off + 12), v.u32(off + 16), v.u32(off + 24)
            entry: dict = {"type": DEBUG_TYPES.get(dtype, f"0x{dtype:x}"), "size": size}
            spans = [v.span(off, 28)]
            if size and v.contains(raw_ptr, size):
                spans.append(v.span(raw_ptr, size))
                if dtype == 2 and size >= 24 and v.read_at(raw_ptr, 4) == b"RSDS":
                    g = v.read_at(raw_ptr + 4, 16)
                    guid = (
                        f"{int.from_bytes(g[0:4], 'little'):08X}-{int.from_bytes(g[4:6], 'little'):04X}-"
                        f"{int.from_bytes(g[6:8], 'little'):04X}-{g[8:10].hex().upper()}-{g[10:16].hex().upper()}"
                    )
                    path, _ = v.cstring(raw_ptr + 24, min(size - 24, 260))
                    base_name = path.replace("\\\\", "/").replace("\\", "/").rsplit("/", 1)[-1]
                    entry.update(
                        {
                            "format": "RSDS",
                            "guid": guid,
                            "age": v.u32(raw_ptr + 20),
                            "pdb_name": base_name,
                            "pdb_path_redacted": base_name != path,
                        }
                    )
                elif dtype == 20 and size >= 4:
                    flagsv = v.u32(raw_ptr)
                    entry.update({"flags": f"0x{flagsv:x}", "cet_compat": bool(flagsv & 0x1)})
            elif size:
                col.diag("metadata", "BL_RANGE_INVALID", f"debug entry {i} points outside the file")
            if dtype == 16:
                entry["note"] = "linker declared a reproducible (deterministic) build"
            out.append(entry)
            col.observe("pe.debug", entry, spans, "pe.debug", DECLARED, "metadata")
        self.debug_entries = out
        return out

    # -- TLS callbacks -------------------------------------------------------------
    def parse_tls(self) -> dict | None:
        v, col = self.v, self.col
        d = self.directory("tls")
        if not d:
            return None
        size = 40 if self.ptr == 8 else 24
        off = self.rva_to_offset(d["address"], size)
        rd = (lambda o: v.u64(o)) if self.ptr == 8 else (lambda o: v.u32(o))
        cb_va = rd(off + 3 * self.ptr)
        callbacks: list[str] = []
        spans = [v.span(off, size)]
        if cb_va:
            if cb_va < self.image_base:
                col.diag("metadata", "BL_RANGE_INVALID", "TLS callback array address is below the image base")
            else:
                arr = self.rva_to_offset(cb_va - self.image_base, self.ptr)
                for i in range(MAX_TLS_CALLBACKS + 1):
                    if i == MAX_TLS_CALLBACKS:
                        col.diag("metadata", "BL_LIMIT", "more than 64 TLS callbacks; list truncated")
                        break
                    if not v.contains(arr + i * self.ptr, self.ptr):
                        col.diag("metadata", "BL_RANGE_INVALID", "TLS callback array runs past end of file")
                        break
                    val = rd(arr + i * self.ptr)
                    if val == 0:
                        break
                    callbacks.append(f"0x{val - self.image_base:x}" if val >= self.image_base else f"va 0x{val:x}")
                spans.append(
                    v.span(arr, (len(callbacks) + 1) * self.ptr if v.contains(arr, (len(callbacks) + 1) * self.ptr) else 0)
                )
        info = {
            "callbacks": callbacks,
            "count": len(callbacks),
            "note": "TLS callbacks are code the loader would run before the entry point; listed, never run",
        }
        col.observe("pe.tls", info, spans, "pe.tls", DECLARED, "metadata")
        return info

    # -- overlay and entry point ------------------------------------------------
    def layout_checks(self) -> dict:
        v, col = self.v, self.col
        end = self.size_of_headers
        for s in self.sections:
            if s["file_backed"]:
                end = max(end, s["raw_offset"] + s["raw_size"])
        cert = self.directory("certificate")
        overlay_end = v.size
        if cert and v.contains(cert["address"], cert["size"]) and cert["address"] >= end:
            overlay_end = cert["address"]
        info: dict = {"end_of_image_data": end}
        if overlay_end > end:
            from .content import shannon

            info["overlay"] = {"offset": end, "length": overlay_end - end, "entropy": shannon(v.read_at(end, overlay_end - end))}
            col.observe(
                "pe.overlay",
                {
                    **info["overlay"],
                    "note": "bytes after the last section that the loader "
                    "does not map; installers and signed files often carry data here",
                },
                [v.span(end, overlay_end - end)],
                "pe.layout",
                FACT,
                "sections",
            )
        hit = None
        for s in self.sections:
            vs = max(s["virtual_size"], s["raw_size"])
            if s["virtual_address"] <= self.entry_rva < s["virtual_address"] + vs:
                hit = s
                break
        if self.entry_rva == 0:
            info["entry_section"] = None
        elif hit is None:
            info["entry_section"] = None
            col.observe(
                "structure.anomaly",
                {"what": "entry point is outside every section", "entry_rva": f"0x{self.entry_rva:x}"},
                [v.span(self.opt + 16, 4)],
                "pe.layout",
                DECLARED,
                "sections",
            )
        else:
            info["entry_section"] = hit["name"]
            if "x" not in hit["permissions"]:
                col.observe(
                    "structure.anomaly",
                    {"what": "entry point is in a non-executable section", "section": hit["name"]},
                    [v.span(self.opt + 16, 4)],
                    "pe.layout",
                    DECLARED,
                    "sections",
                )
        for s in self.sections:
            if "x" in s["permissions"] and s["raw_size"] == 0 and s["virtual_size"] > 0:
                col.observe(
                    "structure.anomaly",
                    {
                        "what": "executable section with no bytes in the file",
                        "section": s["name"],
                        "note": "common in packed or self-extracting files",
                    },
                    [],
                    "pe.layout",
                    HEURISTIC,
                    "sections",
                )
        return info

    # -- resources and version information ------------------------------------------
    def parse_resources(self) -> dict:
        v, col = self.v, self.col
        d = self.directory("resource")
        if not d:
            return {"present": False}
        base_rva = d["address"]
        base = self.rva_to_offset(base_rva, 16)
        seen: set[int] = set()
        leaves: list[dict] = []
        budget = [MAX_RESOURCE_ENTRIES]

        def walk(dir_off: int, depth: int, path: list) -> None:
            if dir_off in seen:
                col.diag("resources", "BL_RANGE_INVALID", "resource directory loop detected; branch skipped")
                return
            if depth > MAX_RESOURCE_DEPTH:
                col.diag("resources", "BL_LIMIT", "resource tree deeper than 3 levels; branch skipped")
                return
            seen.add(dir_off)
            n_named, n_id = v.u16(dir_off + 12), v.u16(dir_off + 14)
            n = n_named + n_id
            v.array_span(dir_off + 16, n, 8, MAX_RESOURCE_ENTRIES)
            for i in range(n):
                budget[0] -= 1
                if budget[0] < 0:
                    raise LimitExceeded("resource tree has too many entries")
                e = dir_off + 16 + i * 8
                name_field, off_field = v.u32(e), v.u32(e + 4)
                if name_field & 0x80000000:
                    so = base + (name_field & 0x7FFFFFFF)
                    ln = v.u16(so)
                    key = v.read_at(so + 2, min(ln, 64) * 2).decode("utf-16-le", "replace")
                    key = "".join(c if c.isprintable() else "?" for c in key)
                else:
                    key = name_field
                child = base + (off_field & 0x7FFFFFFF)
                if off_field & 0x80000000:
                    walk(child, depth + 1, path + [key])
                else:
                    rva, size = v.u32(child), v.u32(child + 4)
                    leaves.append({"path": path + [key], "rva": rva, "size": size, "entry": child})

        walk(base, 1, [])
        by_type: dict[str, int] = {}
        info: dict = {"present": True, "resources": len(leaves)}
        for leaf in leaves:
            t = leaf["path"][0] if leaf["path"] else "?"
            tname = RESOURCE_TYPES.get(t, str(t)) if isinstance(t, int) else str(t)
            by_type[tname] = by_type.get(tname, 0) + 1
            try:
                off = self.rva_to_offset(leaf["rva"], leaf["size"]) if leaf["size"] else None
            except RangeInvalid as e:
                col.diag("resources", "BL_RANGE_INVALID", f"{tname} resource data: {e.message}")
                continue
            spans = [v.span(leaf["entry"], 16)] + ([v.span(off, leaf["size"])] if off is not None else [])
            col.observe(
                "pe.resource",
                {
                    "type": tname,
                    "name": str(leaf["path"][1]) if len(leaf["path"]) > 1 else "",
                    "language": leaf["path"][2] if len(leaf["path"]) > 2 else None,
                    "size": leaf["size"],
                },
                spans,
                "pe.resource",
                FACT,
                "resources",
            )
            if off is None:
                continue
            if tname == "VERSION" and "version" not in info:
                info["version"] = self._version_info(off, leaf["size"])
            elif tname == "MANIFEST" and "manifest" not in info:
                info["manifest"] = self._manifest(off, leaf["size"])
        info["by_type"] = dict(sorted(by_type.items()))
        return info

    def _version_info(self, off: int, size: int) -> dict:
        v, col = self.v, self.col
        out: dict = {}
        raw = v.read_at(off, size)
        # Fixed part: find the VS_FIXEDFILEINFO signature inside the block.
        sig = raw.find(b"\xbd\x04\xef\xfe")
        if sig >= 0 and sig + 52 <= len(raw):
            ms, ls = int.from_bytes(raw[sig + 8 : sig + 12], "little"), int.from_bytes(raw[sig + 12 : sig + 16], "little")
            pms, pls = int.from_bytes(raw[sig + 16 : sig + 20], "little"), int.from_bytes(raw[sig + 20 : sig + 24], "little")
            out["file_version"] = f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
            out["product_version"] = f"{pms >> 16}.{pms & 0xFFFF}.{pls >> 16}.{pls & 0xFFFF}"
        strings: dict[str, str] = {}
        for key in sorted(VERSION_KEYS):
            needle = key.encode("utf-16-le") + b"\x00\x00"
            i = raw.find(needle)
            if i < 0:
                continue
            j = i + len(needle)
            j += (-(off + j)) % 4  # values are DWORD-aligned
            end = j
            while end + 1 < len(raw) and raw[end : end + 2] != b"\x00\x00" and end - j < 512:
                end += 2
            text = raw[j:end].decode("utf-16-le", "replace")
            strings[key] = "".join(c if c.isprintable() else "?" for c in text)[:200]
            if len(strings) >= MAX_VERSION_STRINGS:
                break
        out["strings"] = strings
        col.observe(
            "pe.version_info",
            {**out, "note": "self-declared by the file; not proof of who made it"},
            [v.span(off, size)],
            "pe.resource",
            DECLARED,
            "resources",
        )
        return out

    def _manifest(self, off: int, size: int) -> dict:
        import re

        v, col = self.v, self.col
        raw = v.read_at(off, min(size, 64 * 1024))
        out: dict = {"bytes": size}
        m = re.search(rb'requestedExecutionLevel[^>]*?level\s*=\s*["\']([A-Za-z]{1,32})["\']', raw)
        out["requested_execution_level"] = m.group(1).decode() if m else None
        m = re.search(rb'uiAccess\s*=\s*["\'](true|false)["\']', raw, re.I)
        out["ui_access"] = m.group(1).decode().lower() if m else None
        m = re.search(rb"<dpiAware[^>]*>\s*([A-Za-z/ ,]{1,40})\s*<", raw)
        out["dpi_aware"] = safe_text(m.group(1)) if m else None
        col.observe("pe.manifest", out, [v.span(off, size)], "pe.resource", DECLARED, "resources")
        return out


def _ts(raw: int) -> str:
    if raw == 0:
        return "not set"
    try:
        return _dt.datetime.fromtimestamp(raw, _dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return "out of range"
