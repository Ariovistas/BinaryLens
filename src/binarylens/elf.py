"""ELF32 / ELF64 structure reader, both byte orders (plan C004, C005, C008).

Program headers describe what is mapped; section headers describe linking
records and may be absent in stripped files. Both are read through checked
ranges, and an address is translated to a file offset only when exactly one
file-backed PT_LOAD segment holds it.
"""

from __future__ import annotations

from .errors import LimitExceeded, RangeInvalid
from .evidence import DECLARED, FACT, HEURISTIC, UNKNOWN, Collector
from .ranges import ByteView, Span, safe_text

MACHINES = {
    3: "i386",
    62: "x86-64",
    183: "AArch64",
    40: "ARM",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    243: "RISC-V",
    2: "SPARC",
    22: "S390",
}
SUPPORTED_MACHINES = {3, 62, 183}
TYPES = {0: "NONE", 1: "REL (relocatable)", 2: "EXEC (executable)", 3: "DYN (shared object / PIE)", 4: "CORE"}
PT = {
    0: "NULL",
    1: "LOAD",
    2: "DYNAMIC",
    3: "INTERP",
    4: "NOTE",
    5: "SHLIB",
    6: "PHDR",
    7: "TLS",
    0x6474E550: "GNU_EH_FRAME",
    0x6474E551: "GNU_STACK",
    0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY",
}
SHT = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFE: "VERNEED",
    0x6FFFFFFF: "VERSYM",
}
DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME, DT_RPATH, DT_BIND_NOW, DT_RUNPATH, DT_FLAGS = 1, 5, 10, 14, 15, 24, 29, 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000

MAX_NOTES = 64
MAX_VERNEED = 256
NT_GNU_ABI_TAG, NT_GNU_BUILD_ID, NT_GNU_PROPERTY = 1, 3, 5
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
ABI_OS = {0: "Linux", 1: "GNU Hurd", 2: "Solaris", 3: "FreeBSD"}

MAX_PHDRS = 256
MAX_SHDRS = 1024
MAX_DYN = 4096
MAX_SYMS = 20000
SHOW_SYMS = 2000


def _perm(flags: int) -> str:
    return ("r" if flags & 4 else "-") + ("w" if flags & 2 else "-") + ("x" if flags & 1 else "-")


class ELFImage:
    def __init__(self, view: ByteView, col: Collector) -> None:
        self.v, self.col = view, col
        self.segments: list[dict] = []
        self.sections: list[dict] = []
        self.dynamic: list[tuple[int, int]] = []
        self.needed: list[str] = []
        self.interp: str | None = None
        self.dynsyms: list[dict] = []
        self.properties: dict[str, bool] = {}
        self.glibc_min: str | None = None
        self._parse_header()

    # -- header ---------------------------------------------------------------
    def _parse_header(self) -> None:
        v, col = self.v, self.col
        ident = v.read_at(0, 16)
        cls, data = ident[4], ident[5]
        if cls not in (1, 2):
            raise RangeInvalid(f"invalid ELF class {cls}")
        if data not in (1, 2):
            raise RangeInvalid(f"invalid ELF data encoding {data}")
        self.is64 = cls == 2
        self.le = data == 1
        self.kind = "ELF64" if self.is64 else "ELF32"
        u16 = lambda o: v.u16(o, self.le)  # noqa: E731
        u32 = lambda o: v.u32(o, self.le)  # noqa: E731
        addr = (lambda o: v.u64(o, self.le)) if self.is64 else u32
        self.u16, self.u32, self.addr = u16, u32, addr
        self.ehsize_expected = 64 if self.is64 else 52
        v.span(0, self.ehsize_expected)
        self.e_type, self.e_machine = u16(16), u16(18)
        if self.is64:
            self.entry, self.phoff, self.shoff = addr(24), addr(32), addr(40)
            base = 48
        else:
            self.entry, self.phoff, self.shoff = addr(24), addr(28), addr(32)
            base = 36
        self.e_flags = u32(base)
        self.phentsize, self.phnum = u16(base + 6), u16(base + 8)
        self.shentsize, self.shnum, self.shstrndx = u16(base + 10), u16(base + 12), u16(base + 14)

        # Extended numbering lives in section 0, only if it is readable.
        if self.shoff and (self.shnum == 0 or self.shstrndx == 0xFFFF or self.phnum == 0xFFFF):
            s0 = self._shdr_raw(0)
            if self.shnum == 0:
                self.shnum = s0["size"]
            if self.shstrndx == 0xFFFF:
                self.shstrndx = s0["link"]
            if self.phnum == 0xFFFF:
                self.phnum = s0["info"]

        endian = "little-endian" if self.le else "big-endian"
        col.observe("header.field", {"name": "class", "text": self.kind}, [v.span(4, 1)], "elf.ident", FACT, "headers")
        col.observe("header.field", {"name": "byte_order", "text": endian}, [v.span(5, 1)], "elf.ident", FACT, "headers")
        col.observe(
            "header.field",
            {"name": "type", "raw": self.e_type, "text": TYPES.get(self.e_type, "other")},
            [v.span(16, 2)],
            "elf.header",
            FACT,
            "headers",
        )
        col.observe(
            "header.field",
            {"name": "machine", "raw": self.e_machine, "text": MACHINES.get(self.e_machine, "unknown")},
            [v.span(18, 2)],
            "elf.header",
            FACT,
            "headers",
        )
        col.observe(
            "header.field",
            {"name": "entry_point", "raw": self.entry, "text": f"0x{self.entry:x}"},
            [v.span(24, 8 if self.is64 else 4)],
            "elf.header",
            DECLARED,
            "headers",
        )
        col.observe("header.field", {"name": "os_abi", "raw": ident[7]}, [v.span(7, 1)], "elf.ident", DECLARED, "headers")
        if self.e_machine not in SUPPORTED_MACHINES:
            col.diag(
                "headers",
                "BL_FORMAT_UNSUPPORTED",
                f"machine {self.e_machine} is outside the supported profile; fields kept as raw values",
            )

    def _shdr_raw(self, i: int) -> dict:
        v, u32, addr = self.v, self.u32, self.addr
        size = 64 if self.is64 else 40
        off = self.shoff + i * size
        v.span(off, size)
        if self.is64:
            return {
                "name": u32(off),
                "type": u32(off + 4),
                "flags": addr(off + 8),
                "addr": addr(off + 16),
                "offset": addr(off + 24),
                "size": addr(off + 32),
                "link": u32(off + 40),
                "info": u32(off + 44),
                "entsize": addr(off + 56),
                "_span": v.span(off, size),
            }
        return {
            "name": u32(off),
            "type": u32(off + 4),
            "flags": u32(off + 8),
            "addr": u32(off + 12),
            "offset": u32(off + 16),
            "size": u32(off + 20),
            "link": u32(off + 24),
            "info": u32(off + 28),
            "entsize": u32(off + 36),
            "_span": v.span(off, size),
        }

    # -- segments -------------------------------------------------------------
    def parse_segments(self) -> None:
        v, col, u32, addr = self.v, self.col, self.u32, self.addr
        if not self.phoff or not self.phnum:
            col.diag("sections", "BL_NO_SEGMENTS", "no program headers (not a loadable image)", "info")
            return
        size = 56 if self.is64 else 32
        if self.phentsize != size:
            raise RangeInvalid(f"unexpected program header size {self.phentsize}")
        v.array_span(self.phoff, self.phnum, size, MAX_PHDRS)
        for i in range(self.phnum):
            off = self.phoff + i * size
            if self.is64:
                p_type, p_flags = u32(off), u32(off + 4)
                p_offset, p_vaddr, p_filesz, p_memsz, p_align = (
                    addr(off + 8),
                    addr(off + 16),
                    addr(off + 32),
                    addr(off + 40),
                    addr(off + 48),
                )
            else:
                p_type, p_offset, p_vaddr = u32(off), u32(off + 4), u32(off + 8)
                p_filesz, p_memsz, p_flags, p_align = u32(off + 16), u32(off + 20), u32(off + 24), u32(off + 28)
            seg = {
                "index": i,
                "type": PT.get(p_type, f"0x{p_type:x}"),
                "offset": p_offset,
                "vaddr": p_vaddr,
                "filesz": p_filesz,
                "memsz": p_memsz,
                "permissions": _perm(p_flags),
                "align": p_align,
                "file_backed": v.contains(p_offset, p_filesz),
            }
            spans = [v.span(off, size)]
            if p_filesz and seg["file_backed"]:
                spans.append(v.span(p_offset, p_filesz))
            elif p_filesz:
                col.diag("sections", "BL_RANGE_INVALID", f"segment {i} ({seg['type']}) extends past end of file")
            if p_type == 1 and p_memsz < p_filesz:
                col.diag("sections", "BL_RANGE_INVALID", f"LOAD segment {i} has memsz smaller than filesz")
            self.segments.append(seg)
            col.observe(
                "segment",
                {k: seg[k] for k in ("index", "type", "offset", "vaddr", "filesz", "memsz", "permissions")},
                spans,
                "elf.phdr",
                FACT,
                "sections",
            )
            if p_type == 1 and (p_flags & 3) == 3:
                col.observe(
                    "structure.anomaly",
                    {"what": "writable and executable LOAD segment", "segment": i},
                    [spans[0]],
                    "elf.phdr",
                    DECLARED,
                    "sections",
                )
            if p_type == 3 and seg["file_backed"]:
                text, _ = v.cstring(p_offset, min(p_filesz, 256))
                self.interp = text
                col.observe("elf.interpreter", {"path": text}, [v.span(p_offset, p_filesz)], "elf.phdr", DECLARED, "imports")

    def vaddr_to_offset(self, vaddr: int, length: int) -> int:
        hits = {
            s["offset"] + (vaddr - s["vaddr"])
            for s in self.segments
            if s["type"] == "LOAD" and s["file_backed"] and s["vaddr"] <= vaddr and vaddr + length <= s["vaddr"] + s["filesz"]
        }
        if len(hits) != 1:
            raise RangeInvalid(f"address 0x{vaddr:x} maps to {'no' if not hits else 'more than one'} file-backed LOAD segment")
        off = hits.pop()
        self.v.span(off, length)
        return off

    # -- sections -------------------------------------------------------------
    def parse_sections(self) -> None:
        v, col = self.v, self.col
        if not self.shoff or not self.shnum:
            col.diag("sections", "BL_NO_SECTIONS", "no section headers (stripped or minimal image); using segments only", "info")
            return
        size = 64 if self.is64 else 40
        if self.shentsize != size:
            raise RangeInvalid(f"unexpected section header size {self.shentsize}")
        v.array_span(self.shoff, self.shnum, size, MAX_SHDRS)
        raw = [self._shdr_raw(i) for i in range(self.shnum)]
        names_base = None
        if self.shstrndx < self.shnum:
            st = raw[self.shstrndx]
            if v.contains(st["offset"], st["size"]):
                names_base = st
        for i, s in enumerate(raw):
            name = ""
            if names_base and s["name"] < names_base["size"]:
                name, _ = v.cstring(names_base["offset"] + s["name"], min(256, names_base["size"] - s["name"]))
            nobits = s["type"] == 8
            backed = (not nobits) and s["size"] > 0 and v.contains(s["offset"], s["size"])
            flags = s["flags"]
            perms = "r" + ("w" if flags & 1 else "-") + ("x" if flags & 4 else "-") if flags & 2 else "---"
            sec = {
                "index": i,
                "name": name,
                "type": SHT.get(s["type"], f"0x{s['type']:x}"),
                "addr": s["addr"],
                "offset": s["offset"],
                "size": s["size"],
                "permissions": perms,
                "link": s["link"],
                "entsize": s["entsize"],
                "file_backed": backed,
                "raw_type": s["type"],
            }
            if i == 0:
                continue
            spans = [s["_span"]] + ([v.span(s["offset"], s["size"])] if backed else [])
            if not nobits and s["size"] and not backed:
                col.diag("sections", "BL_RANGE_INVALID", f"section {i} ({name}) extends past end of file")
            self.sections.append(sec)
            col.observe(
                "section",
                {k: sec[k] for k in ("index", "name", "type", "addr", "offset", "size", "permissions")},
                spans,
                "elf.shdr",
                FACT,
                "sections",
            )

    # -- dynamic linking ------------------------------------------------------
    def parse_dynamic(self) -> None:
        v, col = self.v, self.col
        dyn = next((s for s in self.segments if s["type"] == "DYNAMIC" and s["file_backed"]), None)
        if dyn is None:
            col.observe(
                "elf.linking",
                {"dynamic": False, "note": "no PT_DYNAMIC: statically linked or not loadable"},
                [],
                "elf.phdr",
                FACT,
                "imports",
            )
            return
        ent = 16 if self.is64 else 8
        count = min(dyn["filesz"] // ent, MAX_DYN)
        for i in range(count):
            off = dyn["offset"] + i * ent
            if self.is64:
                tag, val = v.u64(off, self.le), v.u64(off + 8, self.le)
            else:
                tag, val = v.u32(off, self.le), v.u32(off + 4, self.le)
            if tag == 0:
                break
            self.dynamic.append((tag, val))
        tags = dict(self.dynamic)
        strtab_va, strsz = tags.get(DT_STRTAB), tags.get(DT_STRSZ, 0)
        if strtab_va is None:
            col.diag("imports", "BL_RANGE_INVALID", "dynamic section has no DT_STRTAB; library names unavailable")
            return
        try:
            str_off = self.vaddr_to_offset(strtab_va, strsz)
        except RangeInvalid as e:
            col.diag("imports", "BL_RANGE_INVALID", f"DT_STRTAB: {e.message}")
            return

        def dstr(idx: int) -> tuple[str, Span]:
            if idx >= strsz:
                raise RangeInvalid("dynamic string index outside DT_STRSZ")
            text, term = v.cstring(str_off + idx, min(256, strsz - idx))
            if not term:
                raise RangeInvalid("unterminated dynamic string")
            return text, v.span(str_off + idx, len(text) + 1)

        for tag, val in self.dynamic:
            if tag in (DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH):
                try:
                    text, span = dstr(val)
                except RangeInvalid as e:
                    col.diag("imports", "BL_RANGE_INVALID", e.message)
                    continue
                if tag == DT_NEEDED:
                    self.needed.append(text)
                    col.observe(
                        "import.library", {"library": text, "edge": "DECLARED"}, [span], "elf.dynamic", DECLARED, "imports"
                    )
                else:
                    name = {DT_SONAME: "soname", DT_RPATH: "rpath", DT_RUNPATH: "runpath"}[tag]
                    col.observe("elf.dynamic", {"name": name, "value": text}, [span], "elf.dynamic", DECLARED, "imports")

    def parse_dynsym(self) -> None:
        v, col = self.v, self.col
        sec = next((s for s in self.sections if s["raw_type"] == 11 and s["file_backed"]), None)
        if sec is None:
            return
        strsec = next((s for s in self.sections if s["index"] == sec["link"]), None)
        if strsec is None or not strsec["file_backed"]:
            col.diag("imports", "BL_RANGE_INVALID", ".dynsym has no readable string table")
            return
        ent = 24 if self.is64 else 16
        n = sec["size"] // ent
        if n > MAX_SYMS:
            raise LimitExceeded("dynamic symbol table too large for this profile")
        for i in range(1, n):
            off = sec["offset"] + i * ent
            name_idx = v.u32(off, self.le)
            if self.is64:
                info, shndx = v.u8(off + 4), v.u16(off + 6, self.le)
            else:
                info, shndx = v.u8(off + 12), v.u16(off + 14, self.le)
            if name_idx == 0 or name_idx >= strsec["size"]:
                continue
            name, term = v.cstring(strsec["offset"] + name_idx, min(256, strsec["size"] - name_idx))
            if not term:
                continue
            bind, typ = info >> 4, info & 0xF
            if bind not in (1, 2):  # GLOBAL / WEAK only
                continue
            kind = "import.symbol" if shndx == 0 else "export.symbol"
            entry = {
                "name": name,
                "type": {0: "notype", 1: "object", 2: "function"}.get(typ, str(typ)),
                "binding": "global" if bind == 1 else "weak",
            }
            self.dynsyms.append({**entry, "defined": shndx != 0})
            if len(self.dynsyms) <= SHOW_SYMS:
                col.observe(kind, entry, [v.span(off, ent)], "elf.dynsym", DECLARED, "imports")

    # -- notes (build ID, ABI tag, GNU properties, Go build ID) ----------------------
    def parse_notes(self) -> list[dict]:
        v, col = self.v, self.col
        regions = [
            (s["offset"], s["filesz"], s.get("align") or 4) for s in self.segments if s["type"] == "NOTE" and s["file_backed"]
        ]
        if not regions:
            regions = [(s["offset"], s["size"], 4) for s in self.sections if s["raw_type"] == 7 and s["file_backed"]]
        out: list[dict] = []
        seen: set[tuple[int, int]] = set()
        for start, size, align in regions:
            align = 8 if align == 8 else 4
            pos, end = start, start + size
            while pos + 12 <= end and len(out) < MAX_NOTES:
                namesz, descsz, ntype = v.u32(pos, self.le), v.u32(pos + 4, self.le), v.u32(pos + 8, self.le)
                name_off = pos + 12
                desc_off = name_off + ((namesz + align - 1) // align) * align
                nxt = desc_off + ((descsz + align - 1) // align) * align
                if nxt > end or desc_off + descsz > end:
                    col.diag("metadata", "BL_RANGE_INVALID", f"note at offset {pos} runs past its segment")
                    break
                key = (pos, ntype)
                if key in seen:
                    break
                seen.add(key)
                name = v.read_at(name_off, namesz).rstrip(b"\x00").decode("ascii", "replace")
                desc = v.read_at(desc_off, descsz)
                note = {"owner": "".join(c if c.isprintable() else "?" for c in name)[:32], "type": ntype, "size": descsz}
                if name == "GNU" and ntype == NT_GNU_BUILD_ID:
                    note.update({"kind": "build-id", "value": desc.hex()})
                elif name == "GNU" and ntype == NT_GNU_ABI_TAG and descsz >= 16:
                    os_, a, b, c = (int.from_bytes(desc[i : i + 4], "little" if self.le else "big") for i in (0, 4, 8, 12))
                    note.update({"kind": "abi-tag", "value": f"{ABI_OS.get(os_, os_)} {a}.{b}.{c}"})
                elif name == "GNU" and ntype == NT_GNU_PROPERTY:
                    note.update({"kind": "gnu-property", "value": self._properties(desc)})
                elif name == "Go" and ntype == 4:
                    note.update({"kind": "go-build-id", "value": v.cstring(desc_off, descsz)[0][:200]})
                else:
                    note["kind"] = "other"
                out.append(note)
                col.observe(
                    "elf.note",
                    note,
                    [v.span(pos, nxt - pos)],
                    "elf.note",
                    FACT if note["kind"] == "build-id" else DECLARED,
                    "metadata",
                )
                pos = nxt
        return out

    def _properties(self, desc: bytes) -> list[str]:
        e = "little" if self.le else "big"
        step = 8 if self.is64 else 4
        pos, names = 0, []
        while pos + 8 <= len(desc):
            pr_type = int.from_bytes(desc[pos : pos + 4], e)
            datasz = int.from_bytes(desc[pos + 4 : pos + 8], e)
            data = desc[pos + 8 : pos + 8 + datasz]
            if pr_type == GNU_PROPERTY_X86_FEATURE_1_AND and len(data) >= 4:
                bits = int.from_bytes(data[:4], e)
                self.properties["x86_ibt"] = bool(bits & 1)
                self.properties["x86_shstk"] = bool(bits & 2)
                names += [n for n, b in (("IBT", 1), ("SHSTK", 2)) if bits & b]
            elif pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND and len(data) >= 4:
                bits = int.from_bytes(data[:4], e)
                self.properties["aarch64_bti"] = bool(bits & 1)
                self.properties["aarch64_pac"] = bool(bits & 2)
                names += [n for n, b in (("BTI", 1), ("PAC", 2)) if bits & b]
            pos += 8 + ((datasz + step - 1) // step) * step
        return names

    # -- toolchain comments ------------------------------------------------------------
    def parse_comment(self) -> list[str]:
        v, col = self.v, self.col
        sec = next((s for s in self.sections if s["name"] == ".comment" and s["file_backed"]), None)
        if sec is None:
            return []
        raw = v.read_at(sec["offset"], min(sec["size"], 4096))
        items = []
        for part in raw.split(b"\x00"):
            text = part.strip()
            if text and len(items) < 16:
                items.append(safe_text(text[:200]))
        if items:
            col.observe(
                "toolchain.comment",
                {"entries": items, "note": "compiler identification text; any toolchain can write anything here"},
                [v.span(sec["offset"], sec["size"])],
                "elf.comment",
                DECLARED,
                "metadata",
            )
        return items

    # -- symbol version requirements (minimum glibc and friends) ----------------------
    def parse_verneed(self) -> list[dict]:
        v, col = self.v, self.col
        sec = next((s for s in self.sections if s["raw_type"] == 0x6FFFFFFE and s["file_backed"]), None)
        if sec is None:
            return []
        strsec = next((s for s in self.sections if s["index"] == sec["link"] and s["file_backed"]), None)
        if strsec is None:
            col.diag("imports", "BL_RANGE_INVALID", ".gnu.version_r has no readable string table")
            return []

        def name_at(idx: int) -> str:
            if idx >= strsec["size"]:
                raise RangeInvalid("version string index outside its table")
            return v.cstring(strsec["offset"] + idx, min(128, strsec["size"] - idx))[0]

        out: list[dict] = []
        pos, end, count = sec["offset"], sec["offset"] + sec["size"], 0
        while pos + 16 <= end:
            count += 1
            if count > MAX_VERNEED:
                col.diag("imports", "BL_LIMIT", "too many version requirement records")
                break
            vn_cnt, vn_file = v.u16(pos + 2, self.le), v.u32(pos + 4, self.le)
            vn_aux, vn_next = v.u32(pos + 8, self.le), v.u32(pos + 12, self.le)
            lib = {"library": name_at(vn_file), "versions": []}
            aux = pos + vn_aux
            for _ in range(min(vn_cnt, 64)):
                if aux + 16 > end:
                    col.diag("imports", "BL_RANGE_INVALID", "version auxiliary record past end of section")
                    break
                lib["versions"].append(name_at(v.u32(aux + 8, self.le)))
                nxt = v.u32(aux + 12, self.le)
                if nxt == 0:
                    break
                aux += nxt
            out.append(lib)
            col.observe("elf.version_need", lib, [v.span(pos, 16)], "elf.verneed", DECLARED, "imports")
            if vn_next == 0:
                break
            pos += vn_next
        best: tuple[int, ...] | None = None
        for lib in out:
            for ver in lib["versions"]:
                if ver.startswith("GLIBC_") and ver[6:].replace(".", "").isdigit():
                    t = tuple(int(x) for x in ver[6:].split("."))
                    best = t if best is None or t > best else best
        if best:
            self.glibc_min = ".".join(map(str, best))
            col.observe(
                "elf.glibc_min",
                {
                    "version": self.glibc_min,
                    "note": "highest GLIBC_ symbol version required; the program will not start on an older glibc",
                },
                [v.span(sec["offset"], sec["size"])],
                "elf.verneed",
                DECLARED,
                "imports",
            )
        return out

    def entry_check(self) -> None:
        if self.e_type not in (2, 3) or not self.entry:
            return
        loads = [s for s in self.segments if s["type"] == "LOAD"]
        hit = next((s for s in loads if s["vaddr"] <= self.entry < s["vaddr"] + max(s["memsz"], s["filesz"])), None)
        if loads and hit is None:
            self.col.observe(
                "structure.anomaly",
                {"what": "entry point is outside every LOAD segment", "entry": f"0x{self.entry:x}"},
                [self.v.span(24, 8 if self.is64 else 4)],
                "elf.header",
                DECLARED,
                "sections",
            )
        elif hit is not None and "x" not in hit["permissions"]:
            self.col.observe(
                "structure.anomaly",
                {"what": "entry point is in a non-executable segment", "segment": hit["index"]},
                [self.v.span(24, 8 if self.is64 else 4)],
                "elf.header",
                DECLARED,
                "sections",
            )

    # -- mitigation indicators -------------------------------------------------
    def mitigations(self) -> list[dict]:
        col = self.col
        tags = dict(self.dynamic)
        rows = []
        stack = next((s for s in self.segments if s["type"] == "GNU_STACK"), None)
        if stack is None:
            rows.append(
                {
                    "name": "Non-executable stack",
                    "state": "UNKNOWN",
                    "note": "no PT_GNU_STACK; the default depends on the platform",
                }
            )
        else:
            nx = "x" not in stack["permissions"]
            rows.append(
                {
                    "name": "Non-executable stack",
                    "state": "DECLARED" if nx else "NOT_DECLARED",
                    "note": f"PT_GNU_STACK permissions {stack['permissions']}",
                }
            )
        relro = any(s["type"] == "GNU_RELRO" for s in self.segments)
        now = DT_BIND_NOW in tags or bool(tags.get(DT_FLAGS, 0) & DF_BIND_NOW) or bool(tags.get(DT_FLAGS_1, 0) & DF_1_NOW)
        rows.append(
            {
                "name": "RELRO",
                "state": ("FULL" if now else "PARTIAL") if relro else "ABSENT",
                "note": "PT_GNU_RELRO" + (" + BIND_NOW" if relro and now else "") if relro else "no PT_GNU_RELRO",
            }
        )
        if self.e_type == 3:
            pie = self.interp is not None or bool(tags.get(DT_FLAGS_1, 0) & DF_1_PIE)
            rows.append(
                {
                    "name": "PIE",
                    "state": "PIE_CANDIDATE" if pie else "SHARED_OBJECT",
                    "note": "ET_DYN with an interpreter" if pie else "ET_DYN without an interpreter (library)",
                }
            )
        elif self.e_type == 2:
            rows.append({"name": "PIE", "state": "NOT_PIE", "note": "ET_EXEC loads at a fixed address"})
        if self.e_machine == 62 or self.e_machine == 3:
            for key, label in (("x86_ibt", "CET indirect branch tracking (IBT)"), ("x86_shstk", "CET shadow stack (SHSTK)")):
                state = ("DECLARED" if self.properties[key] else "NOT_DECLARED") if key in self.properties else "NOT_SEEN"
                rows.append(
                    {
                        "name": label,
                        "state": state,
                        "note": "GNU property note" if key in self.properties else "no x86 feature property note",
                    }
                )
        elif self.e_machine == 183:
            for key, label in (
                ("aarch64_bti", "Branch target identification (BTI)"),
                ("aarch64_pac", "Pointer authentication (PAC)"),
            ):
                state = ("DECLARED" if self.properties[key] else "NOT_DECLARED") if key in self.properties else "NOT_SEEN"
                rows.append(
                    {
                        "name": label,
                        "state": state,
                        "note": "GNU property note" if key in self.properties else "no AArch64 feature property note",
                    }
                )
        names = {s["name"] for s in self.dynsyms}
        if self.dynsyms:
            rows.append(
                {
                    "name": "Stack protector indicator",
                    "state": "INDICATOR_PRESENT" if "__stack_chk_fail" in names else "NOT_SEEN",
                    "note": "based on a dynamic symbol name only",
                }
            )
            fortified = sorted(n for n in names if n.startswith("__") and n.endswith("_chk") and n != "__stack_chk_fail")
            rows.append(
                {
                    "name": "FORTIFY_SOURCE indicator",
                    "state": "INDICATOR_PRESENT" if fortified else "NOT_SEEN",
                    "note": ", ".join(fortified[:5]) if fortified else "no *_chk imports",
                }
            )
        else:
            rows.append({"name": "Stack protector indicator", "state": "UNKNOWN", "note": "no dynamic symbols to inspect"})
        for r in rows:
            state = HEURISTIC if "indicator" in r["name"] else (UNKNOWN if r["state"] in ("UNKNOWN", "NOT_SEEN") else DECLARED)
            col.observe("mitigation", r, [], "elf.metadata", state, "metadata")
        return rows
