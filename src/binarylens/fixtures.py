"""Benign sample factory.

Builds small, harmless PE and ELF files byte by byte so the tool can be
demonstrated and tested without downloading anything. The files contain no
working program logic: code sections are filled with breakpoint bytes and a
single return instruction. They are never executed by BinaryLens or its tests.
"""

from __future__ import annotations

import struct
from pathlib import Path

FA, SA = 0x200, 0x1000
MARK = "BinaryLens fixture"


def _align(n: int, a: int) -> int:
    return (n + a - 1) // a * a


def _code(n: int = 0x80) -> bytes:
    return b"\xc3" + b"\xcc" * (n - 1)  # ret, then int3 padding


# --------------------------------------------------------------------- PE ----
def _rol(v: int, r: int) -> int:
    r %= 32
    return ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF if r else v


def _rich(dos: bytes, entries: list[tuple[int, int, int]]) -> bytes:
    """Rich header (DanS ... Rich key) placed right after the DOS stub at offset len(dos)."""
    start = len(dos)
    csum = start
    for i in range(start):
        if 0x3C <= i < 0x40:
            continue
        csum = (csum + _rol(dos[i], i)) & 0xFFFFFFFF
    for prod, build, count in entries:
        csum = (csum + _rol((prod << 16) | build, count)) & 0xFFFFFFFF
    key = csum
    out = struct.pack("<IIII", 0x536E6144 ^ key, key, key, key)
    for prod, build, count in entries:
        out += struct.pack("<II", ((prod << 16) | build) ^ key, count ^ key)
    return out + b"Rich" + struct.pack("<I", key)


def _pe_checksum(data: bytearray, field: int) -> int:
    total = 0
    padded = bytes(data) + (b"\x00" if len(data) % 2 else b"")
    for i in range(0, len(padded), 2):
        if field <= i < field + 4:
            continue
        total += padded[i] | (padded[i + 1] << 8)
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


def _vs_node(key: str, value: bytes = b"", wtype: int = 1, children: list[bytes] = (), value_len: int | None = None) -> bytes:
    body = key.encode("utf-16-le") + b"\x00\x00"
    head_len = 6 + len(body)
    pad1 = b"\x00" * ((-head_len) % 4)
    blob = body + pad1 + value
    blob += b"\x00" * ((-(6 + len(blob))) % 4)
    for c in children:
        blob += c + b"\x00" * ((-len(c)) % 4)
    vlen = value_len if value_len is not None else len(value)
    return struct.pack("<HHH", 6 + len(blob), vlen, wtype) + blob


def version_resource(file_version: tuple[int, int, int, int], strings: dict[str, str]) -> bytes:
    """A VS_VERSIONINFO block, as a Windows resource compiler writes it."""
    a, b, c, d = file_version
    fixed = struct.pack(
        "<13I", 0xFEEF04BD, 0x00010000, (a << 16) | b, (c << 16) | d, (a << 16) | b, (c << 16) | d, 0x3F, 0, 0x40004, 1, 0, 0, 0
    )
    items = []
    for k, v in strings.items():
        val = v.encode("utf-16-le") + b"\x00\x00"
        items.append(_vs_node(k, val, 1, value_len=len(v) + 1))
    table = _vs_node("040904b0", b"", 1, items)
    sfi = _vs_node("StringFileInfo", b"", 1, [table])
    var = _vs_node("Translation", struct.pack("<HH", 0x0409, 0x04B0), 0)
    vfi = _vs_node("VarFileInfo", b"", 1, [var])
    return _vs_node("VS_VERSION_INFO", fixed, 0, [sfi, vfi])


MANIFEST_XML = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges>
      <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
    </requestedPrivileges></security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings><dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware></windowsSettings>
  </application>
</assembly>
"""


def _rsrc(items: list[tuple[int, int, int, bytes]], rva: int, loop: bool = False) -> bytes:
    """Resource tree type -> name -> language -> data, all with numeric IDs."""
    tree: dict[int, dict[int, dict[int, bytes]]] = {}
    for t, n, lang, data in items:
        tree.setdefault(t, {}).setdefault(n, {})[lang] = data
    dirs: list[tuple[str, tuple, list[int]]] = []  # kind, key, ids
    dirs.append(("root", (), sorted(tree)))
    for t in sorted(tree):
        dirs.append(("type", (t,), sorted(tree[t])))
    for t in sorted(tree):
        for n in sorted(tree[t]):
            dirs.append(("name", (t, n), sorted(tree[t][n])))
    off, dir_at = 0, {}
    for _kind, key, ids in dirs:
        dir_at[key] = off
        off += 16 + 8 * len(ids)
    leaves = [(t, n, lang) for t in sorted(tree) for n in sorted(tree[t]) for lang in sorted(tree[t][n])]
    entry_at = {}
    for leaf in leaves:
        entry_at[leaf] = off
        off += 16
    data_at = {}
    for leaf in leaves:
        off = _align(off, 4)
        data_at[leaf] = off
        off += len(tree[leaf[0]][leaf[1]][leaf[2]])
    buf = bytearray(_align(off, 4))
    for _kind, key, ids in dirs:
        at = dir_at[key]
        struct.pack_into("<IIHHHH", buf, at, 0, 0, 4, 0, 0, len(ids))
        for i, ident in enumerate(ids):
            child = key + (ident,)
            target = (0x80000000 | dir_at[child]) if child in dir_at else entry_at[child]
            struct.pack_into("<II", buf, at + 16 + 8 * i, ident, target)
    for leaf in leaves:
        data = tree[leaf[0]][leaf[1]][leaf[2]]
        struct.pack_into("<IIII", buf, entry_at[leaf], rva + data_at[leaf], len(data), 0, 0)
        buf[data_at[leaf] : data_at[leaf] + len(data)] = data
    if loop:  # point the last name directory's first entry back at the root directory
        last = dirs[-1][1]
        struct.pack_into("<I", buf, dir_at[last] + 16 + 4, 0x80000000)
    return bytes(buf)


def build_pe(
    *,
    pe32plus: bool = True,
    machine: int = 0x8664,
    dll: bool = False,
    dll_chars: int = 0x0160,
    timestamp: int = 0x67600000,
    subsystem: int = 3,
    sections: list[tuple[str, bytes, int]],
    imports: dict[str, list] | None = None,
    exports: list[str] | None = None,
    dll_name: str = "fixture.dll",
    cert: bytes | None = None,
    corrupt_section: str | None = None,
    rich: list[tuple[int, int, int]] | None = None,
    debug: list[tuple[int, bytes]] | None = None,
    tls_callbacks: list[int] | None = None,
    resources: list[tuple[int, int, int, bytes]] | None = None,
    resource_loop: bool = False,
    overlay: bytes = b"",
    checksum: bool = False,
    entry_offset: int = 0,
) -> bytes:
    imports = imports or {}
    ptr = 8 if pe32plus else 4
    want_reloc = bool(dll_chars & 0x0040)
    secs = [[s[0], bytearray(s[1]), s[2]] for s in sections]  # name, data, chars

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<HHHHHHHHH", dos, 2, 0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8, 0)
    struct.pack_into("<H", dos, 0x18, 0x40)
    stub = b"This program cannot be run in DOS mode.\r\r\n$"
    dos[0x4E : 0x4E + len(stub)] = stub
    rich_bytes = _rich(bytes(dos), rich) if rich else b""
    lfanew = _align(0x80 + len(rich_bytes), 8)

    def sec_index(name: str) -> int:
        return next(i for i, s in enumerate(secs) if s[0] == name)

    # debug directory: appended to .rdata (as MSVC does); raw pointers patched after layout
    dbg = None
    if debug:
        ri = sec_index(".rdata")
        base_in_sec = _align(len(secs[ri][1]), 4)
        secs[ri][1] += b"\x00" * (base_in_sec - len(secs[ri][1]))
        payload_at, pos = [], base_in_sec + 28 * len(debug)
        for _, payload in debug:
            pos = _align(pos, 4)
            payload_at.append(pos)
            pos += len(payload)
        secs[ri][1] += bytes(pos - base_in_sec)
        for (_dtype, payload), p in zip(debug, payload_at, strict=False):
            secs[ri][1][p : p + len(payload)] = payload
        dbg = (ri, base_in_sec, payload_at)

    # TLS directory + callback array: appended to .data
    tls = None
    if tls_callbacks is not None:
        di = sec_index(".data")
        at = _align(len(secs[di][1]), 8)
        dsize = 40 if pe32plus else 24
        total = dsize + 8 + (len(tls_callbacks) + 1) * ptr
        secs[di][1] += bytes(at - len(secs[di][1]) + total)
        tls = (di, at, dsize)

    rvas, rva = [], SA
    for s in secs:
        rvas.append(rva)
        rva += _align(max(len(s[1]), 1), SA)
    text_rva = rvas[0]
    image_base = (0x180000000 if dll else 0x140000000) if pe32plus else (0x10000000 if dll else 0x400000)
    dirs = [(0, 0)] * 16

    if dbg:
        ri, base_in_sec, payload_at = dbg
        for i, ((dtype, payload), p) in enumerate(zip(debug, payload_at, strict=False)):
            struct.pack_into(
                "<IIHHIIII", secs[ri][1], base_in_sec + 28 * i, 0, timestamp, 0, 0, dtype, len(payload), rvas[ri] + p, 0
            )
        dirs[6] = (rvas[ri] + base_in_sec, 28 * len(debug))
    if tls:
        di, at, dsize = tls
        idx_at, arr_at = at + dsize, at + dsize + 8
        fmt = "<QQQQII" if pe32plus else "<IIIIII"
        va = image_base + rvas[di]
        struct.pack_into(fmt, secs[di][1], at, va, va + 8, va + idx_at, va + arr_at, 0, 0)
        for i, cb in enumerate(tls_callbacks):
            struct.pack_into("<Q" if pe32plus else "<I", secs[di][1], arr_at + i * ptr, image_base + text_rva + cb)
        dirs[9] = (rvas[di] + at, dsize)

    if imports:
        idata_rva = rva
        dlls = list(imports)
        pos = (len(dlls) + 1) * 20
        ilt, iat, name_at, hint_at = {}, {}, {}, {}
        for d in dlls:
            ilt[d] = pos
            pos += (len(imports[d]) + 1) * ptr
        for d in dlls:
            iat[d] = pos
            pos += (len(imports[d]) + 1) * ptr
        for d in dlls:
            name_at[d] = pos
            pos = _align(pos + len(d) + 1, 2)
        for d in dlls:
            for f in imports[d]:
                if isinstance(f, str):
                    hint_at[(d, f)] = pos
                    pos = _align(pos + 2 + len(f) + 1, 2)
        buf = bytearray(pos)
        for i, d in enumerate(dlls):
            struct.pack_into("<IIIII", buf, i * 20, idata_rva + ilt[d], 0, 0, idata_rva + name_at[d], idata_rva + iat[d])
            for j, f in enumerate(imports[d]):
                val = (1 << (ptr * 8 - 1)) | f if isinstance(f, int) else idata_rva + hint_at[(d, f)]
                fmt = "<Q" if ptr == 8 else "<I"
                struct.pack_into(fmt, buf, ilt[d] + j * ptr, val)
                struct.pack_into(fmt, buf, iat[d] + j * ptr, val)
            buf[name_at[d] : name_at[d] + len(d)] = d.encode()
            for f in imports[d]:
                if isinstance(f, str):
                    at = hint_at[(d, f)]
                    struct.pack_into("<H", buf, at, 0)
                    buf[at + 2 : at + 2 + len(f)] = f.encode()
        secs.append([".idata", buf, 0xC0000040])
        rvas.append(idata_rva)
        dirs[1] = (idata_rva, (len(dlls) + 1) * 20)
        dirs[12] = (idata_rva + iat[dlls[0]], name_at[dlls[0]] - iat[dlls[0]])
        rva += _align(len(buf), SA)

    if exports:
        edata_rva = rva
        names = sorted(exports)
        n = len(names)
        p_funcs = 40
        p_names = p_funcs + 4 * n
        p_ords = p_names + 4 * n
        p_dll = p_ords + 2 * n
        pos = p_dll + len(dll_name) + 1
        name_pos = []
        for nm in names:
            name_pos.append(pos)
            pos += len(nm) + 1
        buf = bytearray(pos)
        struct.pack_into("<IIHHIIIIII", buf, 0, 0, 0, 0, 0, edata_rva + p_dll, 1, n, n, edata_rva + p_funcs, edata_rva + p_names)
        struct.pack_into("<I", buf, 36, edata_rva + p_ords)
        for i, nm in enumerate(names):
            struct.pack_into("<I", buf, p_funcs + 4 * i, text_rva + 0x10 * (i + 1))
            struct.pack_into("<I", buf, p_names + 4 * i, edata_rva + name_pos[i])
            struct.pack_into("<H", buf, p_ords + 2 * i, i)
            buf[name_pos[i] : name_pos[i] + len(nm)] = nm.encode()
        buf[p_dll : p_dll + len(dll_name)] = dll_name.encode()
        secs.append([".edata", buf, 0x40000040])
        rvas.append(edata_rva)
        dirs[0] = (edata_rva, len(buf))
        rva += _align(len(buf), SA)

    if resources:
        blob = _rsrc(resources, rva, loop=resource_loop)
        secs.append([".rsrc", bytearray(blob), 0x40000040])
        rvas.append(rva)
        dirs[2] = (rva, len(blob))
        rva += _align(len(blob), SA)

    if want_reloc:
        reloc = struct.pack("<II", text_rva, 8)  # one empty relocation block
        secs.append([".reloc", bytearray(reloc), 0x42000040])
        rvas.append(rva)
        dirs[5] = (rva, len(reloc))
        rva += SA
    size_of_image = rva

    n_sec = len(secs)
    opt_size = 240 if pe32plus else 224
    size_of_headers = _align(lfanew + 4 + 20 + opt_size + 40 * n_sec, FA)

    raw_ptrs, off = [], size_of_headers
    for s in secs:
        raw_ptrs.append(off)
        off += _align(len(s[1]), FA)
    end_of_sections = off
    if dbg:
        ri, base_in_sec, payload_at = dbg
        for i, p in enumerate(payload_at):
            struct.pack_into("<I", secs[ri][1], base_in_sec + 28 * i + 24, raw_ptrs[ri] + p)
    if cert is not None:
        body = struct.pack("<IHH", 8 + len(cert), 0x0200, 0x0002) + cert
        body += b"\x00" * (_align(len(body), 8) - len(body))
        dirs[4] = (end_of_sections + len(overlay), len(body))  # file offset, not an RVA

    out = bytearray(size_of_headers)
    out[0:0x80] = dos
    struct.pack_into("<I", out, 0x3C, lfanew)
    out[0x80 : 0x80 + len(rich_bytes)] = rich_bytes
    out[lfanew : lfanew + 4] = b"PE\x00\x00"
    chars = 0x0002 | (0x0020 if pe32plus else 0x0100) | (0x2000 if dll else 0)
    struct.pack_into("<HHIIIHH", out, lfanew + 4, machine, len(secs), timestamp, 0, 0, opt_size, chars)
    opt = lfanew + 24
    code_size = _align(len(secs[0][1]), FA)
    entry = 0 if dll and not exports else text_rva + entry_offset
    if pe32plus:
        struct.pack_into(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            out,
            opt,
            0x20B,
            14,
            0,
            code_size,
            0,
            0,
            entry,
            text_rva,
            image_base,
            SA,
            FA,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            size_of_headers,
            0,
            subsystem,
            dll_chars,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
        dd = opt + 112
    else:
        struct.pack_into(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            out,
            opt,
            0x10B,
            14,
            0,
            code_size,
            0,
            0,
            entry,
            text_rva,
            rvas[1] if len(rvas) > 1 else text_rva,
            image_base,
            SA,
            FA,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            size_of_headers,
            0,
            subsystem,
            dll_chars,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
        dd = opt + 96
    for i, (a, s) in enumerate(dirs):
        struct.pack_into("<II", out, dd + 8 * i, a, s)
    table = opt + opt_size
    for i, (name, data, ch) in enumerate(secs):
        raw_ptr = raw_ptrs[i]
        if corrupt_section and name == corrupt_section:
            raw_ptr = 0x7FFF0000
        struct.pack_into(
            "<8sIIIIIIHHI",
            out,
            table + 40 * i,
            name.encode()[:8],
            len(data),
            rvas[i],
            _align(len(data), FA),
            raw_ptr,
            0,
            0,
            0,
            0,
            ch,
        )
    for (_, data, _), p in zip(secs, raw_ptrs, strict=False):
        out += data + b"\x00" * (_align(len(data), FA) - len(data))
        assert len(out) == p + _align(len(data), FA)
    out += overlay
    if cert is not None:
        out += body
    if checksum:
        struct.pack_into("<I", out, opt + 64, _pe_checksum(out, opt + 64))
    return bytes(out)


def rsds(guid: bytes, age: int, pdb_path: str) -> bytes:
    return b"RSDS" + guid + struct.pack("<I", age) + pdb_path.encode() + b"\x00"


# -------------------------------------------------------------------- ELF ----
def _elf_hash(name: str) -> int:
    h = 0
    for c in name.encode():
        h = ((h << 4) + c) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g & 0xFFFFFFFF
    return h


def gnu_note_property(x86_feature_bits: int, machine: int = 62, le: bool = True) -> bytes:
    e = "<" if le else ">"
    pr = 0xC0000000 if machine == 183 else 0xC0000002
    return struct.pack(e + "III", pr, 4, x86_feature_bits) + b"\x00" * 4


def abi_tag(major: int, minor: int, patch: int, le: bool = True) -> bytes:
    return struct.pack(("<" if le else ">") + "IIII", 0, major, minor, patch)


def go_buildinfo(go_version: str, modinfo: str) -> bytes:
    """Inline (Go 1.18+) build info blob: 32-byte header, then two uvarint-prefixed strings."""

    def uvarint(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            out.append(b | (0x80 if n else 0))
            if not n:
                return bytes(out)

    sentinel_a = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
    sentinel_b = bytes.fromhex("f932433186182072008242104116d8f2")
    mod = sentinel_a + modinfo.encode() + sentinel_b
    head = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16)
    return head + uvarint(len(go_version)) + go_version.encode() + uvarint(len(mod)) + mod


def cargo_dep_v0(packages: list[dict]) -> bytes:
    import json
    import zlib

    return zlib.compress(json.dumps({"packages": packages}, separators=(",", ":")).encode(), 9)


def build_elf(
    *,
    is64: bool = True,
    le: bool = True,
    machine: int = 62,
    etype: int = 3,
    interp: str | None = None,
    needed: list[str] = (),
    imports: list[str] = (),
    exports: list[str] = (),
    gnu_stack: str | None = "rw",
    relro: bool = True,
    bind_now: bool = True,
    pie_flag: bool = True,
    text: bytes = b"",
    rodata: bytes = b"",
    comment: bytes = b"",
    notes: list[tuple[str, str, int, bytes]] = (),
    verneed: dict[str, list[str]] | None = None,
    extra: list[tuple[str, bytes]] = (),
) -> bytes:
    e = "<" if le else ">"
    A = "Q" if is64 else "I"
    ehsize, phent, shent = (64, 56, 64) if is64 else (52, 32, 40)
    dynamic = bool(needed or imports or exports)
    base = 0 if etype == 3 else 0x400000
    text = text or _code()

    phdr_types = (
        ["LOAD_RX"]
        + (["LOAD_RW"] if dynamic else [])
        + (["INTERP"] if interp else [])
        + (["NOTE"] if notes else [])
        + (["DYNAMIC"] if dynamic else [])
        + (["GNU_STACK"] if gnu_stack else [])
        + (["GNU_RELRO"] if dynamic and relro else [])
    )
    off = ehsize + len(phdr_types) * phent

    # section list (index order)
    note_names = [n[0] for n in notes]
    extra_names = [n for n, _ in extra]
    names = (
        [""]
        + ([".interp"] if interp else [])
        + note_names
        + ([".dynstr", ".dynsym"] if dynamic else [])
        + ([".gnu.version_r"] if dynamic and verneed else [])
        + [".text", ".rodata"]
        + extra_names
        + ([".dynamic"] if dynamic else [])
        + [".comment", ".shstrtab"]
    )
    idx = {n: i for i, n in enumerate(names)}
    place: dict[str, tuple[int, bytes]] = {}

    def put(name: str, data: bytes, align: int) -> None:
        nonlocal off
        off = _align(off, align)
        place[name] = (off, data)
        off += len(data)

    if interp:
        put(".interp", interp.encode() + b"\x00", 1)
    for sname, owner, ntype, desc in notes:
        nm = owner.encode() + b"\x00"
        blob = (
            struct.pack(e + "III", len(nm), len(desc), ntype)
            + nm
            + b"\x00" * ((-len(nm)) % 4)
            + desc
            + b"\x00" * ((-len(desc)) % 4)
        )
        put(sname, blob, 8 if sname == ".note.gnu.property" else 4)
    sym_names = list(imports) + list(exports)
    ver_names = [v for vs in (verneed or {}).values() for v in vs]
    if dynamic:
        dynstr = bytearray(b"\x00")
        str_at = {}
        for s in dict.fromkeys(list(needed) + sym_names + list(verneed or {}) + ver_names):
            str_at[s] = len(dynstr)
            dynstr += s.encode() + b"\x00"
        put(".dynstr", bytes(dynstr), 1)
        symsz = 24 if is64 else 16
        off = _align(off, 8)
        dynsym_off = off
        text_off_guess = _align(dynsym_off + symsz * (1 + len(sym_names)), 16)
        syms = bytearray(symsz)
        for i, s in enumerate(sym_names):
            defined = s in exports
            shndx = idx[".text"] if defined else 0
            value = base + text_off_guess + 0x10 * (i + 1) if defined else 0
            if is64:
                syms += struct.pack(e + "IBBHQQ", str_at[s], 0x12, 0, shndx, value, 0)
            else:
                syms += struct.pack(e + "IIIBBH", str_at[s], value, 0, 0x12, 0, shndx)
        put(".dynsym", bytes(syms), 8)
        if verneed:
            vr = bytearray()
            libs = list(verneed)
            for li, lib in enumerate(libs):
                vers = verneed[lib]
                nxt = 0 if li == len(libs) - 1 else 16 + 16 * len(vers)
                vr += struct.pack(e + "HHIII", 1, len(vers), str_at[lib], 16, nxt)
                for vi, ver in enumerate(vers):
                    vr += struct.pack(
                        e + "IHHII", _elf_hash(ver), 0, 2 + li * 8 + vi, str_at[ver], 0 if vi == len(vers) - 1 else 16
                    )
            put(".gnu.version_r", bytes(vr), 4)
    put(".text", text, 16)
    if dynamic and not verneed:
        assert place[".text"][0] == text_off_guess
    put(".rodata", rodata or (MARK + " rodata\x00").encode(), 8)
    for xname, xdata in extra:
        put(xname, xdata, 16)
    end_rx = off
    if dynamic:
        ds_off, ds = place[".dynstr"]
        sy_off, sy = place[".dynsym"]
        dyn = []
        for n in needed:
            dyn.append((1, str_at[n]))
        dyn += [(5, base + ds_off), (10, len(ds)), (6, base + sy_off), (11, 24 if is64 else 16)]
        if verneed:
            dyn += [(0x6FFFFFFE, base + place[".gnu.version_r"][0]), (0x6FFFFFFF, len(verneed))]
        if bind_now:
            dyn.append((30, 0x8))
        if etype == 3 and pie_flag:
            dyn.append((0x6FFFFFFB, 0x1 | 0x08000000))
        dyn.append((0, 0))
        put(".dynamic", b"".join(struct.pack(e + A + A, t, v) for t, v in dyn), 8)
    end_rw = off
    put(".comment", comment or (MARK + " build (no compiler)\x00").encode(), 1)
    shstr = bytearray(b"\x00")
    sh_name = {}
    for n in names[1:]:
        sh_name[n] = len(shstr)
        shstr += n.encode() + b"\x00"
    put(".shstrtab", bytes(shstr), 1)
    shoff = _align(off, 8)

    out = bytearray(shoff + shent * len(names))
    out[0:16] = b"\x7fELF" + bytes([2 if is64 else 1, 1 if le else 2, 1, 0]) + b"\x00" * 8
    entry = base + place[".text"][0]
    if is64:
        struct.pack_into(
            e + "HHIQQQIHHHHHH",
            out,
            16,
            etype,
            machine,
            1,
            entry,
            ehsize,
            shoff,
            0,
            ehsize,
            phent,
            len(phdr_types),
            shent,
            len(names),
            idx[".shstrtab"],
        )
    else:
        struct.pack_into(
            e + "HHIIIIIHHHHHH",
            out,
            16,
            etype,
            machine,
            1,
            entry,
            ehsize,
            shoff,
            0,
            ehsize,
            phent,
            len(phdr_types),
            shent,
            len(names),
            idx[".shstrtab"],
        )
    for _name, (o, data) in place.items():
        out[o : o + len(data)] = data

    perms = {"r": 4, "w": 2, "x": 1}

    def ph(i: int, p_type: int, flags: int, o: int, size: int, align: int) -> None:
        at = ehsize + i * phent
        if is64:
            struct.pack_into(e + "IIQQQQQQ", out, at, p_type, flags, o, base + o, base + o, size, size, align)
        else:
            struct.pack_into(e + "IIIIIIII", out, at, p_type, o, base + o, base + o, size, size, flags, align)

    for i, t in enumerate(phdr_types):
        if t == "LOAD_RX":
            ph(i, 1, 5, 0, end_rx, 0x1000)
        elif t == "LOAD_RW":
            o = place[".dynamic"][0]
            ph(i, 1, 6, o, end_rw - o, 0x1000)
        elif t == "NOTE":
            o0 = place[note_names[0]][0]
            last_o, last_d = place[note_names[-1]]
            ph(i, 4, 4, o0, last_o + len(last_d) - o0, 4)
        elif t == "INTERP":
            o, d = place[".interp"]
            ph(i, 3, 4, o, len(d), 1)
        elif t == "DYNAMIC":
            o, d = place[".dynamic"]
            ph(i, 2, 6, o, len(d), 8)
        elif t == "GNU_STACK":
            at = ehsize + i * phent
            fl = sum(perms[c] for c in gnu_stack)
            if is64:
                struct.pack_into(e + "IIQQQQQQ", out, at, 0x6474E551, fl, 0, 0, 0, 0, 0, 16)
            else:
                struct.pack_into(e + "IIIIIIII", out, at, 0x6474E551, 0, 0, 0, 0, 0, fl, 16)
        elif t == "GNU_RELRO":
            o, d = place[".dynamic"]
            ph(i, 0x6474E552, 4, o, len(d), 1)

    types = {
        ".interp": (1, 2),
        ".dynstr": (3, 2),
        ".dynsym": (11, 2),
        ".text": (1, 6),
        ".rodata": (1, 2),
        ".dynamic": (6, 3),
        ".comment": (1, 0),
        ".shstrtab": (3, 0),
        ".gnu.version_r": (0x6FFFFFFE, 2),
    }
    types.update(dict.fromkeys(note_names, (7, 2)))
    types.update({n: (1, 3 if n == ".go.buildinfo" else 2) for n in extra_names})
    for i, n in enumerate(names):
        if i == 0:
            continue
        o, d = place[n]
        t, fl = types[n]
        link = idx[".dynstr"] if n in (".dynsym", ".dynamic", ".gnu.version_r") else 0
        info = 1 if n == ".dynsym" else (len(verneed) if n == ".gnu.version_r" else 0)
        ent = {".dynsym": 24 if is64 else 16, ".dynamic": 16 if is64 else 8}.get(n, 0)
        addr = base + o if fl & 2 else 0
        at = shoff + i * shent
        al = 4 if t == 7 and n != ".note.gnu.property" else 8
        if is64:
            struct.pack_into(e + "IIQQQQIIQQ", out, at, sh_name[n], t, fl, addr, o, len(d), link, info, al, ent)
        else:
            struct.pack_into(e + "IIIIIIIIII", out, at, sh_name[n], t, fl, addr, o, len(d), link, info, al, ent)
    return bytes(out)


# --------------------------------------------------------------- catalogue ----
def _utf16(s: str) -> bytes:
    return s.encode("utf-16-le") + b"\x00\x00"


RICH_DEMO = [(0x0104, 0x7809, 12), (0x0105, 0x7809, 31), (0x0102, 0x7809, 1), (0x0103, 0x7809, 4)]
GUID_V1 = bytes.fromhex("4f1c2a7e3b9d4e10a5c6d7e8f9011223")
GUID_V2 = bytes.fromhex("8a2b3c4d5e6f40718293a4b5c6d7e8f9")
GO_DEMO_MODINFO = "\n".join(
    [
        "path\texample.com/acme/inventory",
        "mod\texample.com/acme/inventory\t(devel)\t",
        "dep\texample.com/acme/logfmt\tv1.4.2\th1:ZmFrZS1kZW1vLWhhc2gtbG9nZm10LXYxLjQuMg==",
        "dep\texample.com/acme/yamlish\tv0.9.1\th1:ZmFrZS1kZW1vLWhhc2gteWFtbGlzaC12MC45LjE=",
        "dep\tgolang.org/x/text\tv0.14.0\th1:ZmFrZS1kZW1vLWhhc2gteC10ZXh0LXYwLjE0LjA=",
        "build\t-buildmode=exe",
        "build\t-compiler=gc",
        'build\t-ldflags="-X main.demoToken=NOT-A-REAL-VALUE"',
        "build\tCGO_ENABLED=0",
        "build\tGOARCH=amd64",
        "build\tGOOS=linux",
        "build\tGOAMD64=v1",
        "build\tvcs=git",
        "build\tvcs.revision=0123456789abcdef0123456789abcdef01234567",
        "build\tvcs.modified=false",
        "",
    ]
)
CARGO_DEMO = [
    {"name": "rust-tool", "version": "0.4.0", "source": "local", "root": True, "dependencies": [1, 2]},
    {"name": "serde", "version": "1.0.197", "source": "crates.io", "dependencies": [3]},
    {"name": "bl-demo-parser", "version": "0.3.1", "source": "crates.io"},
    {"name": "itoa", "version": "1.0.10", "source": "crates.io"},
]


def samples() -> dict[str, bytes]:
    rdata = (f"Hello from a {MARK}!\n\x00usage: hello [--name NAME]\x00").encode() + _utf16("BinaryLens wide string sample")
    ver_strings = {
        "CompanyName": "BinaryLens Samples",
        "FileDescription": "Hello Demo",
        "FileVersion": "1.0.0.0",
        "InternalName": "hello",
        "LegalCopyright": "Apache-2.0 sample",
        "OriginalFilename": "hello-win64.exe",
        "ProductName": "Hello Demo",
        "ProductVersion": "1.0.0.0",
    }
    hello_v1 = build_pe(
        dll_chars=0x0020 | 0x0040 | 0x0100 | 0x4000 | 0x8000,
        sections=[
            (".text", _code(0x200), 0x60000020),
            (".rdata", rdata, 0x40000040),
            (".data", b"config=demo\x00" + bytes(64), 0xC0000040),
        ],
        imports={"KERNEL32.dll": ["GetStdHandle", "WriteFile", "ExitProcess"], "msvcrt.dll": ["printf", "strlen"]},
        rich=RICH_DEMO,
        debug=[(2, rsds(GUID_V1, 1, "C:\\build\\hello\\hello.pdb")), (16, b""), (20, struct.pack("<I", 1))],
        resources=[(16, 1, 0x409, version_resource((1, 0, 0, 0), ver_strings)), (24, 1, 0x409, MANIFEST_XML)],
        checksum=True,
    )
    v2_strings = {**ver_strings, "FileVersion": "1.1.0.0", "ProductVersion": "1.1.0.0", "Comments": "update check build"}
    hello_v2 = build_pe(
        timestamp=0x67700000,
        dll_chars=0x0040 | 0x8000,  # v2 drops high-entropy ASLR, DEP and CFG
        sections=[
            (".text", _code(0x400), 0x60000020),
            (".rdata", rdata + b"update check: https://example.invalid/latest\x00", 0x40000040),
            (".data", b"config=demo\x00" + bytes(64), 0xC0000040),
        ],
        imports={
            "KERNEL32.dll": ["GetStdHandle", "WriteFile", "ExitProcess", "Sleep"],
            "msvcrt.dll": ["printf", "strlen"],
            "ADVAPI32.dll": ["RegOpenKeyExW", "RegCloseKey"],
        },
        rich=RICH_DEMO[:2] + [(0x0104, 0x7A00, 3)],
        debug=[(2, rsds(GUID_V2, 2, "hello-v2.pdb"))],
        tls_callbacks=[0x40],
        resources=[
            (16, 1, 0x409, version_resource((1, 1, 0, 0), v2_strings)),
            (24, 1, 0x409, MANIFEST_XML),
            (10, 101, 0x409, bytes(range(256)) * 16),
        ],
        overlay=b"BLOVERLAY" + bytes((i * 73 + 41) % 256 for i in range(2048)),
        cert=b"placeholder bytes, not a real signature" + bytes(9),
    )
    tiny_dll = build_pe(
        pe32plus=False,
        machine=0x014C,
        dll=True,
        subsystem=2,
        dll_chars=0x0040 | 0x0100,
        sections=[(".text", _code(0x100), 0x60000020), (".rdata", f"{MARK} math helpers\x00".encode(), 0x40000040)],
        imports={"KERNEL32.dll": ["GetLastError"], "WS2_32.dll": [3, 23]},
        exports=["add_numbers", "subtract_numbers", "library_version"],
        dll_name="mathlib.dll",
    )
    rust_tool = build_pe(
        dll_chars=0x0020 | 0x0040 | 0x0100 | 0x8000,
        sections=[
            (".text", _code(0x300), 0x60000020),
            (
                ".rdata",
                f"{MARK}: rust-tool demo\x00".encode() + b"inflate 1.2.11 Copyright 1995-2017 Mark Adler \x00",
                0x40000040,
            ),
            (".dep-v0", cargo_dep_v0(CARGO_DEMO), 0x40000040),
        ],
        imports={"KERNEL32.dll": ["GetStdHandle", "WriteFile", "ExitProcess"], "bcrypt.dll": ["BCryptGenRandom"]},
    )
    build_id = bytes.fromhex("b1e55ed0" + "5a3c9e7f" + "0011223344556677" + "8899aabb")
    elf_pie = build_elf(
        interp="/lib64/ld-linux-x86-64.so.2",
        needed=["libc.so.6", "libm.so.6"],
        imports=["puts", "printf", "__stack_chk_fail", "__printf_chk", "sqrt"],
        exports=["main"],
        rodata=f"Hello from a {MARK}!\x00".encode() + _utf16("wide text in an ELF"),
        notes=[
            (".note.gnu.property", "GNU", 5, gnu_note_property(0x3)),
            (".note.gnu.build-id", "GNU", 3, build_id),
            (".note.ABI-tag", "GNU", 1, abi_tag(3, 2, 0)),
        ],
        verneed={"libc.so.6": ["GLIBC_2.2.5", "GLIBC_2.34", "GLIBC_2.4", "GLIBC_2.3.4"], "libm.so.6": ["GLIBC_2.2.5"]},
        comment=b"GCC: (BinaryLens fixture) 13.2.0\x00",
    )
    go_inv = build_elf(
        etype=2,
        gnu_stack="rw",
        rodata=f"{MARK}: go inventory demo\x00".encode(),
        notes=[(".note.go.buildid", "Go", 4, b"demo-go-build-id/not-a-real-build\x00\x00\x00")],
        extra=[(".go.buildinfo", go_buildinfo("go1.22.4", GO_DEMO_MODINFO))],
        comment=b"Go cmd/compile go1.22.4 (BinaryLens fixture)\x00",
    )
    elf_i386 = build_elf(is64=False, machine=3, etype=2, gnu_stack=None, rodata=f"{MARK}: static i386 sample\x00".encode())
    elf_be = build_elf(
        le=False,
        machine=183,
        etype=2,
        interp="/lib/ld-linux-aarch64_be.so.1",
        needed=["libc.so.6"],
        imports=["puts"],
        gnu_stack="rwx",
        relro=False,
        bind_now=False,
        rodata=f"{MARK}: big-endian AArch64 sample\x00".encode(),
    )
    broken = build_pe(
        sections=[(".text", _code(), 0x60000020), (".data", b"x" * 64, 0xC0000040)],
        imports={"KERNEL32.dll": ["ExitProcess"]},
        corrupt_section=".data",
    )
    bad_rsrc = build_pe(
        sections=[(".text", _code(), 0x60000020), (".rdata", b"bad resource tree demo\x00", 0x40000040)],
        imports={"KERNEL32.dll": ["ExitProcess"]},
        resources=[(16, 1, 0x409, version_resource((0, 1, 0, 0), {"ProductName": "Loop Demo"})), (24, 1, 0x409, MANIFEST_XML)],
        resource_loop=True,
        entry_offset=0x5000,
    )
    return {
        "hello-win64.exe": hello_v1,
        "hello-win64-v2.exe": hello_v2,
        "mathlib-win32.dll": tiny_dll,
        "rust-tool-win64.exe": rust_tool,
        "hello-linux-x64": elf_pie,
        "go-inventory-linux": go_inv,
        "tiny-linux-i386": elf_i386,
        "hello-aarch64be": elf_be,
        "broken-section.exe": broken,
        "bad-resources.exe": bad_rsrc,
        "truncated.exe": hello_v1[:300],
        "notes.txt": b"Just a text file. BinaryLens keeps only its hash and size.\n",
    }


def write_samples(outdir: str | Path) -> list[Path]:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, data in samples().items():
        p = out / name
        p.write_bytes(data)
        paths.append(p)
    return paths
