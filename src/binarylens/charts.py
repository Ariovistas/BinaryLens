"""Small, dependency-free SVG charts for reports and the web workbench.

Every label that comes from the sample is XML-escaped. The charts carry no script and no
external reference, so they are safe to inline under a ``default-src 'none'`` policy.
"""

from __future__ import annotations

from html import escape

PERM_COLORS = {"rwx": "#c0392b", "rw-": "#e08e0b", "r-x": "#3a6ea5", "r--": "#7f8c9a"}
STATE_COLORS = {
    "DECLARED": "#2e8b57",
    "INDICATOR_PRESENT": "#2e8b57",
    "PRESENT": "#2e8b57",
    "FULL": "#2e8b57",
    "PARTIAL": "#e08e0b",
    "NOT_DECLARED": "#c0392b",
    "ABSENT": "#c0392b",
    "NOT_SEEN": "#c0392b",
    "EXECUTABLE": "#c0392b",
    "NOT_PIE": "#c0392b",
    "NONE": "#c0392b",
}


def _e(x: object) -> str:
    return escape("" if x is None else str(x), quote=True)


def _perm_key(p: str) -> str:
    p = (p or "").lower()
    r = "r" if "r" in p else "-"
    w = "w" if "w" in p else "-"
    x = "x" if "x" in p else "-"
    return f"{r}{w}{x}"


def entropy_strip(windows: list[dict], width: int = 720, height: int = 120) -> str:
    """Bar per window, 0-8 bits/byte, with a dashed reference line at 7.0."""
    if not windows:
        return ""
    n = len(windows)
    bw = width / n
    bars = []
    for i, p in enumerate(windows):
        e = p.get("entropy") or 0
        bh = height * e / 8
        color = "#c0392b" if e >= 7.0 else "#3a6ea5"
        bars.append(
            f"<rect x='{i * bw:.2f}' y='{height - bh:.2f}' width='{max(bw - 0.5, 0.5):.2f}' "
            f"height='{bh:.2f}' fill='{color}'><title>offset {_e(p.get('offset'))}: {e:.2f}</title></rect>"
        )
    ref = height - height * 7 / 8
    return (
        f"<svg xmlns='http://www.w3.org/2000/svg' class='chart' viewBox='0 0 {width} {height + 18}' "
        f"role='img' aria-label='Entropy by file offset'>"
        f"<rect width='{width}' height='{height}' fill='#f3f5f8'/>"
        + "".join(bars)
        + f"<line x1='0' y1='{ref:.1f}' x2='{width}' y2='{ref:.1f}' stroke='#c0392b' stroke-dasharray='4 3'/>"
        f"<text x='0' y='{height + 14}' font-size='11' fill='#5a6478'>file start</text>"
        f"<text x='{width}' y='{height + 14}' font-size='11' fill='#5a6478' text-anchor='end'>file end</text>"
        f"<text x='{width - 4}' y='{ref - 4:.1f}' font-size='10' fill='#c0392b' text-anchor='end'>7.0 bits/byte</text>"
        "</svg>"
    )


def layout_map(file_size: int, sections: list[dict], overlay: dict | None = None, width: int = 720) -> str:
    """Where each section's raw bytes sit in the file, coloured by permission."""
    if file_size <= 0:
        return ""
    lane_h, top = 26, 6
    items = []
    for s in sections:
        off = s.get("raw_offset", s.get("offset")) or 0
        size = s.get("raw_size", s.get("size")) or 0
        if size <= 0 or s.get("type") in ("NOBITS",):
            continue
        items.append((off, size, s.get("name") or "?", _perm_key(s.get("permissions", ""))))
    if overlay:
        items.append((overlay["offset"], overlay["length"], "overlay", "ovl"))
    rects = [f"<rect x='0' y='{top}' width='{width}' height='{lane_h}' fill='#eef0f4' rx='3'/>"]
    for off, size, name, perm in items:
        x = width * off / file_size
        w = max(width * min(size, max(file_size - off, 0)) / file_size, 1.5)
        color = "#8e44ad" if perm == "ovl" else PERM_COLORS.get(perm, "#7f8c9a")
        rects.append(
            f"<rect x='{x:.2f}' y='{top}' width='{w:.2f}' height='{lane_h}' fill='{color}' opacity='.9'>"
            f"<title>{_e(name)}: offset {off}, {size} bytes, {perm}</title></rect>"
        )
        if w > 34:
            rects.append(f"<text x='{x + 4:.2f}' y='{top + 17}' font-size='11' fill='#fff'>{_e(name[:12])}</text>")
    legend = []
    lx = 0
    for label, color in (
        ("r-x code", PERM_COLORS["r-x"]),
        ("r-- data", PERM_COLORS["r--"]),
        ("rw- data", PERM_COLORS["rw-"]),
        ("rwx", PERM_COLORS["rwx"]),
        ("overlay", "#8e44ad"),
    ):
        legend.append(
            f"<rect x='{lx}' y='{top + lane_h + 10}' width='10' height='10' fill='{color}'/>"
            f"<text x='{lx + 14}' y='{top + lane_h + 19}' font-size='11' fill='#5a6478'>{label}</text>"
        )
        lx += 92
    legend.append(
        f"<text x='{width}' y='{top + lane_h + 19}' font-size='11' fill='#5a6478' text-anchor='end'>{file_size} bytes</text>"
    )
    return (
        f"<svg xmlns='http://www.w3.org/2000/svg' class='chart' viewBox='0 0 {width} {top + lane_h + 26}' "
        f"role='img' aria-label='Section layout in the file'>" + "".join(rects + legend) + "</svg>"
    )


def hardening_grid(mitigations: list[dict], width: int = 720) -> str:
    """One tile per mitigation indicator, green when declared, amber when partial, red when not."""
    if not mitigations:
        return ""
    cols = 3
    tw, th, gap = (width - gap_total(cols)) / cols, 30, 8
    tiles = []
    for i, m in enumerate(mitigations):
        r, c = divmod(i, cols)
        x, y = c * (tw + gap), r * (th + gap)
        color = STATE_COLORS.get(m.get("state", ""), "#7f8c9a")
        tiles.append(
            f"<g><rect x='{x:.1f}' y='{y}' width='{tw:.1f}' height='{th}' rx='4' fill='{color}' opacity='.14'/>"
            f"<rect x='{x:.1f}' y='{y}' width='5' height='{th}' rx='2' fill='{color}'/>"
            f"<text x='{x + 12:.1f}' y='{y + 19}' font-size='11.5' fill='#1d2330'>{_e(m['name'][:38])}</text>"
            f"<title>{_e(m['name'])}: {_e(m.get('state'))}</title></g>"
        )
    rows = (len(mitigations) + cols - 1) // cols
    return (
        f"<svg xmlns='http://www.w3.org/2000/svg' class='chart' viewBox='0 0 {width} {rows * (th + gap)}' "
        f"role='img' aria-label='Hardening indicators'>" + "".join(tiles) + "</svg>"
    )


def gap_total(cols: int) -> int:
    return (cols - 1) * 8


def review_bar(counts: dict[str, int], width: int = 720) -> str:
    """Stacked bar of review states."""
    total = sum(counts.values())
    if not total:
        return ""
    colors = {"UNREVIEWED": "#7f8c9a", "NEEDS_REVIEW": "#e08e0b", "ACKNOWLEDGED": "#2e8b57", "DISMISSED": "#3a6ea5"}
    x, parts = 0.0, []
    for k in ("NEEDS_REVIEW", "UNREVIEWED", "ACKNOWLEDGED", "DISMISSED"):
        n = counts.get(k, 0)
        if not n:
            continue
        w = width * n / total
        parts.append(f"<rect x='{x:.2f}' y='0' width='{w:.2f}' height='22' fill='{colors[k]}'><title>{k}: {n}</title></rect>")
        if w > 70:
            parts.append(f"<text x='{x + 6:.2f}' y='15' font-size='11' fill='#fff'>{k.replace('_', ' ').lower()} {n}</text>")
        x += w
    return (
        f"<svg xmlns='http://www.w3.org/2000/svg' class='chart' viewBox='0 0 {width} 22' role='img' "
        f"aria-label='Review states'>" + "".join(parts) + "</svg>"
    )
