"""BinaryLens command line (Typer). JSON goes to stdout, diagnostics to stderr.

Exit codes (plan S04): 0 done, 2 invalid argument, 3 unsupported input,
4 analysis failed or partial when --strict, 5 refused (needs an isolated VM worker),
6 integrity or storage failure.
"""

from __future__ import annotations

import json
import sys
from enum import Enum
from pathlib import Path
from typing import Optional

import typer

from . import __version__
from .compare import compare
from .cyclonedx import build_bom
from .errors import BinaryLensError, InvalidArgument
from .fixtures import write_samples
from .ranges import ByteView
from .report import build_bundle, export_html, export_json, verify_bundle, write_atomic
from .rules import load_rules
from .service import (
    ISOLATION_NOTE,
    analysis_view,
    analyze_artifact,
    import_and_analyze,
    import_snapshot,
    retry_job,
    review_finding,
)
from .store import Store, restore_backup, verify_backup

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="BinaryLens: read-only static inspection of PE and ELF files. Nothing is ever executed.",
)
case_app = typer.Typer(no_args_is_help=True, help="Create, list and delete cases.")
app.add_typer(case_app, name="case")
adv_app = typer.Typer(no_args_is_help=True, help="Offline advisory snapshots (OSV format).")
app.add_typer(adv_app, name="advisories")
jobs_app = typer.Typer(no_args_is_help=True, help="Analysis jobs: list and retry.")
app.add_typer(jobs_app, name="jobs")
backup_app = typer.Typer(no_args_is_help=True, help="Back up, verify and restore a workspace.")
app.add_typer(backup_app, name="backup")
rules_app = typer.Typer(no_args_is_help=True, help="Check local rule files.")
app.add_typer(rules_app, name="rules")

SPARK = " ▁▂▃▄▅▆▇█"


class View(str, Enum):
    overview = "overview"
    sections = "sections"
    segments = "segments"
    imports = "imports"
    exports = "exports"
    strings = "strings"
    entropy = "entropy"
    mitigations = "mitigations"
    rules = "rules"
    diagnostics = "diagnostics"
    evidence = "evidence"


class Fmt(str, Enum):
    json = "json"
    html = "html"
    pdf = "pdf"
    cyclonedx = "cyclonedx"
    bundle = "bundle"


class Origin(str, Enum):
    own = "own"
    unknown = "unknown"


class ReviewState(str, Enum):
    acknowledged = "ACKNOWLEDGED"
    dismissed = "DISMISSED"
    unreviewed = "UNREVIEWED"


def _store(ctx: typer.Context) -> Store:
    return Store(ctx.obj["workspace"])


def _fail(e: BinaryLensError) -> None:
    msg = f"error {e.code}: {e.message}"
    if e.hint:
        msg += f"\n  hint: {e.hint}"
    typer.echo(msg, err=True)
    raise typer.Exit(e.exit_code)


def _out_json(obj: object) -> None:
    typer.echo(json.dumps(obj, indent=2, ensure_ascii=False))


def _table(headers: list[str], rows: list[list[object]]) -> None:
    cells = [[str("" if c is None else c) for c in r] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in cells]) for i, h in enumerate(headers)]
    typer.echo("  " + "  ".join(h.ljust(w) for h, w in zip(headers, widths, strict=False)).rstrip())
    for r in cells:
        typer.echo("  " + "  ".join(c.ljust(w) for c, w in zip(r, widths, strict=False)).rstrip())


def _obs(result: dict, kind: str) -> list[dict]:
    return [o["value"] for o in result["observations"] if o["kind"] == kind]


@app.callback()
def main(
    ctx: typer.Context,
    workspace: Optional[Path] = typer.Option(
        None, "--workspace", "-w", envvar="BINARYLENS_HOME", help="Workspace folder (default ./.binarylens)."
    ),
    version: bool = typer.Option(False, "--version", help="Show the version and exit."),
) -> None:
    if version:
        typer.echo(f"binarylens {__version__}")
        raise typer.Exit()
    ctx.obj = {"workspace": workspace}


# ----------------------------------------------------------------- cases ----
@case_app.command("create")
def case_create(ctx: typer.Context, name: str = typer.Option(..., "--name", help="Case label.")) -> None:
    """Create a case to hold related files."""
    try:
        cid = _store(ctx).create_case(name)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(cid)


@case_app.command("list")
def case_list(ctx: typer.Context, as_json: bool = typer.Option(False, "--json")) -> None:
    """List cases."""
    rows = _store(ctx).cases()
    if as_json:
        _out_json([dict(r) for r in rows])
        return
    _table(["id", "name", "artifacts", "created"], [[r["id"], r["label"], r["artifacts"], r["created_at"]] for r in rows])


@case_app.command("delete")
def case_delete(
    ctx: typer.Context,
    case: int = typer.Option(..., "--case", help="Case ID."),
    yes: bool = typer.Option(False, "--yes", help="Confirm the deletion."),
) -> None:
    """Delete a case with its analyses and reviews; blobs no other case uses are removed too."""
    if not yes:
        typer.echo("refusing to delete without --yes", err=True)
        raise typer.Exit(2)
    try:
        out = _store(ctx).delete_case(case)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(f"deleted case {case}: {out.get('artifacts', 0)} artifact(s), {out.get('blobs_removed', 0)} blob(s) removed")


# ---------------------------------------------------------------- intake ----
@app.command("import")
def import_cmd(
    ctx: typer.Context,
    files: list[Path] = typer.Argument(..., help="Files to import."),
    case: int = typer.Option(..., "--case", help="Case ID."),
    origin: Origin = typer.Option(
        Origin.own,
        "--origin",
        help="'own' for files you built or trust; 'unknown' files are stored but not parsed (they need an isolated VM worker).",
    ),
) -> None:
    """Copy files into the case store by SHA-256 (read-only; nothing is parsed yet)."""
    store = _store(ctx)
    try:
        for f in files:
            aid = store.import_file(case, f, 64 * 1024 * 1024, origin=origin.value)
            art = store.artifact(aid)
            typer.echo(f"artifact {aid}  {art['blob_sha256'][:16]}…  {art['size_bytes']} bytes  {art['display_name']}")
    except BinaryLensError as e:
        _fail(e)


@app.command("artifacts")
def artifacts_cmd(
    ctx: typer.Context, case: Optional[int] = typer.Option(None, "--case"), as_json: bool = typer.Option(False, "--json")
) -> None:
    """List imported artifacts and their latest analysis."""
    rows = _store(ctx).artifacts(case)
    if as_json:
        _out_json([dict(r) for r in rows])
        return
    _table(
        ["id", "case", "name", "origin", "size", "sha256", "last analysis"],
        [
            [
                r["id"],
                r["case_id"],
                r["display_name"],
                r["origin"],
                r["size_bytes"],
                r["blob_sha256"][:16] + "…",
                r["last_analysis"] or "-",
            ]
            for r in rows
        ],
    )


# -------------------------------------------------------------- analysis ----
@app.command("analyze")
def analyze_cmd(
    ctx: typer.Context,
    artifact: int = typer.Option(..., "--artifact"),
    rules: Optional[Path] = typer.Option(None, "--rules", help="Local rule file (JSON)."),
    as_json: bool = typer.Option(False, "--json"),
    strict: bool = typer.Option(False, "--strict", help="Exit 4 unless every stage completes."),
) -> None:
    """Analyse an imported artifact in a separate, resource-limited worker process."""
    store = _store(ctx)
    try:
        aid = analyze_artifact(store, artifact, rules)
        a = store.analysis(aid)
    except BinaryLensError as e:
        _fail(e)
    _print_view(a, View.overview, as_json, 50)
    _exit_for(a, strict)


@app.command("scan")
def scan_cmd(
    ctx: typer.Context,
    files: list[Path] = typer.Argument(...),
    case_name: str = typer.Option("quick scans", "--case-name", help="Case to file these under."),
    rules: Optional[Path] = typer.Option(None, "--rules"),
    as_json: bool = typer.Option(False, "--json"),
    strict: bool = typer.Option(False, "--strict"),
) -> None:
    """Import and analyse files in one step, then print an overview of each."""
    store = _store(ctx)
    worst = None
    for f in files:
        try:
            cid = store.find_or_create_case(case_name)
            a = store.analysis(import_and_analyze(store, cid, f, rules))
        except BinaryLensError as e:
            _fail(e)
        _print_view(a, View.overview, as_json, 50)
        if not as_json:
            typer.echo("")
        worst = a if a["status"] != "COMPLETE" else worst
    if worst:
        _exit_for(worst, strict)


def _exit_for(a: dict, strict: bool) -> None:
    if a["status"] == "UNSUPPORTED":
        raise typer.Exit(3)
    if strict and a["status"] != "COMPLETE":
        raise typer.Exit(4)


@app.command("inspect")
def inspect_cmd(
    ctx: typer.Context,
    analysis: int = typer.Option(..., "--analysis"),
    view: View = typer.Option(View.overview, "--view"),
    as_json: bool = typer.Option(False, "--json"),
    limit: int = typer.Option(50, "--limit", help="Rows to show for long lists."),
) -> None:
    """Show one view of a stored analysis."""
    try:
        a = _store(ctx).analysis(analysis)
    except BinaryLensError as e:
        _fail(e)
    _print_view(a, view, as_json, limit)


@app.command("hex")
def hex_cmd(
    ctx: typer.Context,
    analysis: int = typer.Option(..., "--analysis"),
    offset: int = typer.Option(0, "--offset"),
    length: int = typer.Option(256, "--length"),
) -> None:
    """Show raw bytes from the stored copy (max 4 KiB per request, bounds-checked)."""
    store = _store(ctx)
    try:
        if length > 4096:
            raise InvalidArgument("--length is limited to 4096 bytes")
        a = store.analysis(analysis)
        data = store.blob_path(a["artifact_id"]).read_bytes()
        chunk = ByteView(data).read_at(offset, min(length, max(len(data) - offset, 0)))
    except BinaryLensError as e:
        _fail(e)
    for i in range(0, len(chunk), 16):
        row = chunk[i : i + 16]
        hx = " ".join(f"{b:02x}" for b in row)
        txt = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        typer.echo(f"  {offset + i:08x}  {hx:<47}  {txt}")


@app.command("compare")
def compare_cmd(
    ctx: typer.Context,
    a: int = typer.Argument(..., help="Baseline analysis ID."),
    b: int = typer.Argument(..., help="Candidate analysis ID."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Compare two analyses: headers, sections, imports, exports, mitigations and rule matches."""
    store = _store(ctx)
    try:
        out = compare(store.analysis(a), store.analysis(b))
    except BinaryLensError as e:
        _fail(e)
    if as_json:
        _out_json(out)
        return
    _print_compare(out)


def _print_compare(out: dict) -> None:
    typer.echo(f"Compare analysis {out['a']['analysis']} ({out['a']['name']}) -> {out['b']['analysis']} ({out['b']['name']})")
    typer.echo(
        f"  identical bytes: {'yes' if out['identical_bytes'] else 'no'}   same profile: {'yes' if out['same_profile'] else 'no'}"
    )
    st = out["statistics"]
    typer.echo(
        f"  size: {st['size'][0]} -> {st['size'][1]} bytes   file entropy: {st['file_entropy'][0]} -> "
        f"{st['file_entropy'][1]}   strings: {st['strings'][0]} -> {st['strings'][1]}"
    )
    if not out["changes"]:
        typer.echo("  no structural differences")
    sym = {"added": "+", "removed": "-", "changed": "~"}
    for c in out["changes"]:
        line = f"  {sym[c['change']]} {c['area']:<10} {c['key']}"
        if c["change"] == "changed":
            line += f": {c['before']} -> {c['after']}"
        typer.echo(line)
    for n in out["notes"]:
        typer.echo(f"  note: {n}")


@app.command("export")
def export_cmd(
    ctx: typer.Context,
    analysis: int = typer.Option(..., "--analysis"),
    fmt: Fmt = typer.Option(Fmt.json, "--format"),
    out: Path = typer.Option(..., "--out"),
    include_strings: bool = typer.Option(False, "--include-strings", help="Include extracted strings (left out by default)."),
) -> None:
    """Write a report: json, html, pdf, cyclonedx (partial SBOM) or bundle (zip with a SHA-256 manifest)."""
    store = _store(ctx)
    try:
        view = analysis_view(store, analysis)
        a = view["analysis"]
        if fmt == Fmt.json:
            write_atomic(out, json.dumps(export_json(a, include_strings, view), indent=2))
        elif fmt == Fmt.html:
            write_atomic(out, export_html(a, include_strings, view))
        elif fmt == Fmt.pdf:
            from .pdf import build_pdf

            write_atomic(out, build_pdf(a, view, include_strings))
        elif fmt == Fmt.cyclonedx:
            write_atomic(out, json.dumps(build_bom(a), indent=2))
        else:
            from .pdf import available, build_pdf

            pdf = build_pdf(a, view, include_strings) if available() else None
            write_atomic(out, build_bundle(a, view, include_strings, pdf))
    except BinaryLensError as e:
        _fail(e)
    typer.echo(f"wrote {out}")


@app.command("verify-bundle")
def verify_bundle_cmd(path: Path = typer.Argument(..., help="Report bundle (.zip).")) -> None:
    """Check a report bundle against its manifest."""
    try:
        out = verify_bundle(path)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(
        f"bundle OK: {out['files']} files match the manifest (analysis {out['analysis_id']}, "
        f"strings included: {out['strings_included']})"
    )


# -------------------------------------------------------- findings / reviews ----
@app.command("findings")
def findings_cmd(
    ctx: typer.Context, analysis: int = typer.Option(..., "--analysis"), as_json: bool = typer.Option(False, "--json")
) -> None:
    """List findings worth a human look, with their review state. Findings are not verdicts."""
    try:
        view = analysis_view(_store(ctx), analysis)
    except BinaryLensError as e:
        _fail(e)
    if as_json:
        _out_json(
            {
                "review_counts": view["review_counts"],
                "findings": [
                    {k: f[k] for k in ("key", "kind", "title", "detail", "hint", "review", "review_reason")}
                    for f in view["findings"]
                ],
            }
        )
        return
    c = view["review_counts"]
    typer.echo(f"{len(view['findings'])} finding(s): " + ", ".join(f"{k.lower().replace('_', ' ')} {v}" for k, v in c.items()))
    _table(
        ["hint", "review", "key", "title"], [[f["hint"], f["review"], f["key"][:60], f["title"][:70]] for f in view["findings"]]
    )


@app.command("review")
def review_cmd(
    ctx: typer.Context,
    analysis: int = typer.Option(..., "--analysis"),
    key: str = typer.Option(..., "--key", help="Finding key from 'binarylens findings'."),
    state: ReviewState = typer.Option(..., "--state"),
    reason: Optional[str] = typer.Option(None, "--reason", help="Required to dismiss."),
) -> None:
    """Record a review. It is kept against the file, so it survives re-analysis."""
    try:
        review_finding(_store(ctx), analysis, key, state.value, reason)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(f"{key}: {state.value}")


@app.command("components")
def components_cmd(
    ctx: typer.Context, analysis: int = typer.Option(..., "--analysis"), as_json: bool = typer.Option(False, "--json")
) -> None:
    """Show components found in embedded build metadata (partial inventory)."""
    try:
        a = _store(ctx).analysis(analysis)
    except BinaryLensError as e:
        _fail(e)
    comp = a["result"].get("components") or {"components": []}
    if as_json:
        _out_json(comp)
        return
    _table(
        ["ecosystem", "name", "version", "role", "found by", "confidence"],
        [
            [c["ecosystem"], c["name"], c.get("version") or "-", c.get("role", ""), c["method"], c["confidence"]]
            for c in comp["components"]
        ],
    )
    typer.echo(f"  {comp.get('note', '')}")


@adv_app.command("import")
def adv_import(ctx: typer.Context, path: Path = typer.Argument(..., help="OSV snapshot JSON file.")) -> None:
    """Import an offline advisory snapshot. Bad records are rejected one by one, with reasons."""
    try:
        out = import_snapshot(_store(ctx), path)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(
        f"snapshot {out['id']} {'imported' if out['new'] else 'already present'}: {out['records']} records, "
        f"{len(out['rejected'])} rejected, digest {out['digest'][:16]}"
    )
    for r in out["rejected"]:
        typer.echo(f"  rejected record {r.get('index')}: {r.get('reason')}")


@adv_app.command("list")
def adv_list(ctx: typer.Context) -> None:
    """List imported advisory snapshots."""
    _table(
        ["id", "source", "fetched", "records", "rejected", "digest"],
        [
            [s["id"], s["meta"].get("source"), s["meta"].get("fetched_at"), s["records"], s["rejected"], s["digest"][:16]]
            for s in _store(ctx).snapshots()
        ],
    )


@adv_app.command("match")
def adv_match(
    ctx: typer.Context, analysis: int = typer.Option(..., "--analysis"), as_json: bool = typer.Option(False, "--json")
) -> None:
    """Match an analysis's components against the newest snapshot (no network)."""
    try:
        view = analysis_view(_store(ctx), analysis)
    except BinaryLensError as e:
        _fail(e)
    adv = view["advisories"]
    if adv is None:
        typer.echo("no advisory snapshot imported; matching NOT_RUN (try: binarylens advisories import FILE)")
        return
    if as_json:
        _out_json(adv)
        return
    rows = [
        [a["status"], a["id"], r["component"], r.get("version") or "", a.get("why", "")]
        for r in adv["results"]
        for a in r.get("advisories", [])
    ]
    _table(["status", "advisory", "component", "version", "why"], rows)
    for w in adv.get("warnings", []):
        typer.echo(f"  warning: {w}")
    typer.echo(f"  {adv.get('note', '')}")


# ------------------------------------------------------------ jobs / health ----
@jobs_app.command("list")
def jobs_list(ctx: typer.Context, status: Optional[str] = typer.Option(None, "--status")) -> None:
    """List analysis jobs (QUEUED, RUNNING, DONE, FAILED, INTERRUPTED, REFUSED)."""
    _table(
        ["id", "artifact", "name", "status", "attempts", "analysis", "error", "updated"],
        [
            [
                j["id"],
                j["artifact_id"],
                j["display_name"],
                j["status"],
                j["attempts"],
                j["analysis_id"] or "-",
                j["last_error"] or "",
                j["updated_at"],
            ]
            for j in _store(ctx).jobs(status)
        ],
    )


@jobs_app.command("retry")
def jobs_retry(ctx: typer.Context, job: int = typer.Argument(...)) -> None:
    """Retry a FAILED or INTERRUPTED job."""
    try:
        aid = retry_job(_store(ctx), job)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(f"job {job} done: analysis {aid}")


@app.command("doctor")
def doctor_cmd(ctx: typer.Context, as_json: bool = typer.Option(False, "--json")) -> None:
    """Check the database, every stored blob's hash and the audit chain."""
    out = _store(ctx).doctor()
    if as_json:
        _out_json(out)
    else:
        typer.echo(
            f"schema v{out['schema_version']}  sqlite {out['sqlite_integrity']}  "
            f"blobs missing {len(out['blobs_missing'])}  mismatched {len(out['blobs_mismatched'])}  "
            f"audit chain {'ok' if out['audit']['ok'] else 'BROKEN'} ({out['audit']['entries']} entries)"
        )
        typer.echo("  " + "  ".join(f"{k} {v}" for k, v in out["counts"].items()))
    if not out["ok"]:
        raise typer.Exit(6)


@app.command("audit")
def audit_cmd(
    ctx: typer.Context, case: Optional[int] = typer.Option(None, "--case"), limit: int = typer.Option(30, "--limit")
) -> None:
    """Show the hash-chained audit log, newest first."""
    store = _store(ctx)
    _table(
        ["id", "at", "event", "entity", "case"],
        [[r["id"], r["at"], r["event"], r["entity_id"], r["case_id"] or ""] for r in store.audit_log(case, limit)],
    )
    v = store.verify_audit()
    typer.echo(f"  chain {'verified' if v['ok'] else 'BROKEN at entry ' + str(v.get('first_bad_id'))} ({v['entries']} entries)")


@backup_app.command("create")
def backup_create(ctx: typer.Context, out: Path = typer.Argument(..., help="New backup file (.zip).")) -> None:
    """Write a consistent backup of the database and every blob, with a SHA-256 manifest."""
    try:
        res = _store(ctx).backup(out)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(f"backup written: {res['path']} ({res['files']} files, schema v{res['schema_version']})")


@backup_app.command("verify")
def backup_verify(path: Path = typer.Argument(...)) -> None:
    """Check a backup against its manifest without restoring it."""
    res = verify_backup(path)
    if res["ok"]:
        typer.echo(f"backup OK: {res['files']} files, schema v{res['schema_version']}, made {res['created_at']}")
        return
    for p in res["problems"]:
        typer.echo(f"  problem: {p}", err=True)
    raise typer.Exit(6)


@backup_app.command("restore")
def backup_restore(
    path: Path = typer.Argument(...), to: Path = typer.Option(..., "--to", help="New, empty workspace folder.")
) -> None:
    """Restore a backup into a new, empty workspace folder (never over an existing one)."""
    try:
        res = restore_backup(path, to)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(f"restored {res['files']} files into {res['home']}; doctor {'ok' if res['doctor_ok'] else 'FAILED'}")


@rules_app.command("check")
def rules_check(path: Path = typer.Argument(..., help="Rule file (JSON).")) -> None:
    """Validate a rule file without running it."""
    try:
        b = load_rules(path)
    except BinaryLensError as e:
        _fail(e)
    typer.echo(f"rule bundle {b.get('name')} {b.get('version')}: {len(b['rules'])} rules OK (digest {b['digest'][:16]})")


@app.command("serve")
def serve_cmd(
    ctx: typer.Context,
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8765, "--port"),
    allow_remote: bool = typer.Option(False, "--allow-remote", help="Allow a non-loopback bind (for containers only)."),
) -> None:
    """Run the local web workbench (no JavaScript, strict CSP, CSRF-protected forms)."""
    from .web import serve

    try:
        serve(ctx.obj["workspace"], host, port, allow_remote)
    except BinaryLensError as e:
        _fail(e)


@app.command("samples")
def samples_cmd(outdir: Path = typer.Argument(Path("samples"))) -> None:
    """Write BinaryLens's built-in harmless PE/ELF sample files to a folder."""
    for p in write_samples(outdir):
        typer.echo(f"  {p}  ({p.stat().st_size} bytes)")


@app.command("demo")
def demo_cmd(
    ctx: typer.Context, out: Path = typer.Option(Path("binarylens-demo"), "--out", help="Folder for samples and reports.")
) -> None:
    """Build harmless sample files, analyse them and walk through every feature. Nothing is executed."""
    from importlib.resources import files as _res

    out.mkdir(parents=True, exist_ok=True)
    ws = ctx.obj["workspace"] or out / "workspace"
    ctx.obj["workspace"] = ws
    store = Store(ws)
    paths = {p.name: p for p in write_samples(out / "samples")}
    cid = store.create_case("demo")
    ids = {}
    try:
        for name, p in paths.items():
            ids[name] = import_and_analyze(store, cid, p)
        snap_file = out / "demo-osv-snapshot.json"
        snap_file.write_bytes(_res("binarylens").joinpath("demo_advisories.json").read_bytes())
        snap = import_snapshot(store, snap_file)
    except BinaryLensError as e:
        _fail(e)

    def head(t: str) -> None:
        typer.echo(f"\n== {t} " + "=" * max(0, 72 - len(t)))

    typer.echo(
        f"BinaryLens demo: {len(ids)} harmless sample files built and analysed in a separate, "
        "resource-limited worker (nothing was executed)"
    )
    head("1. What each file is")
    rows = []
    for name, aid in ids.items():
        a = store.analysis(aid)
        s = a["result"]["summary"]
        desc = " ".join(str(x) for x in (s.get("class"), s.get("machine"), _kind(s)) if x) or s["format"]
        rows.append([aid, name, a["status"], desc, s.get("libraries", ""), s.get("components", ""), s.get("rule_matches", "")])
    _table(["analysis", "file", "status", "what it is", "libs", "comps", "rules"], rows)
    head("2. Overview of a Windows program")
    _print_view(store.analysis(ids["hello-win64.exe"]), View.overview, False, 50)
    head("3. Hardening indicators of a Linux program")
    _print_view(store.analysis(ids["hello-linux-x64"]), View.mitigations, False, 50)
    head("4. Components from embedded build metadata (Go)")
    go = ids["go-inventory-linux"]
    ctx.invoke(components_cmd, ctx=ctx, analysis=go, as_json=False)
    head(f"5. Offline advisory matching (snapshot {snap['id']}: {snap['records']} records, {len(snap['rejected'])} rejected)")
    for name in ("go-inventory-linux", "rust-tool-win64.exe"):
        typer.echo(f"{name}:")
        ctx.invoke(adv_match, ctx=ctx, analysis=ids[name], as_json=False)
    head("6. Findings and a review that survives re-analysis")
    v2 = ids["hello-win64-v2.exe"]
    review_finding(store, v2, "pe.tls", "ACKNOWLEDGED", "demo: TLS callback is part of the sample")
    review_finding(store, v2, "certificate", "DISMISSED", "demo: placeholder certificate table in a test file")
    again = analyze_artifact(store, store.analysis(v2)["artifact_id"])
    ctx.invoke(findings_cmd, ctx=ctx, analysis=again, as_json=False)
    head("7. A damaged file is reported, not guessed")
    _print_view(store.analysis(ids["broken-section.exe"]), View.diagnostics, False, 50)
    head("8. Compare two versions of the same program")
    _print_compare(compare(store.analysis(ids["hello-win64.exe"]), store.analysis(again)))
    head("9. Files of unknown origin are stored but not parsed")
    unknown_case = store.create_case("unknown origin")
    art = store.import_file(unknown_case, paths["hello-win64.exe"], 64 * 1024 * 1024, origin="unknown")
    try:
        analyze_artifact(store, art)
    except BinaryLensError as e:
        typer.echo(f"  artifact {art}: refused with {e.code} (exit code {e.exit_code})")
        typer.echo(f"  {ISOLATION_NOTE}")
    head("10. Reports")
    view = analysis_view(store, again)
    a = view["analysis"]
    reports = out / "reports"
    write_atomic(reports / "hello-win64-v2.html", export_html(a, False, view))
    write_atomic(reports / "hello-win64-v2.json", json.dumps(export_json(a, False, view), indent=2))
    pdf = None
    try:
        from .pdf import available, build_pdf

        if available():
            pdf = build_pdf(a, view)
            write_atomic(reports / "hello-win64-v2.pdf", pdf)
    except BinaryLensError:
        pdf = None
    gview = analysis_view(store, go)
    write_atomic(reports / "go-inventory.html", export_html(gview["analysis"], False, gview))
    write_atomic(reports / "go-inventory.cdx.json", json.dumps(build_bom(gview["analysis"]), indent=2))
    write_atomic(reports / "hello-win64-v2.bundle.zip", build_bundle(a, view, False, pdf))
    check = verify_bundle(reports / "hello-win64-v2.bundle.zip")
    for p in sorted(reports.iterdir()):
        typer.echo(f"  {p}  ({p.stat().st_size} bytes)")
    typer.echo(f"  bundle verified: {check['files']} files match the manifest")
    head("11. Workspace health")
    ctx.invoke(doctor_cmd, ctx=ctx, as_json=False)
    typer.echo(f"\nWorkspace: {ws}")
    typer.echo(f"Next: binarylens -w {ws} serve   (then open http://127.0.0.1:8765)")


def _kind(s: dict) -> str | None:
    k = s.get("kind")
    return k.split(" ")[0] if isinstance(k, str) else None


# ----------------------------------------------------------------- views ----
def _print_view(a: dict, view: View, as_json: bool, limit: int) -> None:
    r = a["result"]
    if as_json:
        if view == View.overview:
            _out_json(
                {
                    "analysis": a["id"],
                    "name": a["name"],
                    "status": a["status"],
                    "artifact": r["artifact"],
                    "summary": r["summary"],
                    "stages": r["stages"],
                    "result_digest": a["result_digest"],
                }
            )
        elif view == View.strings:
            _out_json((r.get("strings") or {}).get("items", [])[:limit])
        elif view == View.entropy:
            _out_json(r.get("entropy"))
        elif view == View.rules:
            _out_json(r.get("rules"))
        elif view == View.diagnostics:
            _out_json(r["diagnostics"])
        elif view == View.evidence:
            _out_json(r["observations"][:limit])
        else:
            kinds = {
                "sections": ["section"],
                "segments": ["segment"],
                "imports": ["import.library", "import.symbol"],
                "exports": ["export.symbol"],
                "mitigations": ["mitigation", "certificate"],
            }[view.value]
            _out_json([o for o in r["observations"] if o["kind"] in kinds][:limit])
        return

    s = r["summary"]
    if view == View.overview:
        typer.echo(f"Analysis {a['id']}: {a['name']}  [{a['status']}]")
        typer.echo(f"  sha256     {r['artifact']['sha256']}")
        typer.echo(f"  size       {r['artifact']['size_decimal']} bytes")
        headers_ok = any(st["id"] == "headers" and st["status"] in ("COMPLETE", "PARTIAL") for st in r["stages"])
        if s["format"] in ("PE", "ELF") and not headers_ok:
            typer.echo(f"  format     {s['format']} signature found, but the headers could not be read")
        elif s["format"] in ("PE", "ELF"):
            bits = [s.get("class"), s.get("byte_order"), s.get("machine"), s.get("kind"), s.get("subsystem")]
            typer.echo(f"  format     {' / '.join(str(b) for b in bits if b)}")
            typer.echo(f"  entry      {s.get('entry_point')}")
            if s.get("interpreter"):
                typer.echo(f"  interp     {s['interpreter']}")
            if s.get("timestamp"):
                typer.echo(f"  timestamp  {s['timestamp']} (declared)")
            typer.echo(f"  layout     {s['sections']} sections, {s['segments']} segments")
            typer.echo(
                f"  linking    {s['libraries']} libraries, {s['imported_symbols']} imported, "
                f"{s['exported_symbols']} exported symbols"
            )
            mit = ", ".join(f"{m['name']}={m['state']}" for m in _obs(r, "mitigation")[:4])
            typer.echo(f"  hardening  {mit}")
            typer.echo(f"  entropy    {s['file_entropy']} bits/byte   strings {s['strings']}   rule matches {s['rule_matches']}")
        else:
            typer.echo(f"  format     {s['format']} - " + _obs(r, "format")[0]["reason"])
        typer.echo("  stages     " + "  ".join(f"{st['id']}:{st['status'].lower()}" for st in r["stages"]))
        if r["diagnostics"]:
            typer.echo(
                f"  notes      {len(r['diagnostics'])} diagnostic(s): binarylens inspect --analysis {a['id']} --view diagnostics"
            )
    elif view == View.sections:
        secs = _obs(r, "section")
        ent = {e["name"]: e.get("entropy") for e in (r.get("entropy") or {}).get("sections", [])}
        if s["format"] == "PE":
            _table(
                ["#", "name", "rva", "vsize", "file offset", "raw size", "perm", "entropy"],
                [
                    [
                        x["index"],
                        x["name"],
                        hex(x["virtual_address"]),
                        x["virtual_size"],
                        x["raw_offset"],
                        x["raw_size"],
                        x["permissions"],
                        ent.get(x["name"]),
                    ]
                    for x in secs[:limit]
                ],
            )
        else:
            _table(
                ["#", "name", "type", "addr", "offset", "size", "perm", "entropy"],
                [
                    [
                        x["index"],
                        x["name"],
                        x["type"],
                        hex(x["addr"]),
                        x["offset"],
                        x["size"],
                        x["permissions"],
                        ent.get(x["name"]),
                    ]
                    for x in secs[:limit]
                ],
            )
    elif view == View.segments:
        _table(
            ["#", "type", "offset", "vaddr", "filesz", "memsz", "perm"],
            [
                [x["index"], x["type"], x["offset"], hex(x["vaddr"]), x["filesz"], x["memsz"], x["permissions"]]
                for x in _obs(r, "segment")[:limit]
            ],
        )
    elif view == View.imports:
        libs = [x["library"] for x in _obs(r, "import.library")]
        syms = _obs(r, "import.symbol")
        typer.echo("Declared dependencies (nothing was loaded or resolved):")
        for lib in libs:
            names = [x.get("name") or f"#{x['ordinal']}" for x in syms if x.get("library") == lib]
            typer.echo(f"  {lib}" + (f": {', '.join(names[:limit])}" if names else ""))
        loose = [x["name"] for x in syms if not x.get("library")]
        if loose:
            typer.echo(f"  undefined dynamic symbols: {', '.join(loose[:limit])}")
        for x in _obs(r, "elf.interpreter"):
            typer.echo(f"  interpreter: {x['path']}")
    elif view == View.exports:
        _table(["name", "type"], [[x["name"], x["type"]] for x in _obs(r, "export.symbol")[:limit]])
    elif view == View.strings:
        st = r.get("strings") or {"items": [], "count": 0}
        typer.echo(f"{st['count']} strings (min length {st.get('min_length', 4)}); showing {min(limit, st['count'])}")
        _table(["offset", "enc", "text"], [[x["offset"], x["encoding"], x["text"][:100]] for x in st["items"][:limit]])
    elif view == View.entropy:
        e = r.get("entropy")
        if not e:
            typer.echo("entropy not available")
            return
        typer.echo(f"Whole file: {e['file']} bits/byte ({e['window_bytes']}-byte windows)")
        typer.echo("  " + "".join(SPARK[min(8, round(p["entropy"] or 0))] for p in e["windows"][:200]))
        _table(["section", "bytes", "entropy"], [[x["name"], x.get("length", "-"), x["entropy"]] for x in e["sections"]])
        typer.echo(f"  {e['note']}")
    elif view == View.mitigations:
        typer.echo(f"Hardening indicators for {a['name']} (declared in headers, not proven at runtime):")
        _table(["indicator", "state", "note"], [[x["name"], x["state"], x.get("note", "")] for x in _obs(r, "mitigation")])
        for c in _obs(r, "certificate"):
            typer.echo(
                f"  certificate table: {'present' if c.get('present') else 'absent'} (trust {c.get('trust', 'NOT_EVALUATED')})"
            )
    elif view == View.rules:
        rr = r.get("rules") or {"matches": [], "bundle": "-"}
        typer.echo(f"Rule bundle {rr['bundle']}: {len(rr['matches'])} match(es). Matches are observations, not verdicts.")
        for m in rr["matches"]:
            offs = [o for p in m["patterns"].values() for o in p["offsets"]][:5]
            typer.echo(f"  {m['rule']}: {m['description']} (offsets {', '.join(map(str, offs))})")
    elif view == View.diagnostics:
        typer.echo(f"Diagnostics for {a['name']} [{a['status']}]:")
        if not r["diagnostics"]:
            typer.echo("  none")
        for d in r["diagnostics"]:
            typer.echo(f"  [{d['severity']}] {d['stage']}: {d['code']} {d['message']}")
    elif view == View.evidence:
        for o in r["observations"][:limit]:
            spans = ", ".join(f"[{e['offset']}+{e['length']}]" for e in o["evidence"]) or "derived"
            typer.echo(f"  {o['id']}  {o['kind']:<16} {o['state']:<9} {spans}  {json.dumps(o['value'])[:80]}")


def run() -> None:
    app()


if __name__ == "__main__":
    sys.exit(run())
