"""Local web workbench (plan C016): server-rendered pages, no JavaScript.

Security posture for a tool that shows bytes from untrusted files:

* Binds to 127.0.0.1 by default; a non-loopback bind needs ``--allow-remote``.
* Every response carries a strict Content-Security-Policy (no scripts at all), ``nosniff``,
  ``frame-ancestors 'none'`` and ``Referrer-Policy: no-referrer``.
* Host header must be an allowed name, which blocks DNS-rebinding.
* Every POST needs a CSRF token (double-submit cookie, compared in constant time) and, when the
  browser sends one, an Origin that matches the host.
* Jinja2 autoescaping is on; sample text is never turned into a link or markup.
* Uploads are size-limited while they stream, and unknown-origin files are stored, not parsed.
"""

from __future__ import annotations

import hmac
import json
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__, charts
from .compare import compare
from .cyclonedx import build_bom
from .errors import BinaryLensError, InvalidArgument, LimitExceeded
from .protocol import DEFAULT_LIMITS
from .ranges import ByteView
from .report import build_bundle, export_html, export_json
from .service import ISOLATION_NOTE, analysis_view, analyze_artifact, import_snapshot, retry_job, review_finding
from .store import Store

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
    from fastapi.staticfiles import StaticFiles
    from fastapi.templating import Jinja2Templates

    HAVE_WEB = True
except ImportError:  # pragma: no cover - only without the [web] extra
    HAVE_WEB = False

HERE = Path(__file__).parent
CSRF_COOKIE = "bl_csrf"
CSP = "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
TABS = [
    "overview",
    "findings",
    "layout",
    "imports",
    "hardening",
    "components",
    "rules",
    "entropy",
    "strings",
    "hex",
    "diagnostics",
    "evidence",
]
LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}


def _obs(result: dict, kind: str) -> list[dict]:
    return [o["value"] for o in result["observations"] if o["kind"] == kind]


def _hexdump(data: bytes, base: int) -> list[dict]:
    rows = []
    for i in range(0, len(data), 16):
        row = data[i : i + 16]
        rows.append(
            {
                "offset": f"{base + i:08x}",
                "hex": " ".join(f"{b:02x}" for b in row),
                "text": "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row),
            }
        )
    return rows


def create_app(home: str | Path | None = None, allowed_hosts: set[str] | None = None, max_upload: int | None = None) -> FastAPI:
    if not HAVE_WEB:
        raise InvalidArgument("the web workbench needs FastAPI and Jinja2", 'install with: pip install "binarylens[web]"')
    home_path = Path(home) if home else None
    Store(home_path).close()  # create / migrate once at start-up
    hosts = {h.lower() for h in (allowed_hosts or set())} | LOOPBACK | {"testserver"}
    limit = max_upload or DEFAULT_LIMITS["max_file_bytes"]

    app = FastAPI(title="BinaryLens", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.globals.update(version=__version__, tabs=TABS)

    def store() -> Store:
        return Store(home_path, reconcile=False)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").lower()
        hostname = host.rsplit(":", 1)[0] if not host.startswith("[") else host.split("]")[0] + "]"
        if hostname not in hosts:
            return PlainTextResponse("host not allowed", status_code=400)
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            if origin and origin != "null" and urlsplit(origin).netloc.lower() != host:
                return PlainTextResponse("cross-origin request refused", status_code=403)
            if origin == "null":
                return PlainTextResponse("cross-origin request refused", status_code=403)
        token = request.cookies.get(CSRF_COOKIE)
        new_token = None
        if not token or len(token) != 43:
            new_token = token = secrets.token_urlsafe(32)
        request.state.csrf = token
        if request.method == "POST":
            form = await request.form()
            sent = form.get("csrf") or ""
            if not isinstance(sent, str) or not hmac.compare_digest(sent, request.cookies.get(CSRF_COOKIE) or "x"):
                return PlainTextResponse("missing or wrong form token; reload the page and try again", status_code=403)
            request.state.form = form
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers.setdefault("Cache-Control", "no-store")
        if new_token:
            response.set_cookie(CSRF_COOKIE, new_token, httponly=True, samesite="strict", path="/")
        return response

    def page(request: Request, name: str, status: int = 200, **ctx) -> HTMLResponse:
        return templates.TemplateResponse(request, name, {"csrf": request.state.csrf, **ctx}, status_code=status)

    def error_page(request: Request, e: BinaryLensError) -> HTMLResponse:
        status = {2: 404 if e.code == "BL_NOT_FOUND" else 400, 3: 422, 4: 422, 5: 409, 6: 500}.get(e.exit_code, 400)
        return page(request, "error.html", status, error=e)

    def back(url: str, msg: str | None = None) -> RedirectResponse:
        return RedirectResponse(url + (("&" if "?" in url else "?") + "msg=" + msg if msg else ""), status_code=303)

    def form(request: Request):
        return request.state.form

    # ------------------------------------------------------------------ pages ---
    @app.get("/healthz")
    def healthz() -> JSONResponse:
        s = store()
        try:
            d = s.doctor()
        finally:
            s.close()
        return JSONResponse({"ok": d["ok"], "schema_version": d["schema_version"], "version": __version__})

    @app.get("/", response_class=HTMLResponse)
    def home_page(request: Request, msg: str | None = None):
        s = store()
        try:
            cases = [dict(r) for r in s.cases()]
            jobs = [dict(r) for r in s.jobs(limit=8)]
            snaps = s.snapshots()
            counts = s.doctor()["counts"]
        finally:
            s.close()
        return page(request, "home.html", cases=cases, jobs=jobs, snaps=snaps, counts=counts, msg=msg)

    @app.post("/cases")
    def create_case(request: Request):
        s = store()
        try:
            cid = s.create_case(str(form(request).get("name") or ""))
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        return back(f"/cases/{cid}", "case created")

    @app.get("/cases/{case_id}", response_class=HTMLResponse)
    def case_page(request: Request, case_id: int, msg: str | None = None):
        s = store()
        try:
            case = dict(s.case(case_id))
            arts = [dict(r) for r in s.artifacts(case_id)]
            analyses = [dict(r) for r in s.analyses(case_id=case_id) if r["result_digest"]]
            audit = [dict(r) for r in s.audit_log(case_id, 15)]
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        return page(
            request,
            "case.html",
            case=case,
            arts=arts,
            analyses=analyses,
            audit=audit,
            msg=msg,
            isolation_note=ISOLATION_NOTE,
            max_upload=limit,
        )

    @app.post("/cases/{case_id}/upload")
    async def upload(request: Request, case_id: int):
        f = form(request)
        up = f.get("file")
        origin = str(f.get("origin") or "own")
        if up is None or not hasattr(up, "read"):
            return error_page(request, InvalidArgument("choose a file to upload"))
        chunks, size = [], 0
        while chunk := await up.read(1 << 20):
            size += len(chunk)
            if size > limit:
                return error_page(request, LimitExceeded(f"file is larger than the {limit}-byte limit"))
            chunks.append(chunk)
        s = store()
        try:
            aid = s.import_bytes(case_id, up.filename or "upload.bin", b"".join(chunks), limit, origin=origin)
            if origin == "own" and f.get("analyze"):
                an = analyze_artifact(s, aid)
                return back(f"/analyses/{an}", "imported and analysed")
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        return back(f"/cases/{case_id}", "imported" + (" (stored only: unknown origin)" if origin != "own" else ""))

    @app.post("/cases/{case_id}/delete")
    def delete_case(request: Request, case_id: int):
        if form(request).get("confirm") != "yes":
            return error_page(request, InvalidArgument("tick the confirmation box to delete this case"))
        s = store()
        try:
            out = s.delete_case(case_id)
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        return back("/", f"case deleted ({out['artifacts']} artifacts, {out['blobs_removed']} blobs removed)")

    @app.post("/artifacts/{artifact_id}/analyze")
    def analyze(request: Request, artifact_id: int):
        s = store()
        try:
            an = analyze_artifact(s, artifact_id)
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        return back(f"/analyses/{an}", "analysed")

    @app.get("/analyses/{analysis_id}", response_class=HTMLResponse)
    def analysis_page(
        request: Request,
        analysis_id: int,
        tab: str = "overview",
        show: int = 0,
        offset: int = 0,
        length: int = 256,
        msg: str | None = None,
    ):
        if tab not in TABS:
            tab = "overview"
        s = store()
        try:
            view = analysis_view(s, analysis_id)
            a = view["analysis"]
            r = a["result"]
            ctx: dict = {}
            if tab == "hex":
                length = max(16, min(length, 4096))
                data = s.read_blob(a["artifact_id"], 0, int(r["artifact"]["size_decimal"]))
                offset = max(0, min(offset, max(len(data) - 1, 0)))
                chunk = ByteView(data).read_at(offset, min(length, len(data) - offset)) if data else b""
                ctx.update(hexrows=_hexdump(chunk, offset), offset=offset, length=length, size=len(data))
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        overlay = ((r.get("details") or {}).get("layout") or {}).get("overlay")
        ent = r.get("entropy") or {}
        svg = {
            "layout": charts.layout_map(int(r["artifact"]["size_decimal"]), _obs(r, "section"), overlay),
            "entropy": charts.entropy_strip(ent.get("windows", [])),
            "hardening": charts.hardening_grid(_obs(r, "mitigation")),
            "reviews": charts.review_bar(view["review_counts"]),
        }
        return page(
            request,
            "analysis.html",
            a=a,
            r=r,
            s=r["summary"],
            view=view,
            tab=tab,
            show=show,
            svg=svg,
            obs=lambda k: _obs(r, k),
            msg=msg,
            json=json,
            **ctx,
        )

    @app.post("/analyses/{analysis_id}/review")
    def review(request: Request, analysis_id: int):
        f = form(request)
        s = store()
        try:
            review_finding(s, analysis_id, str(f.get("key") or ""), str(f.get("state") or ""), str(f.get("reason") or "") or None)
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        return back(f"/analyses/{analysis_id}?tab=findings", "review saved")

    @app.get("/analyses/{analysis_id}/export/{fmt}")
    def export(request: Request, analysis_id: int, fmt: str, strings: int = 0):
        s = store()
        try:
            view = analysis_view(s, analysis_id)
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        a = view["analysis"]
        stem = f"binarylens-analysis-{analysis_id}"
        inc = bool(strings)
        try:
            if fmt == "html":
                body, mt, ext = export_html(a, inc, view).encode(), "text/html; charset=utf-8", "html"
            elif fmt == "json":
                body, mt, ext = json.dumps(export_json(a, inc, view), indent=2).encode(), "application/json", "json"
            elif fmt == "cyclonedx":
                body, mt, ext = json.dumps(build_bom(a), indent=2).encode(), "application/vnd.cyclonedx+json", "cdx.json"
            elif fmt == "pdf":
                from .pdf import build_pdf

                body, mt, ext = build_pdf(a, view, inc), "application/pdf", "pdf"
            elif fmt == "bundle":
                from .pdf import available, build_pdf

                pdf = build_pdf(a, view, inc) if available() else None
                body, mt, ext = build_bundle(a, view, inc, pdf), "application/zip", "zip"
            else:
                return error_page(request, InvalidArgument(f"unknown export format {fmt[:20]!r}"))
        except BinaryLensError as e:
            return error_page(request, e)
        # Always a download, never rendered in this origin.
        return Response(body, media_type=mt, headers={"Content-Disposition": f'attachment; filename="{stem}.{ext}"'})

    @app.get("/compare", response_class=HTMLResponse)
    def compare_page(request: Request, a: int, b: int):
        s = store()
        try:
            out = compare(s.analysis(a), s.analysis(b))
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        areas: dict[str, list] = {}
        for c in out["changes"]:
            areas.setdefault(c["area"], []).append(c)
        return page(request, "compare.html", out=out, areas=areas)

    @app.get("/advisories", response_class=HTMLResponse)
    def advisories_page(request: Request, msg: str | None = None):
        s = store()
        try:
            snaps = s.snapshots()
        finally:
            s.close()
        return page(request, "advisories.html", snaps=snaps, msg=msg)

    @app.post("/advisories")
    async def advisories_upload(request: Request):
        up = form(request).get("file")
        if up is None or not hasattr(up, "read"):
            return error_page(request, InvalidArgument("choose a snapshot file"))
        data = await up.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            return error_page(request, LimitExceeded("snapshot larger than 16 MiB"))
        s = store()
        import tempfile

        try:
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "snapshot.json"
                p.write_bytes(data)
                out = import_snapshot(s, p)
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        return back("/advisories", f"snapshot {out['id']}: {out['records']} records, {len(out['rejected'])} rejected")

    @app.get("/jobs", response_class=HTMLResponse)
    def jobs_page(request: Request, msg: str | None = None):
        s = store()
        try:
            jobs = [dict(r) for r in s.jobs(limit=200)]
        finally:
            s.close()
        return page(request, "jobs.html", jobs=jobs, msg=msg)

    @app.post("/jobs/{job_id}/retry")
    def jobs_retry(request: Request, job_id: int):
        s = store()
        try:
            an = retry_job(s, job_id)
        except BinaryLensError as e:
            return error_page(request, e)
        finally:
            s.close()
        return back(f"/analyses/{an}", "job retried")

    @app.get("/health", response_class=HTMLResponse)
    def health_page(request: Request):
        s = store()
        try:
            d = s.doctor()
            audit = [dict(r) for r in s.audit_log(None, 40)]
        finally:
            s.close()
        return page(request, "health.html", d=d, audit=audit)

    return app


def serve(home: str | Path | None, host: str = "127.0.0.1", port: int = 8765, allow_remote: bool = False) -> None:
    if host not in LOOPBACK and not allow_remote:
        raise InvalidArgument(
            f"refusing to bind {host}: the workbench is meant for this computer only",
            "use --allow-remote only inside a container whose port is published to 127.0.0.1",
        )
    import uvicorn

    wildcard = host in ("0.0.0.0", "::")  # noqa: S104 - only reachable with --allow-remote
    extra = set() if wildcard else {host}
    app = create_app(home, allowed_hosts=extra)
    print(f"BinaryLens workbench on http://{'127.0.0.1' if wildcard else host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="warning", server_header=False)
