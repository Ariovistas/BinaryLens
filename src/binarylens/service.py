"""Application service: intake -> job -> worker -> validation -> store, plus views used by the CLI,
the web workbench and the report writers."""

from __future__ import annotations

from pathlib import Path

from .errors import BinaryLensError, InvalidArgument, IsolationRequired, NotFound
from .findings import findings_for, review_counts, with_reviews
from .osv import load_snapshot, match_components
from .protocol import DEFAULT_LIMITS, build_request, result_digest, run_worker
from .rules import load_rules
from .store import Store

ISOLATION_NOTE = (
    "This build analyses files only in a separate, resource-limited process. The design plan "
    "requires a disposable, network-less VM before files of unknown origin may be parsed, so "
    "unknown-origin artifacts are kept as hash and size only. Import files you built or trust "
    "with origin 'own'."
)


def analyze_artifact(
    store: Store, artifact_id: int, rules_path: str | Path | None = None, limits: dict | None = None, job_id: int | None = None
) -> int:
    art = store.artifact(artifact_id)
    job_id = job_id or store.create_job(artifact_id)
    if art["origin"] != "own":
        store.update_job(job_id, "REFUSED", error="BL_ISOLATION_REQUIRED")
        with store.db:
            store._audit("analysis.refused", str(artifact_id), art["case_id"], {"origin": art["origin"]})
        raise IsolationRequired(
            "analysis refused: this artifact's origin is 'unknown' and no VM worker is enrolled", ISOLATION_NOTE
        )
    rules = load_rules(rules_path)
    try:
        blob = store.blob_path(artifact_id)  # re-verifies the blob hash first
    except BinaryLensError as e:
        store.update_job(job_id, "FAILED", error=e.code, attempt=True)
        raise
    req = build_request(art["blob_sha256"], art["size_bytes"], str(blob.resolve()), rules, limits)
    store.update_job(job_id, "RUNNING", attempt=True)
    analysis_id = store.start_analysis(artifact_id, req["profile_digest"], job_id)
    try:
        result = run_worker(req)
    except BinaryLensError as e:
        store.fail_analysis(analysis_id, e.code)
        store.update_job(job_id, "FAILED", error=e.code, analysis_id=analysis_id)
        raise
    store.finish_analysis(analysis_id, result, result_digest(result))
    store.update_job(job_id, "DONE", analysis_id=analysis_id)
    return analysis_id


def retry_job(store: Store, job_id: int, rules_path: str | Path | None = None) -> int:
    job = store.job(job_id)
    if job["status"] not in ("FAILED", "INTERRUPTED", "QUEUED"):
        raise InvalidArgument(f"job {job_id} is {job['status']}; only FAILED, INTERRUPTED or QUEUED jobs can be retried")
    return analyze_artifact(store, job["artifact_id"], rules_path, job_id=job_id)


def import_and_analyze(
    store: Store, case_id: int, path: str | Path, rules_path: str | Path | None = None, origin: str = "own"
) -> int:
    artifact_id = store.import_file(case_id, path, DEFAULT_LIMITS["max_file_bytes"], origin=origin)
    return analyze_artifact(store, artifact_id, rules_path)


def import_snapshot(store: Store, path: str | Path) -> dict:
    snap = load_snapshot(path)
    sid, new = store.add_snapshot(snap)
    return {
        "id": sid,
        "new": new,
        "digest": snap["digest"],
        "records": len(snap["records"]),
        "rejected": snap["rejected"],
        "meta": snap["meta"],
    }


def advisories_for(store: Store, analysis: dict, snapshot_id: int | None = None) -> dict | None:
    snap = store.snapshot(snapshot_id)
    if snap is None:
        return None
    comps = (analysis["result"].get("components") or {}).get("components", [])
    return match_components(comps, snap)


def analysis_view(store: Store, analysis_id: int) -> dict:
    """Everything a page or report needs about one analysis, with reviews applied."""
    a = store.analysis(analysis_id)
    adv = advisories_for(store, a)
    found = with_reviews(findings_for(a["result"], adv), store.reviews(a["artifact_id"]))
    return {"analysis": a, "advisories": adv, "findings": found, "review_counts": review_counts(found)}


def review_finding(store: Store, analysis_id: int, key: str, state: str, reason: str | None = None) -> None:
    view = analysis_view(store, analysis_id)
    f = next((x for x in view["findings"] if x["key"] == key), None)
    if f is None:
        raise NotFound(
            f"analysis {analysis_id} has no finding with key {key[:80]!r}", "list keys with: binarylens findings --analysis N"
        )
    store.set_review(view["analysis"]["artifact_id"], key, state, f["value_digest"], reason, analysis_id)
