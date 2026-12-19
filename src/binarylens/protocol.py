"""Host side of the worker boundary (light version of plan C015 + S04 envelopes).

The full plan runs the worker in a disposable, network-less VM. This beta runs
it as a separate Python process with a hard timeout and, on Linux/macOS,
resource limits (address space, CPU time, no file writes). Either way the host
treats the worker's output as untrusted: it accepts only a bounded JSON result
whose job ID, nonce, artifact hash/size and every evidence span check out.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

from . import SCHEMA_VERSION
from .analyzer import STAGES
from .errors import AnalysisTimeout, BinaryLensError, ResultInvalid
from .evidence import STATES, digest
from .rules import to_document

DEFAULT_LIMITS = {
    "max_file_bytes": 64 * 1024 * 1024,
    "max_output_bytes": 32 * 1024 * 1024,
    "total_timeout_s": 60,
    "max_memory_bytes": 2 * 1024 * 1024 * 1024,
    "rules_budget_s": 10,
}
STAGE_STATUSES = {"COMPLETE", "PARTIAL", "FAILED", "NOT_AVAILABLE", "NOT_APPLICABLE", "UNSUPPORTED"}
RESULT_KEYS = {
    "schema_version",
    "job_id",
    "nonce",
    "artifact",
    "profile_digest",
    "tool_manifest",
    "summary",
    "stages",
    "observations",
    "diagnostics",
    "strings",
    "entropy",
    "rules",
    "components",
    "details",
}
_PKG_PARENT = str(Path(__file__).resolve().parent.parent)


def profile_for(rules: dict, limits: dict) -> dict:
    from . import __version__

    profile = {"tool_version": __version__, "rules_digest": rules["digest"], "limits": limits}
    return {"config": profile, "digest": digest(profile)}


def build_request(sha256: str, size: int, blob_path: str, rules: dict, limits: dict | None = None) -> dict:
    limits = {**DEFAULT_LIMITS, **(limits or {})}
    prof = profile_for(rules, limits)
    return {
        "schema_version": SCHEMA_VERSION,
        "job_id": "j-" + secrets.token_hex(8),
        "nonce": secrets.token_hex(16),
        "artifact": {"sha256": sha256, "size_decimal": str(size)},
        "profile_digest": prof["digest"],
        "stage_ids": STAGES,
        "limits": limits,
        "blob_path": blob_path,
        "rules": to_document(rules),
    }


def _limit_resources(limits: dict):
    if os.name != "posix":
        return None

    def apply() -> None:  # runs in the child before Python starts
        import resource

        mem = int(limits["max_memory_bytes"])
        cpu = int(limits["total_timeout_s"]) + 1
        for name, value in (("RLIMIT_AS", mem), ("RLIMIT_CPU", cpu), ("RLIMIT_FSIZE", 0), ("RLIMIT_CORE", 0)):
            lim = getattr(resource, name, None)
            if lim is None:
                continue
            try:
                resource.setrlimit(lim, (value, value))
            except (ValueError, OSError):
                pass

    return apply


def run_worker(request: dict) -> dict:
    """Run one analysis in a separate process and return the validated result."""
    limits = request["limits"]
    code = "import sys; sys.path.insert(0, sys.argv[1]); from binarylens.worker import main; raise SystemExit(main())"
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", code, _PKG_PARENT],
            input=json.dumps(request).encode(),
            capture_output=True,
            timeout=limits["total_timeout_s"],
            env=env,
            preexec_fn=_limit_resources(limits),  # noqa: PLW1509 - POSIX only, sets rlimits
        )
    except subprocess.TimeoutExpired as e:
        raise AnalysisTimeout(
            f"worker did not finish within {limits['total_timeout_s']} s",
            "raise total_timeout_s in the profile or try a smaller file",
        ) from e
    out = proc.stdout
    if len(out) > limits["max_output_bytes"]:
        raise ResultInvalid("worker output exceeds max_output_bytes")
    try:
        doc = json.loads(out or b"null")
    except json.JSONDecodeError as e:
        raise ResultInvalid(f"worker output is not JSON (exit {proc.returncode})") from e
    if isinstance(doc, dict) and "worker_error" in doc:
        err = doc["worker_error"]
        raise BinaryLensError(f"worker failed: {err.get('code')}: {str(err.get('message'))[:200]}")
    return validate_result(doc, request)


def _depth(obj, limit: int, d: int = 0) -> None:
    if d > limit:
        raise ResultInvalid("result nesting is too deep")
    if isinstance(obj, dict):
        for v in obj.values():
            _depth(v, limit, d + 1)
    elif isinstance(obj, list):
        for v in obj:
            _depth(v, limit, d + 1)


def validate_result(doc: object, request: dict) -> dict:
    """Reject anything that does not match the request or contains an invalid span."""
    if not isinstance(doc, dict):
        raise ResultInvalid("result is not an object")
    unknown = set(doc) - RESULT_KEYS
    if unknown:
        raise ResultInvalid(f"unknown result fields: {sorted(unknown)[:5]}")
    missing = RESULT_KEYS - set(doc)
    if missing:
        raise ResultInvalid(f"missing result fields: {sorted(missing)[:5]}")
    if doc["schema_version"] != SCHEMA_VERSION:
        raise ResultInvalid("unsupported result schema version")
    if doc["job_id"] != request["job_id"] or doc["nonce"] != request["nonce"]:
        raise ResultInvalid("job ID or nonce does not match the request")
    if doc["artifact"] != request["artifact"] or doc["profile_digest"] != request["profile_digest"]:
        raise ResultInvalid("artifact identity or profile does not match the request")
    _depth(doc, 12)
    size = int(request["artifact"]["size_decimal"])

    def check_span(off: object, length: object) -> None:
        try:
            o, n = int(off), int(length)
        except (TypeError, ValueError) as e:
            raise ResultInvalid("span values must be decimal integers") from e
        if o < 0 or n < 0 or o > size or n > size - o:
            raise ResultInvalid(f"evidence span [{o}, +{n}) lies outside the {size}-byte artifact")

    ids = set()
    for o in doc["observations"]:
        if o.get("id") in ids:
            raise ResultInvalid("duplicate observation ID")
        ids.add(o.get("id"))
        if o.get("state") not in STATES:
            raise ResultInvalid("observation has an unknown state")
        for ev in o.get("evidence", []):
            check_span(ev.get("offset"), ev.get("length"))
    for s in (doc.get("strings") or {}).get("items", []):
        check_span(s["offset"], s["length"])
    stage_ids = [s.get("id") for s in doc["stages"]]
    if stage_ids != STAGES:
        raise ResultInvalid("stage list does not match the requested stages")
    for s in doc["stages"]:
        if s.get("status") not in STAGE_STATUSES:
            raise ResultInvalid(f"unknown stage status {s.get('status')!r}")
    return doc


def result_digest(result: dict) -> str:
    """Digest of the normalized result, excluding run metadata (job ID, nonce, timings)."""
    stable = {k: v for k, v in result.items() if k not in ("job_id", "nonce")}
    stable["stages"] = [{k: v for k, v in s.items() if k != "elapsed_ms"} for s in result["stages"]]
    return digest(stable)
