"""Canonical evidence model (plan C013).

Every byte-based observation carries one or more validated spans into the
artifact. Observation IDs are derived from their canonical content (never from
timestamps), so re-analysing the same bytes with the same profile gives the
same IDs and the same result digest.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import Any

from .errors import LimitExceeded
from .ranges import ByteView, Span

# Observation states: what kind of claim this is.
FACT = "FACT"  # read directly from bytes at the given span
DECLARED = "DECLARED"  # a value the file declares about itself (e.g. a flag); not verified at runtime
HEURISTIC = "HEURISTIC"  # derived pattern or statistic; an observation, not a verdict
UNKNOWN = "UNKNOWN"  # could not be determined; shown explicitly instead of a guess

STATES = {FACT, DECLARED, HEURISTIC, UNKNOWN}

MAX_OBSERVATIONS = 20_000


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode()).hexdigest()


class Collector:
    """Accumulates observations and diagnostics for one analysis."""

    def __init__(self, view: ByteView) -> None:
        self.view = view
        self.observations: list[dict] = []
        self.diagnostics: list[dict] = []
        self._ids: set[str] = set()

    def observe(
        self,
        kind: str,
        value: dict,
        spans: Iterable[Span] = (),
        method: str = "",
        state: str = FACT,
        stage: str = "",
    ) -> str:
        assert state in STATES, state
        span_list = [s.to_json() for s in spans]
        for s in span_list:  # every evidence span must lie inside the artifact
            self.view.span(int(s["offset"]), int(s["length"]))
        body = {"kind": kind, "value": value, "evidence": span_list, "method": method, "state": state}
        oid = "o-" + digest(body)[:16]
        if oid in self._ids:
            return oid
        if len(self.observations) >= MAX_OBSERVATIONS:
            raise LimitExceeded(f"more than {MAX_OBSERVATIONS} observations")
        self._ids.add(oid)
        self.observations.append({"id": oid, "stage": stage, **body})
        return oid

    def diag(self, stage: str, code: str, message: str, severity: str = "warning") -> None:
        if len(self.diagnostics) < 1000:
            self.diagnostics.append({"stage": stage, "code": code, "severity": severity, "message": message[:300]})
