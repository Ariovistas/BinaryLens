"""Offline advisory matching against an imported OSV snapshot (plan C012).

BinaryLens never contacts an advisory service. You import a snapshot file (OSV JSON records, for
example exported from osv.dev for the ecosystems you care about) and the tool matches the
components it found against that snapshot only.

Every component gets exactly one of these outcomes per snapshot:

* ``MATCH``: the component's exact version falls inside an advisory's affected range.
* ``NO_MATCH_IN_SNAPSHOT``: no advisory in *this snapshot* affects that version. This is not a
  statement that the component is safe; the snapshot may be old or incomplete.
* ``UNKNOWN``: an advisory names the package but its range cannot be evaluated (for example a
  ``GIT`` commit range, or a version string that does not parse).
* ``NOT_RUN``: the component has no version, or its ecosystem is not supported for matching.

Withdrawn advisories are kept apart and never counted as matches. A snapshot older than the stale
threshold produces a visible warning.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from pathlib import Path

from .errors import InvalidArgument, LimitExceeded
from .evidence import digest

MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 200_000
MAX_EVENTS = 256
STALE_DAYS = 30
SUPPORTED = {"Go": "Go", "crates.io": "crates.io"}  # component ecosystem -> OSV ecosystem
_ID = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{1,79}$")
_SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$"
)


# ---------------------------------------------------------------- versions --
class SemVer:
    """SemVer 2.0.0 precedence (build metadata ignored). Go's leading ``v`` and ``+incompatible`` are accepted."""

    __slots__ = ("core", "pre", "text")

    def __init__(self, text: str) -> None:
        t = text.strip()
        if t.endswith("+incompatible"):
            t = t[: -len("+incompatible")]
        m = _SEMVER.match(t)
        if not m:
            raise ValueError(f"not a semantic version: {text!r}")
        self.text = text
        self.core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        self.pre = tuple(m.group(4).split(".")) if m.group(4) else ()

    @staticmethod
    def _pre_key(ids: tuple) -> tuple:
        out = []
        for i in ids:
            out.append((0, int(i), "") if i.isdigit() else (1, 0, i))
        return tuple(out)

    def key(self) -> tuple:
        # a version without pre-release ranks above any pre-release of the same core
        return (self.core, 1 if not self.pre else 0, self._pre_key(self.pre))

    def __lt__(self, other: SemVer) -> bool:
        return self.key() < other.key()

    def __le__(self, other: SemVer) -> bool:
        return self.key() <= other.key()

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SemVer) and self.key() == other.key()

    def __hash__(self) -> int:
        return hash(self.key())

    def __repr__(self) -> str:
        return f"SemVer({self.text!r})"


def parse_version(text: str | None) -> SemVer | None:
    if not text or text == "0":
        return None
    try:
        return SemVer(text)
    except ValueError:
        return None


def in_range(version: SemVer, events: list[dict]) -> bool:
    """OSV range evaluation: walk events in version order; introduced opens, fixed/last_affected closes."""

    def ev_key(e: dict) -> tuple:
        ((k, v),) = e.items()
        if k == "introduced" and v == "0":
            return (((-1, -1, -1), 0, ()), 0)
        sv = SemVer(v)
        return (sv.key(), {"introduced": 0, "last_affected": 1, "fixed": 2, "limit": 3}[k])

    affected = False
    for e in sorted(events, key=ev_key):
        ((k, v),) = e.items()
        if k == "introduced":
            if v == "0" or SemVer(v) <= version:
                affected = True
        elif k == "fixed":
            if SemVer(v) <= version:
                affected = False
        elif (k == "last_affected" and SemVer(v) < version) or (k == "limit" and SemVer(v) <= version):
            affected = False
    return affected


# ---------------------------------------------------------------- snapshot --
def _check_record(r: object) -> dict:
    if not isinstance(r, dict):
        raise ValueError("record is not an object")
    rid = r.get("id")
    if not isinstance(rid, str) or not _ID.match(rid):
        raise ValueError("missing or malformed id")
    affected = r.get("affected")
    if not isinstance(affected, list) or not affected or len(affected) > 500:
        raise ValueError(f"{rid}: affected must be a non-empty list")
    clean_aff = []
    for a in affected:
        pkg = a.get("package") if isinstance(a, dict) else None
        if not isinstance(pkg, dict) or not isinstance(pkg.get("ecosystem"), str) or not isinstance(pkg.get("name"), str):
            raise ValueError(f"{rid}: affected entry has no package ecosystem/name")
        ranges = []
        for rg in a.get("ranges", []) or []:
            if not isinstance(rg, dict) or rg.get("type") not in ("SEMVER", "ECOSYSTEM", "GIT"):
                raise ValueError(f"{rid}: range type must be SEMVER, ECOSYSTEM or GIT")
            events = rg.get("events")
            if not isinstance(events, list) or not events or len(events) > MAX_EVENTS:
                raise ValueError(f"{rid}: range has no events")
            for e in events:
                if (
                    not isinstance(e, dict)
                    or len(e) != 1
                    or next(iter(e)) not in ("introduced", "fixed", "last_affected", "limit")
                    or not isinstance(next(iter(e.values())), str)
                ):
                    raise ValueError(f"{rid}: malformed range event")
            ranges.append({"type": rg["type"], "events": [dict(e) for e in events]})
        versions = [v for v in (a.get("versions") or []) if isinstance(v, str)][:5000]
        if not ranges and not versions:
            raise ValueError(f"{rid}: affected entry has neither ranges nor versions")
        clean_aff.append(
            {"package": {"ecosystem": pkg["ecosystem"][:40], "name": pkg["name"][:300]}, "ranges": ranges, "versions": versions}
        )
    sev = r.get("database_specific", {}).get("severity") if isinstance(r.get("database_specific"), dict) else None
    return {
        "id": rid,
        "summary": str(r.get("summary", ""))[:300],
        "aliases": [a for a in (r.get("aliases") or []) if isinstance(a, str)][:20],
        "modified": str(r.get("modified", ""))[:40],
        "published": str(r.get("published", ""))[:40],
        "withdrawn": str(r["withdrawn"])[:40] if r.get("withdrawn") else None,
        "severity": str(sev)[:20] if sev else None,
        "affected": clean_aff,
    }


def load_snapshot(path: str | Path) -> dict:
    """Read and validate a snapshot. Malformed records are rejected one by one and counted."""
    p = Path(path)
    try:
        if p.stat().st_size > MAX_SNAPSHOT_BYTES:
            raise LimitExceeded("advisory snapshot is larger than 64 MiB")
        doc = json.loads(p.read_bytes())
    except OSError as e:
        raise InvalidArgument(f"cannot read advisory snapshot: {e.strerror}") from e
    except json.JSONDecodeError as e:
        raise InvalidArgument(f"advisory snapshot is not valid JSON: {e.msg}") from e
    return validate_snapshot(doc, p.name)


def validate_snapshot(doc: object, filename: str = "snapshot.json") -> dict:
    if isinstance(doc, list):
        doc = {"advisories": doc}
    if not isinstance(doc, dict) or not isinstance(doc.get("advisories"), list):
        raise InvalidArgument("advisory snapshot needs an 'advisories' list of OSV records")
    raw = doc["advisories"]
    if len(raw) > MAX_RECORDS:
        raise LimitExceeded(f"advisory snapshot has more than {MAX_RECORDS} records")
    records, rejected, seen = [], [], set()
    for i, r in enumerate(raw):
        try:
            rec = _check_record(r)
            if rec["id"] in seen:
                raise ValueError(f"{rec['id']}: duplicate id")
            seen.add(rec["id"])
            records.append(rec)
        except (ValueError, AttributeError, TypeError) as e:
            rejected.append({"index": i, "reason": str(e)[:200]})
    fetched = str(doc.get("fetched_at", ""))[:40] or None
    meta = {
        "source": str(doc.get("source", "unspecified"))[:200],
        "fetched_at": fetched,
        "license": str(doc.get("license", ""))[:100] or None,
        "filename": filename[:200],
        "note": str(doc.get("note", ""))[:300] or None,
    }
    snap = {"meta": meta, "records": records, "rejected": rejected}
    snap["digest"] = digest({"meta": meta, "records": records})
    return snap


def snapshot_age_days(fetched_at: str | None, now: _dt.datetime | None = None) -> int | None:
    if not fetched_at:
        return None
    try:
        t = _dt.datetime.fromisoformat(fetched_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=_dt.UTC)
    now = now or _dt.datetime.now(_dt.UTC)
    return max(0, (now - t).days)


# ---------------------------------------------------------------- matching --
def _norm_name(ecosystem: str, name: str) -> str:
    return name.lower() if ecosystem == "crates.io" else name


def match_components(
    components: list[dict], snapshot: dict, now: _dt.datetime | None = None, stale_days: int = STALE_DAYS
) -> dict:
    index: dict[tuple[str, str], list[tuple[dict, dict]]] = {}
    for rec in snapshot["records"]:
        for aff in rec["affected"]:
            eco = aff["package"]["ecosystem"]
            index.setdefault((eco, _norm_name(eco, aff["package"]["name"])), []).append((rec, aff))

    results, withdrawn = [], []
    counts = {"MATCH": 0, "NO_MATCH_IN_SNAPSHOT": 0, "UNKNOWN": 0, "NOT_RUN": 0}
    for comp in components:
        eco = SUPPORTED.get(comp.get("ecosystem", ""))
        base = {
            "component": comp["name"],
            "version": comp.get("version"),
            "purl": comp.get("purl"),
            "ecosystem": comp.get("ecosystem"),
        }
        if eco is None:
            results.append({**base, "outcome": "NOT_RUN", "reason": "ecosystem not supported for matching", "advisories": []})
            counts["NOT_RUN"] += 1
            continue
        if not comp.get("version"):
            results.append({**base, "outcome": "NOT_RUN", "reason": "component has no version", "advisories": []})
            counts["NOT_RUN"] += 1
            continue
        version = parse_version(comp["version"])
        hits, unknown = [], []
        for rec, aff in index.get((eco, _norm_name(eco, comp["name"])), []):
            if rec["withdrawn"]:
                withdrawn.append({"id": rec["id"], "component": comp["name"], "withdrawn": rec["withdrawn"]})
                continue
            entry = {
                "id": rec["id"],
                "summary": rec["summary"],
                "aliases": rec["aliases"],
                "severity": rec["severity"],
                "fixed": sorted({e["fixed"] for rg in aff["ranges"] for e in rg["events"] if "fixed" in e}),
            }
            if comp["version"] in aff["versions"] or comp["version"].lstrip("v") in aff["versions"]:
                hits.append({**entry, "status": "MATCH", "why": "version is listed in the advisory"})
                continue
            if version is None:
                unknown.append({**entry, "status": "UNKNOWN", "why": "component version does not parse as SemVer"})
                continue
            decided = False
            for rg in aff["ranges"]:
                if rg["type"] == "GIT":
                    continue
                try:
                    if in_range(version, rg["events"]):
                        hits.append({**entry, "status": "MATCH", "why": f"{rg['type']} range"})
                        decided = True
                        break
                except ValueError:
                    unknown.append({**entry, "status": "UNKNOWN", "why": "advisory range has a version that does not parse"})
                    decided = True
                    break
            else:
                if (
                    not decided
                    and any(rg["type"] == "GIT" for rg in aff["ranges"])
                    and not any(rg["type"] != "GIT" for rg in aff["ranges"])
                    and not aff["versions"]
                ):
                    unknown.append(
                        {
                            **entry,
                            "status": "UNKNOWN",
                            "why": "only a GIT commit range is given; a version cannot be placed on it",
                        }
                    )
        if hits:
            outcome = "MATCH"
        elif unknown:
            outcome = "UNKNOWN"
        else:
            outcome = "NO_MATCH_IN_SNAPSHOT"
        counts[outcome] += 1
        results.append({**base, "outcome": outcome, "advisories": hits + unknown})

    age = snapshot_age_days(snapshot["meta"].get("fetched_at"), now)
    warnings = []
    if age is None:
        warnings.append("snapshot has no fetch date; its age is unknown")
    elif age > stale_days:
        warnings.append(f"snapshot is {age} days old (stale after {stale_days}); newer advisories are not included")
    if snapshot.get("rejected"):
        warnings.append(f"{len(snapshot['rejected'])} malformed record(s) were rejected at import")
    return {
        "snapshot": {**snapshot["meta"], "digest": snapshot["digest"], "records": len(snapshot["records"]), "age_days": age},
        "counts": counts,
        "results": results,
        "withdrawn": withdrawn,
        "warnings": warnings,
        "note": "NO_MATCH_IN_SNAPSHOT means no advisory in this snapshot applies; it is not a safety verdict",
    }
