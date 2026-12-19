"""Reviewable findings and their review state (plan C013).

A *finding* is an observation worth a human look: a rule match, a structural anomaly, a missing
mitigation flag, TLS callbacks, an overlay, a certificate table, an advisory match. Findings are
pointers to evidence, never verdicts; there is no overall "risk score".

Each finding has a stable key (for example ``rule:registry_api_names`` or
``advisory:BLDEMO-2026-0001:pkg:golang/...``) and a digest of its current value. A review is stored
against the key, so it survives re-analysis. If the value behind a reviewed key changes, the
finding shows ``NEEDS_REVIEW`` until someone looks again.
"""

from __future__ import annotations

from .evidence import digest

ATTENTION, NOTICE, INFO = "attention", "notice", "info"


def _f(kind: str, key: str, title: str, detail: str, hint: str, value: object, obs_id: str | None = None) -> dict:
    return {
        "kind": kind,
        "key": key,
        "title": title,
        "detail": detail,
        "hint": hint,
        "value_digest": digest(value)[:32],
        "observation": obs_id,
    }


def findings_for(result: dict, advisories: dict | None = None) -> list[dict]:
    out: list[dict] = []
    for o in result.get("observations", []):
        k, v, oid = o["kind"], o["value"], o["id"]
        if k == "rule.match":
            out.append(
                _f(
                    k,
                    f"rule:{v['rule']}",
                    f"Rule matched: {v['rule']}",
                    v.get("description", ""),
                    NOTICE,
                    {"rule": v["rule"], "patterns": sorted(v.get("patterns", {}))},
                    oid,
                )
            )
        elif k == "structure.anomaly":
            where = v.get("section") or v.get("segment") or ""
            out.append(_f(k, f"anomaly:{v['what']}:{where}", f"Structure: {v['what']}", f"{where}".strip(), ATTENTION, v, oid))
        elif k == "mitigation" and v.get("state") in (
            "NOT_DECLARED",
            "ABSENT",
            "NOT_SEEN",
            "PARTIAL",
            "NONE",
            "EXECUTABLE",
            "NOT_PIE",
        ):
            out.append(
                _f(k, f"mitigation:{v['name']}", f"Hardening flag not set: {v['name']}", f"state {v['state']}", INFO, v, oid)
            )
        elif k == "pe.tls" and v.get("count"):
            out.append(
                _f(k, "pe.tls", f"{v['count']} TLS callback(s)", "code the loader runs before the entry point", NOTICE, v, oid)
            )
        elif k == "pe.overlay":
            out.append(
                _f(
                    k,
                    "pe.overlay",
                    f"Overlay of {v['length']} bytes",
                    f"entropy {v.get('entropy')}",
                    INFO,
                    {"length": v["length"]},
                    oid,
                )
            )
        elif k == "certificate" and v.get("present"):
            out.append(
                _f(
                    k,
                    "certificate",
                    "Certificate table present (trust NOT evaluated)",
                    "presence says nothing about who signed it",
                    INFO,
                    v,
                    oid,
                )
            )
        elif k == "pe.checksum" and v.get("state") == "MISMATCH":
            out.append(_f(k, "pe.checksum", "Declared PE checksum does not match", "common and usually harmless", INFO, v, oid))
        elif k == "pe.rich" and v.get("present") and not v.get("checksum_consistent"):
            out.append(_f(k, "pe.rich", "Rich header checksum is inconsistent", "it may have been edited", NOTICE, v, oid))
    if advisories:
        for r in advisories.get("results", []):
            for a in r.get("advisories", []):
                key = f"advisory:{a['id']}:{r.get('purl') or r['component']}"
                title = f"{a['status']}: {a['id']} affects {r['component']} {r.get('version') or ''}".strip()
                out.append(
                    _f(
                        "advisory",
                        key,
                        title,
                        a.get("summary", ""),
                        ATTENTION if a["status"] == "MATCH" else NOTICE,
                        {"id": a["id"], "status": a["status"], "version": r.get("version")},
                    )
                )
    order = {ATTENTION: 0, NOTICE: 1, INFO: 2}
    out.sort(key=lambda f: (order[f["hint"]], f["key"]))
    return out


def with_reviews(findings: list[dict], reviews: dict[str, dict]) -> list[dict]:
    """Attach the effective review state to each finding."""
    out = []
    for f in findings:
        r = reviews.get(f["key"])
        if r is None:
            state, reason, history = "UNREVIEWED", None, []
        elif r["value_digest"] != f["value_digest"] and r["state"] in ("ACKNOWLEDGED", "DISMISSED"):
            state, reason, history = "NEEDS_REVIEW", f"changed since it was {r['state'].lower()}", r["history"]
        else:
            state, reason, history = r["state"], r["reason"], r["history"]
        out.append({**f, "review": state, "review_reason": reason, "review_history": history})
    return out


def review_counts(findings: list[dict]) -> dict[str, int]:
    counts = {"UNREVIEWED": 0, "ACKNOWLEDGED": 0, "DISMISSED": 0, "NEEDS_REVIEW": 0}
    for f in findings:
        counts[f.get("review", "UNREVIEWED")] += 1
    return counts
