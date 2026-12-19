"""Partial CycloneDX 1.5 export of component evidence (plan C011 / C017).

The document marks its own scope as incomplete (``compositions[].aggregate = incomplete``),
records how each identity was found (Go build info, cargo-auditable, text banner) with a
confidence, and keeps declared linked libraries apart from package identities as properties.
"""

from __future__ import annotations

import re
import uuid

from . import __version__
from .errors import InvalidArgument

CONFIDENCE = {"HIGH": 0.9, "MEDIUM": 0.6, "LOW": 0.3}
PURL_RX = re.compile(r"^pkg:[a-z][a-z0-9.+-]*/[^@\s]+(@[^\s]+)?$")
NAMESPACE = uuid.UUID("6f1d1f4e-7f0c-4d55-9c54-0b1a2c3d4e5f")


def build_bom(analysis: dict) -> dict:
    r = analysis["result"]
    sha = r["artifact"]["sha256"]
    comps = (r.get("components") or {}).get("components", [])
    root_ref = f"artifact-{sha[:16]}"
    summary = r["summary"]
    props = [
        {"name": "binarylens:format", "value": str(summary.get("format"))},
        {"name": "binarylens:analysis-status", "value": analysis["status"]},
        {"name": "binarylens:result-digest", "value": analysis["result_digest"] or ""},
    ]
    for o in r["observations"]:
        if o["kind"] == "import.library":
            props.append({"name": "binarylens:declared-library", "value": o["value"]["library"]})
    bom_components, refs = [], {}
    for i, c in enumerate(comps):
        ref = f"c{i}-{c['name'][:40]}"
        refs[c.get("index", i)] = ref
        item: dict = {
            "type": "library",
            "bom-ref": ref,
            "name": c["name"],
            "purl": c["purl"],
            "evidence": {
                "identity": {
                    "field": "purl",
                    "confidence": CONFIDENCE[c["confidence"]],
                    "methods": [
                        {
                            "technique": "binary-analysis",
                            "confidence": CONFIDENCE[c["confidence"]],
                            "value": f"{c['method']} at byte offset {e['offset']}",
                        }
                        for e in c["evidence"][:4]
                    ],
                },
                "occurrences": [
                    {"location": f"{analysis['name']}#offset={e['offset']},length={e['length']}"} for e in c["evidence"][:4]
                ],
            },
            "properties": [
                {"name": "binarylens:ecosystem", "value": c["ecosystem"]},
                {"name": "binarylens:role", "value": c["role"]},
            ],
        }
        if c.get("version"):
            item["version"] = c["version"]
        if c.get("hash", "").startswith("h1:"):
            item["properties"].append({"name": "binarylens:go-sum", "value": c["hash"]})
        bom_components.append(item)
    deps = []
    direct = [refs[c.get("index", i)] for i, c in enumerate(comps) if c["role"] != "main"]
    deps.append({"ref": root_ref, "dependsOn": sorted(direct)})
    for i, c in enumerate(comps):
        if c.get("depends_on"):
            deps.append({"ref": refs[c.get("index", i)], "dependsOn": sorted(refs[d] for d in c["depends_on"] if d in refs)})
    serial = uuid.uuid5(NAMESPACE, f"{sha}:{analysis['result_digest']}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": analysis["completed_at"],
            "tools": {"components": [{"type": "application", "name": "binarylens", "version": __version__}]},
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": analysis["name"],
                "hashes": [{"alg": "SHA-256", "content": sha}],
                "properties": props,
            },
            "properties": [{"name": "binarylens:scope", "value": "partial; binary evidence only"}],
        },
        "components": bom_components,
        "dependencies": deps,
        "compositions": [{"aggregate": "incomplete", "assemblies": [root_ref]}],
    }


def validate_bom(bom: dict) -> None:
    """Structural check of the fields BinaryLens writes, against CycloneDX 1.5 rules."""

    def need(cond: bool, msg: str) -> None:
        if not cond:
            raise InvalidArgument(f"CycloneDX document invalid: {msg}")

    need(bom.get("bomFormat") == "CycloneDX", "bomFormat")
    need(bom.get("specVersion") == "1.5", "specVersion")
    need(re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", bom.get("serialNumber", "")) is not None, "serialNumber")
    need(isinstance(bom.get("version"), int) and bom["version"] >= 1, "version")
    refs = {bom["metadata"]["component"]["bom-ref"]}
    for c in bom.get("components", []):
        need(c.get("type") in {"library", "application", "framework", "file"}, "component type")
        need(isinstance(c.get("name"), str) and c["name"], "component name")
        need(PURL_RX.match(c.get("purl", "")) is not None, f"purl {c.get('purl')!r}")
        need(c["bom-ref"] not in refs, "duplicate bom-ref")
        refs.add(c["bom-ref"])
        conf = c["evidence"]["identity"]["confidence"]
        need(0 <= conf <= 1, "confidence range")
    for d in bom.get("dependencies", []):
        need(d["ref"] in refs and all(x in refs for x in d["dependsOn"]), "dependency refs")
    need(all(c["aggregate"] in {"complete", "incomplete", "unknown"} for c in bom["compositions"]), "aggregate")
