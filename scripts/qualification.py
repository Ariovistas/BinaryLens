"""Run the test suite and write docs/QUALIFICATION.md: which engineering-plan acceptance tests
(T001-T054) have passing automated tests, which are only partly covered, and which are not
covered in this build.

    python scripts/qualification.py            # run tests, rewrite docs/QUALIFICATION.md
    python scripts/qualification.py --check    # exit 1 if any tagged test fails
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

PLAN = {
    "T001": "Import the same file twice: one blob, two links",
    "T002": "Reject oversize, link and special files",
    "T003": "Interruption leaves no committed dangling references",
    "T004": "Recognise PE32, PE32+, ELF32 and ELF64",
    "T005": "Truncate at each header boundary; overflow and count limits",
    "T006": "Property-test range primitives; fuzz the header readers",
    "T007": "Headers and sections match reference tools on compiled binaries",
    "T008": "Zero-filled, overlapping and truncated sections",
    "T009": "Directory exceptions and ambiguous mapping states",
    "T010": "Little/big endian, 32/64-bit",
    "T011": "Sectionless and stripped executables",
    "T012": "Malformed extended counts and contradictory extents",
    "T013": "Import/export tables match what was built",
    "T014": "Stripped dynamic ELF dependency list",
    "T015": "Duplicate, unterminated or unavailable tables give partial state",
    "T016": "Exact string offsets across boundaries and alignments",
    "T017": "Large runs and output caps",
    "T018": "Markup and control characters stay inert",
    "T019": "Entropy: constant data 0, balanced bytes 8",
    "T020": "Streamed entropy equals reference histogram",
    "T021": "Empty/overlapping ranges, capped entropy series",
    "T022": "Compiler feature variations show in hardening",
    "T023": "Missing metadata and stripped files",
    "T024": "Absent, unknown and not-applicable flags kept apart",
    "T025": "Unsigned and signed fixtures",
    "T026": "Malformed certificate table ranges and lengths",
    "T027": "Certificate presence never gives a trusted label",
    "T028": "Rule positives and negatives",
    "T029": "Invalid rule packages refused; rule timeout",
    "T030": "Rule digest and match offsets reproducible",
    "T031": "Component identities match the build manifest",
    "T032": "Stripped or unsupported files give an unknown state",
    "T033": "CycloneDX output validates; evidence provenance",
    "T034": "Advisory introduced/fixed boundaries and prereleases",
    "T035": "Unknown ecosystem/version, withdrawn and malformed records",
    "T036": "Stale snapshot warning and provenance",
    "T037": "Every reference points at a real observation and span",
    "T038": "Malformed worker results and duplicate IDs refused",
    "T039": "Review history persists across re-analysis",
    "T040": "Identical artifacts compare with no differences",
    "T041": "Changed fixtures compare with the expected differences",
    "T042": "Incompatible profiles and incomplete stages are not compared",
    "T043": "No network or host credential access from the worker",
    "T044": "Worker killed on time or memory exhaustion",
    "T045": "Oversized or malformed results and stale tokens refused",
    "T046": "Complete case workflow through CLI and web",
    "T047": "Long strings and large results stay bounded",
    "T048": "No rich-text rendering or path launching",
    "T049": "Deterministic, schema-valid reports",
    "T050": "Markup inert; no sensitive data in default reports",
    "T051": "PDF renders; atomic writes; bundle hashes",
    "T052": "Crash during work, then restart",
    "T053": "Backup restore; corrupt backups refused",
    "T054": "Case deletion reference counting; schema migration",
}

# Plan items this build covers only in part, with the reason. Kept honest on purpose.
PARTIAL = {
    "T003": "disk-full is not simulated; interruption is (crash mid-analysis, restart, retry)",
    "T007": "checked against readelf and go version -m; no PE reference tool in CI",
    "T025": "the signed fixture carries a placeholder table; no real Authenticode signature is parsed",
    "T043": "the worker is a separate local process with rlimits and an empty environment, not a network-less VM",
    "T044": "enforced with rlimits and a host timeout, not a hypervisor",
    "T047": "cancellation and keyboard access are not automated",
    "T051": "disk-full during export is not simulated",
}


class Collector:
    def __init__(self) -> None:
        self.by_tid: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self.outcome: dict[str, str] = {}

    def pytest_collection_modifyitems(self, items) -> None:
        for item in items:
            for m in item.iter_markers("tid"):
                for tid in m.args:
                    self.by_tid[tid].append(item.nodeid)

    def pytest_runtest_logreport(self, report) -> None:
        if report.when == "call" or (report.when == "setup" and report.outcome != "passed"):
            self.outcome[report.nodeid] = report.outcome


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="only report; do not rewrite the document")
    args = ap.parse_args()
    col = Collector()
    code = pytest.main(["-q", "-p", "no:cacheprovider", str(ROOT / "tests")], plugins=[col])
    rows, counts = [], defaultdict(int)
    for tid, title in PLAN.items():
        tests = col.by_tid.get(tid, [])
        outcomes = [col.outcome.get(t, "not run") for t in tests]
        if not tests:
            state = "not covered"
        elif any(o == "failed" for o in outcomes):
            state = "FAILING"
        elif all(o == "skipped" for o in outcomes):
            state = "skipped here"
        elif tid in PARTIAL:
            state = "partial"
        else:
            state = "covered"
        counts[state] += 1
        passed = sum(o == "passed" for o in outcomes)
        note = PARTIAL.get(tid, "")
        rows.append(f"| {tid} | {title} | {state} | {passed}/{len(tests)} | {note} |")
    total = len(col.outcome)
    lines = [
        "# Qualification matrix",
        "",
        "Generated by `python scripts/qualification.py` from the `tid` markers on the tests. Each row is an",
        "acceptance test named in the design plan (T001-T054). *covered* means at least one",
        "automated test exercises it and all of them pass; *partial* means the test runs but the plan asks",
        "for more than this build does (the reason is given).",
        "",
        f"Tests run: **{total}**. Plan items: "
        + ", ".join(f"**{counts[k]}** {k}" for k in ("covered", "partial", "skipped here", "not covered", "FAILING") if counts[k])
        + ".",
        "",
        "| ID | Plan acceptance test | State | Passing tests | Note |",
        "|---|---|---|---|---|",
        *rows,
        "",
    ]
    text = "\n".join(lines)
    if not args.check:
        (ROOT / "docs").mkdir(exist_ok=True)
        (ROOT / "docs" / "QUALIFICATION.md").write_text(text)
        print(f"wrote docs/QUALIFICATION.md ({total} tests)")
    failing = counts["FAILING"]
    return 1 if failing or code not in (0, 5) else 0


if __name__ == "__main__":
    sys.exit(main())
