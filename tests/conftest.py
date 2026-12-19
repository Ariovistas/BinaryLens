from pathlib import Path

import pytest

from binarylens.analyzer import analyze
from binarylens.fixtures import samples
from binarylens.rules import load_rules


@pytest.fixture(scope="session")
def sample_bytes() -> dict[str, bytes]:
    return samples()


@pytest.fixture(scope="session")
def rules() -> dict:
    return load_rules()


@pytest.fixture(scope="session")
def run(rules):
    """Analyse bytes in-process (the worker runs the same function)."""
    import hashlib

    def _run(data: bytes) -> dict:
        req = {
            "job_id": "j-test",
            "nonce": "n" * 32,
            "profile_digest": "p",
            "artifact": {"sha256": hashlib.sha256(data).hexdigest(), "size_decimal": str(len(data))},
        }
        return analyze(data, req, rules)

    return _run


def values(result: dict, kind: str) -> list[dict]:
    return [o["value"] for o in result["observations"] if o["kind"] == kind]


def stage(result: dict, name: str) -> str:
    return next(s["status"] for s in result["stages"] if s["id"] == name)


@pytest.fixture(scope="session")
def demo_store(tmp_path_factory, sample_bytes):
    """A workspace with every sample imported as origin 'own' and analysed once through the worker.

    Returns (store, {sample name: analysis id}). Tests that change the store use their own workspace."""
    from binarylens.protocol import DEFAULT_LIMITS
    from binarylens.service import analyze_artifact, import_snapshot
    from binarylens.store import Store

    home = tmp_path_factory.mktemp("demo-ws")
    s = Store(home)
    case = s.create_case("fixtures")
    ids = {}
    for name, data in sample_bytes.items():
        aid = s.import_bytes(case, name, data, DEFAULT_LIMITS["max_file_bytes"])
        try:
            ids[name] = analyze_artifact(s, aid)
        except Exception:  # unsupported input still gets an analysis row; keep going
            ids[name] = None
    import_snapshot(s, Path(__file__).resolve().parents[1] / "examples" / "advisories" / "demo-osv-snapshot.json")
    yield s, ids
    s.close()


def by_kind(result: dict, kind: str) -> list[dict]:
    return [o for o in result["observations"] if o["kind"] == kind]
