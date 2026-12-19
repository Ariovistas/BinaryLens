import copy
import hashlib

import pytest

from binarylens.errors import ResultInvalid
from binarylens.protocol import build_request, result_digest, run_worker, validate_result
from binarylens.rules import load_rules


@pytest.fixture()
def staged(tmp_path, sample_bytes):
    data = sample_bytes["hello-linux-x64"]
    p = tmp_path / "blob"
    p.write_bytes(data)
    rules = load_rules()
    return lambda: build_request(hashlib.sha256(data).hexdigest(), len(data), str(p), rules)


@pytest.mark.tid("T049")
def test_worker_process_round_trip_is_deterministic(staged):
    r1, r2 = run_worker(staged()), run_worker(staged())
    assert r1["job_id"] != r2["job_id"]
    assert result_digest(r1) == result_digest(r2)  # same bytes + profile -> same normalized result
    assert [o["id"] for o in r1["observations"]] == [o["id"] for o in r2["observations"]]


@pytest.mark.tid("T038", "T045")
def test_host_rejects_mismatched_or_out_of_bounds_results(staged):
    req = staged()
    good = run_worker(req)
    bad_nonce = dict(good, nonce="0" * 32)
    bad_span = copy.deepcopy(good)
    bad_span["observations"][1]["evidence"] = [{"offset": "10", "length": "999999"}]
    extra = dict(good, surprise=True)
    dup = copy.deepcopy(good)
    dup["observations"].append(dup["observations"][0])
    bad_stage = copy.deepcopy(good)
    bad_stage["stages"][0]["status"] = "SAFE"
    for doc in (bad_nonce, bad_span, extra, dup, bad_stage, [], None):
        with pytest.raises(ResultInvalid):
            validate_result(doc, req)
    assert validate_result(good, req) is good
