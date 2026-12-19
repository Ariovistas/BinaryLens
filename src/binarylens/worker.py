"""Analysis worker entry point.

The host starts this in a separate, resource-limited Python process. It reads a
request envelope (JSON) on stdin, reads the staged read-only blob the host
names, runs the static pipeline and writes one bounded result envelope to
stdout. It never executes the sample and has no network code.
"""

from __future__ import annotations

import json
import sys

from .analyzer import analyze
from .errors import BinaryLensError
from .rules import validate_rules


def main() -> int:
    try:
        req = json.loads(sys.stdin.read(4 * 1024 * 1024))
        limit = int(req["limits"]["max_file_bytes"])
        with open(req["blob_path"], "rb") as fh:
            data = fh.read(limit + 1)
        if len(data) > limit:
            raise BinaryLensError("sample is larger than max_file_bytes")
        rules = validate_rules(req["rules"])
        result = analyze(data, req, rules)
        sys.stdout.write(json.dumps(result, separators=(",", ":")))
        return 0
    except BinaryLensError as e:
        sys.stdout.write(json.dumps({"worker_error": e.to_dict()}))
        return 1
    except Exception as e:  # report the type only; never echo sample-derived text
        sys.stdout.write(json.dumps({"worker_error": {"code": "BL_WORKER", "message": type(e).__name__}}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
