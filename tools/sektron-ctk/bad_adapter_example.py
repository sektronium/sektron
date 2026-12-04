#!/usr/bin/env python3
"""Deliberately weak toy adapter (NEGATIVE CONTROL).

Checks digests and non-empty trace, but IGNORES human-gate binding and capability
bypass. Used to prove `run_ctk.py` catches and fails weak verifiers with a root-cause table.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def sha256_obj(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def main() -> None:
    bundle = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    manifest = bundle.get("manifest") or {}
    trace = bundle.get("trace") or []
    if not trace or manifest.get("trace_digest") != sha256_obj(trace):
        print(json.dumps({"verdict": "REJECT", "errors": ["BASIC_CHECK_FAIL"]}))
        sys.exit(1)
    # Deliberately forgets capability, temporal, and human-gate checks!
    print(json.dumps({"verdict": "PASS", "errors": []}))
    sys.exit(0)


if __name__ == "__main__":
    main()
