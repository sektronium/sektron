#!/usr/bin/env python3
"""Fail-closed traceability verifier: checks every row in docs/TRACEABILITY.md
resolves to a real file and symbol on disk."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs/TRACEABILITY.md"
ROW_RE = re.compile(
    r"^\|\s*(REQ-[A-Z]+-\d+)\s*\|\s*`([^`]+)`\s*\|\s*(Must|Should|Could)\s*\|\s*([^|]+)\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|$"
)


def main() -> None:
    if not MATRIX.exists():
        sys.exit("[traceability] ERROR: docs/TRACEABILITY.md missing")
    rows = []
    seen_ids: set[str] = set()
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        m = ROW_RE.match(line.strip())
        if not m:
            continue
        req_id, comp, prio, _desc, rel_file, sym = m.groups()
        if req_id in seen_ids:
            sys.exit(f"[traceability] ERROR: duplicate requirement ID {req_id}")
        seen_ids.add(req_id)
        fpath = ROOT / rel_file
        if not fpath.is_file():
            sys.exit(f"[traceability] ERROR: {req_id} points to missing file {rel_file}")
        content = fpath.read_text(encoding="utf-8")
        if not re.search(rf"\b(?:fn|def)\s+{re.escape(sym)}\b", content):
            sys.exit(f"[traceability] ERROR: {req_id} symbol '{sym}' not found in {rel_file}")
        rows.append((req_id, comp, prio))

    if len(rows) < 11:
        sys.exit(f"[traceability] ERROR: expected >= 11 traced requirements, found {len(rows)}")
    print(f"[OK] Traceability verified: {len(rows)}/{len(rows)} requirements mapped to live code/tests.")


if __name__ == "__main__":
    main()
