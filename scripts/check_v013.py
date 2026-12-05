#!/usr/bin/env python3
"""Executable acceptance check for sektron v0.1.3 (version alignment + invariants)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET_VERSION = "0.1.3"


def must(cond: bool, msg: str) -> None:
    if not cond:
        sys.exit(f"[check_v013] FAIL: {msg}")


def main() -> None:
    cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    must(f'version = "{TARGET_VERSION}"' in cargo, "Cargo.toml version mismatch")

    pyproj = (ROOT / "packages/sektron-gate/pyproject.toml").read_text(encoding="utf-8")
    must(f'version = "{TARGET_VERSION}"' in pyproj, "pyproject.toml version mismatch")

    run_ctk = (ROOT / "tools/sektron-ctk/run_ctk.py").read_text(encoding="utf-8")
    must(f'TOOL_VERSION = "{TARGET_VERSION}"' in run_ctk, "run_ctk.py TOOL_VERSION mismatch")

    mcp = (ROOT / "tools/sektron-mcp/sektron_mcp.py").read_text(encoding="utf-8")
    must(f'"version": "{TARGET_VERSION}"' in mcp, "sektron_mcp.py clientInfo version mismatch")

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    must(f"## Components (`v{TARGET_VERSION}`)" in readme, "README.md Components version mismatch")
    must(not re.search(r"^## Components \(`v0\.1\.0`\)", readme, re.M), "README.md still shows v0.1.0")

    tax = (ROOT / "docs/TAXONOMY.md").read_text(encoding="utf-8")
    must("# Sektron Boundary Failure Taxonomy — `v1.3`" in tax, "TAXONOMY.md not at v1.3")
    must("| `BF-33` |" in tax and "| `in-repo` |" in tax, "TAXONOMY.md missing BF-33 verified in-repo")

    sec = (ROOT / "docs/SECURITY_FIXES.md").read_text(encoding="utf-8")
    for sek_id in ("SEK-2026-010", "SEK-2026-011", "SEK-2026-012", "SEK-2026-013"):
        must(sek_id in sec, f"SECURITY_FIXES.md missing {sek_id}")

    ev = json.loads((ROOT / "tools/sektron-ctk/vectors/expected_verdicts.json").read_text(encoding="utf-8"))
    must(len(ev["vectors"]) == 24, f"expected 24 smoke vectors, found {len(ev['vectors'])}")
    ids = {v["id"] for v in ev["vectors"]}
    for req_id in ("CTK-042", "CTK-044", "CTK-047", "CTK-051", "CTK-055"):
        must(req_id in ids, f"missing smoke vector {req_id}")

    print("[OK] check_v013: version 0.1.3 aligned across 5/5 surfaces, Taxonomy v1.3, SEK-010..013, and 24/24 smoke corpus verified.")


if __name__ == "__main__":
    main()
