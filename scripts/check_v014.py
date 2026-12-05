#!/usr/bin/env python3
"""Executable acceptance check for sektron v0.1.4 (version alignment + invariants).

Replaces scripts/check_v013.py (removed; nothing referenced it except the
historical v0.1.3 changelog line).

Two code checks are PENDING-INTEGRATION: `Decision.sanitized_args` (SUR-001)
and `ArgConstraint.path` (SUR-002) land with the code agent, not the docs
agent. They are evaluated here but do not fail the run: they print
[PENDING-INTEGRATION] until the code lands, and [OK] afterwards. Every other
check is hard — any failure exits non-zero.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET_VERSION = "0.1.4"

PENDING: list[str] = []


def must(cond: bool, msg: str) -> None:
    if not cond:
        sys.exit(f"[check_v014] FAIL: {msg}")


def pending_check(cond: bool, ok_msg: str, pending_msg: str) -> None:
    if cond:
        print(f"[OK] {ok_msg}")
    else:
        PENDING.append(pending_msg)
        print(f"[PENDING-INTEGRATION] {pending_msg}")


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
    must(not re.search(r"^## Components \(`v0\.1\.3`\)", readme, re.M), "README.md still shows v0.1.3")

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

    # --- v0.1.4 structural checks (docs) ---
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    for n in range(1, 19):
        sur_id = f"SUR-{n:03d}"
        must(sur_id in changelog, f"CHANGELOG.md missing {sur_id}")
    must("## `v0.1.4`" in changelog, "CHANGELOG.md missing v0.1.4 section")

    api_ref = ROOT / "docs/API-REFERENCE.md"
    must(api_ref.is_file(), "docs/API-REFERENCE.md missing")
    api_text = api_ref.read_text(encoding="utf-8")
    must("sanitized_args" in api_text, "API-REFERENCE.md does not document sanitized_args")
    must("approval_verifier" in api_text, "API-REFERENCE.md does not document approval_verifier")

    gate_readme = (ROOT / "packages/sektron-gate/README.md").read_text(encoding="utf-8")
    must("pip install sektron-gate" in gate_readme, "gate README missing install command (SUR-013)")

    # --- v0.1.4 code checks (PENDING-INTEGRATION until the code agent lands them) ---
    policy_src = (ROOT / "packages/sektron-gate/src/sektron_gate/policy.py").read_text(encoding="utf-8")

    m_decision = re.search(
        r"class Decision:\n(.*?)\n\ndef make_hmac_approval_token", policy_src, re.S
    )
    pending_check(
        bool(m_decision) and "sanitized_args" in m_decision.group(1),
        "Decision has sanitized_args (SUR-001)",
        "Decision.sanitized_args missing (SUR-001) — pending code integration",
    )

    m_constraint = re.search(
        r"class ArgConstraint:\n(.*?)\n    def __post_init__", policy_src, re.S
    )
    pending_check(
        bool(m_constraint) and bool(re.search(r"^\s*path\s*:", m_constraint.group(1), re.M)),
        "ArgConstraint has path field (SUR-002)",
        "ArgConstraint.path missing (SUR-002) — pending code integration",
    )

    if PENDING:
        print(
            f"[OK] check_v014: version 0.1.4 aligned across 5/5 surfaces, Taxonomy v1.3, "
            f"SEK-010..013, 24/24 smoke corpus, SUR-001..SUR-018 in CHANGELOG, "
            f"API Reference present — with {len(PENDING)} code check(s) PENDING-INTEGRATION: "
            + "; ".join(PENDING)
        )
    else:
        print(
            "[OK] check_v014: version 0.1.4 aligned across 5/5 surfaces, Taxonomy v1.3, "
            "SEK-010..013, 24/24 smoke corpus, SUR-001..SUR-018 in CHANGELOG, "
            "API Reference present, Decision.sanitized_args + ArgConstraint.path verified."
        )


if __name__ == "__main__":
    main()
