#!/usr/bin/env python3
"""Executable acceptance check for sektron v0.1.5 (version alignment + doc/CI coherence)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET_VERSION = "0.1.5"


def must(cond: bool, msg: str) -> None:
    if not cond:
        sys.exit(f"[check_v015] FAIL: {msg}")


def main() -> None:
    # 1) Five version surfaces + publish-pypi.yml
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
    must(f"## Documentation & Guides (`v{TARGET_VERSION}`)" in readme, "README.md Documentation & Guides version mismatch")

    # 2) run.sh executable bit (filesystem + git index when inside a git repo)
    run_sh = ROOT / "run.sh"
    must(os.access(run_sh, os.X_OK), "run.sh is not executable on disk (missing +x)")
    if (ROOT / ".git").exists():
        ls = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "--stage", "run.sh"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        must(ls.startswith("100755 "), f"run.sh git mode must be 100755, got: {ls!r}")

    # 3) Live numeric & version coherence between README.md and source-of-truth files (G3)
    ev = json.loads((ROOT / "tools/sektron-ctk/vectors/expected_verdicts.json").read_text(encoding="utf-8"))
    n_vec = len(ev["vectors"])
    must(n_vec == 24, f"expected 24 smoke vectors, found {n_vec}")
    ids = {v["id"] for v in ev["vectors"]}
    for req_id in ("CTK-042", "CTK-044", "CTK-047", "CTK-051", "CTK-055"):
        must(req_id in ids, f"missing smoke vector {req_id}")

    must(f"`{n_vec}/{n_vec}` smoke set" in readme, f"README.md missing `{n_vec}/{n_vec}` smoke set")
    must(f"({n_vec}/{n_vec} smoke corpus" in readme, f"README.md Quick Verification missing ({n_vec}/{n_vec} smoke corpus")
    must("19/19" not in readme, "README.md still contains stale 19/19 count")

    tax = (ROOT / "docs/TAXONOMY.md").read_text(encoding="utf-8")
    m_tax_ver = re.search(r"# Sektron Boundary Failure Taxonomy .* `(v[0-9]+\.[0-9]+)`", tax)
    must(bool(m_tax_ver), "TAXONOMY.md header version not found")
    tax_ver = m_tax_ver.group(1)
    bf_ids = sorted(set(re.findall(r"\| `(BF-[0-9]{2})` \|", tax)))
    n_bf = len(bf_ids)
    must(tax_ver == "v1.3" and n_bf == 36, f"expected Taxonomy v1.3 with 36 classes, got {tax_ver} / {n_bf}")
    must(f"Taxonomy `{tax_ver}`" in readme, f"README.md Taxonomy version must match {tax_ver}")
    must(f"`{n_bf}` classes" in readme, f"README.md missing `{n_bf}` classes count")
    must("`v1.2`" not in readme and "`31/31`" not in readme, "README.md still references stale Taxonomy v1.2 / 31/31")

    sec = (ROOT / "docs/SECURITY_FIXES.md").read_text(encoding="utf-8")
    sek_nums = sorted(int(x) for x in set(re.findall(r"### `SEK-2026-([0-9]{3})`", sec)))
    must(bool(sek_nums), "SECURITY_FIXES.md contains no SEK-2026-NNN headings")
    max_sek = f"SEK-2026-{sek_nums[-1]:03d}"
    must(max_sek in readme, f"README.md SEK range does not match highest ledger entry {max_sek}")
    for req_sek in ("SEK-2026-010", "SEK-2026-011", "SEK-2026-012", "SEK-2026-013", "SEK-2026-014", "SEK-2026-015"):
        must(req_sek in sec, f"SECURITY_FIXES.md missing {req_sek}")

    ctk_readme = (ROOT / "tools/sektron-ctk/README.md").read_text(encoding="utf-8")
    must("19/19" not in ctk_readme and "v0.1.2" not in ctk_readme, "tools/sektron-ctk/README.md still has stale 19/19 or v0.1.2")
    must(f"`{n_vec}/{n_vec}`" in ctk_readme, f"tools/sektron-ctk/README.md missing `{n_vec}/{n_vec}`")

    # 4) Literal '?' separator placeholder guard across README.md and docs/*.md (G3)
    placeholder_re = re.compile(r"(?:^|\s)\?(?:\s|$)")
    md_files = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    for md_path in md_files:
        for lineno, line in enumerate(md_path.read_text(encoding="utf-8").splitlines(), 1):
            must(
                not placeholder_re.search(line),
                f"literal '?' placeholder found in {md_path.relative_to(ROOT)}:{lineno}: {line.strip()!r}",
            )

    # 5) Tutorial & API Reference checks (G4)
    api_ref = ROOT / "docs/API-REFERENCE.md"
    must(api_ref.is_file(), "docs/API-REFERENCE.md missing")
    api_text = api_ref.read_text(encoding="utf-8")
    must(
        "sanitized_args" in api_text and "approval_verifier" in api_text and "path_required" in api_text,
        "API-REFERENCE.md missing core symbols (sanitized_args/approval_verifier/path_required)",
    )
    gate_readme = (ROOT / "packages/sektron-gate/README.md").read_text(encoding="utf-8")
    must("/v0.1.4/" not in gate_readme, "packages/sektron-gate/README.md still links to v0.1.4")
    must(f"/v{TARGET_VERSION}/" in gate_readme, f"packages/sektron-gate/README.md missing v{TARGET_VERSION} links")

    tut = (ROOT / "docs/TUTORIAL-MCP.md").read_text(encoding="utf-8")
    must("no published API reference" not in tut.lower(), "TUTORIAL-MCP.md still falsely claims no published API reference")
    must("API-REFERENCE.md" in tut, "TUTORIAL-MCP.md must link docs/API-REFERENCE.md")

    # 6) CHANGELOG & hard code invariants (no more PENDING-INTEGRATION)
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    must(f"## `v{TARGET_VERSION}`" in changelog, f"CHANGELOG.md missing v{TARGET_VERSION} section")
    for n in range(1, 19):
        must(f"SUR-{n:03d}" in changelog, f"CHANGELOG.md missing SUR-{n:03d}")

    policy_src = (ROOT / "packages/sektron-gate/src/sektron_gate/policy.py").read_text(encoding="utf-8")
    m_decision = re.search(r"class Decision:\n(.*?)\n\ndef make_hmac_approval_token", policy_src, re.S)
    must(bool(m_decision) and "sanitized_args" in m_decision.group(1), "Decision.sanitized_args missing (SUR-001)")

    m_constraint = re.search(r"class ArgConstraint:\n(.*?)\n    def __post_init__", policy_src, re.S)
    must(bool(m_constraint) and bool(re.search(r"^\s*path\s*:", m_constraint.group(1), re.M)), "ArgConstraint.path missing (SUR-002)")
    must(bool(m_constraint) and bool(re.search(r"^\s*path_required\s*:", m_constraint.group(1), re.M)), "ArgConstraint.path_required missing (v0.1.5)")

    print(
        f"[OK] check_v015: version {TARGET_VERSION} aligned across 5/5 surfaces, run.sh +x (100755), "
        f"README coherent ({n_vec}/{n_vec} smoke, Taxonomy {tax_ver}/{n_bf} classes, {max_sek}, 0 '?' placeholders), "
        f"TUTORIAL-MCP links API-REFERENCE.md, hard code invariants verified."
    )


if __name__ == "__main__":
    main()
