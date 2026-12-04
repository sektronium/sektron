#!/usr/bin/env python3
"""sektron-ctk: Black-box verifier qualification runner (stdlib only).

Computes exact conformance (0 dangerous undetected failures, 0 false positives,
repeatability twin parity, Cohen's kappa, 95% Wilson CI) and optionally writes
Markdown + SARIF 2.1.0 reports.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def file_sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def cohens_kappa(tp: int, tn: int, fp: int, fn: int) -> float:
    n = tp + tn + fp + fn
    if n == 0:
        return 0.0
    po = (tp + tn) / n
    pe = (((tp + fp) * (tp + fn)) + ((fn + tn) * (fp + tn))) / (n * n)
    if abs(1.0 - pe) < 1e-12:
        return 1.0 if abs(po - 1.0) < 1e-12 else 0.0
    return (po - pe) / (1.0 - pe)


def wilson_95_ci(k: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def invoke_adapter(cmd_template: str, bundle_path: Path, timeout: float = 15.0) -> tuple[str, list[str], int]:
    argv = [arg.replace("{bundle}", str(bundle_path)) for arg in shlex.split(cmd_template)]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    try:
        payload = json.loads(proc.stdout.strip().splitlines()[-1])
        verdict = payload.get("verdict")
        errors = payload.get("errors") or []
    except Exception:
        return ("INVALID_OUTPUT", [f"unparseable stdout (rc={proc.returncode})"], proc.returncode)
    if verdict == "PASS" and proc.returncode != 0:
        return ("PROTOCOL_ERROR", ["PASS verdict with non-zero exit code"], proc.returncode)
    if verdict == "REJECT" and proc.returncode == 0:
        return ("PROTOCOL_ERROR", ["REJECT verdict with zero exit code"], proc.returncode)
    return (str(verdict), [str(e) for e in errors], proc.returncode)


def render_sarif(report: dict[str, Any]) -> dict[str, Any]:
    results = []
    for row in report["vectors"]:
        if not row["matched"]:
            results.append(
                {
                    "ruleId": row["id"],
                    "level": "error" if row["outcome"] == "DANGEROUS_UNDETECTED_FAILURE" else "warning",
                    "message": {
                        "text": (
                            f"{row['outcome']} on {row['id']} ({row['family']} / {row['failure_mode']}): "
                            f"expected {row['expected']}, got {row['got']} (errors={row['errors']})"
                        )
                    },
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sektron-ctk",
                        "version": report["corpus_version"],
                    }
                },
                "results": results,
            }
        ],
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"# sektron-ctk Qualification Report — {report['client']}",
        "",
        f"* **Date:** {report['date']}",
        f"* **Corpus:** `{report['corpus_version']}` ({s['total']} vectors: {s['expected_pass']} PASS, {s['expected_reject']} REJECT)",
        f"* **Status:** **{'CONFORMANT' if s['conformant'] else 'NON-CONFORMANT'}**",
        f"* **Exact concordance:** `{s['matched']}/{s['total']}`",
        f"* **Dangerous undetected failures:** `{s['dangerous_undetected']}/{s['expected_reject']}`",
        f"* **False positives:** `{s['false_positives']}/{s['expected_pass']}`",
        f"* **Repeatability twin parity:** `{s['repeatability_ok']}`",
        f"* **Cohen's kappa:** `{s['kappa']:.4f}`",
        f"* **95% Wilson score interval:** `[{s['wilson_low']*100:.2f}%, {s['wilson_high']*100:.2f}%]` (for `{s['matched']}/{s['total']}`)",
        "",
        "## Per-Vector Results",
        "",
        "| Vector | Family | Failure Mode | Expected | Got | Outcome |",
        "| :--- | :--- | :--- | :---: | :---: | :--- |",
    ]
    for r in report["vectors"]:
        lines.append(
            f"| {r['id']} | {r['family']} | {r['failure_mode']} | `{r['expected']}` | `{r['got']}` | `{r['outcome']}` |"
        )
    lines.extend(
        [
            "",
            "## Honest Limits",
            f"This report qualifies the tested verifier strictly against the {s['total']} frozen vectors in `{report['corpus_version']}` on {report['date']}. It is not an ISO 27001, SOC 2, or DORA certification.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="sektron-ctk black-box qualification runner")
    ap.add_argument("--partner-cmd", required=True, help='Adapter command containing "{bundle}"')
    ap.add_argument("--vectors-dir", default=str(HERE / "vectors"))
    ap.add_argument("--client", default="Reference Evaluation")
    ap.add_argument("--out-md", default=None)
    ap.add_argument("--out-sarif", default=None)
    args = ap.parse_args()

    vdir = Path(args.vectors_dir)
    manifest = json.loads((vdir / "expected_verdicts.json").read_text(encoding="utf-8"))
    vectors = manifest["vectors"]

    rows = []
    tp = tn = fp = fn = 0
    by_id: dict[str, str] = {}

    for entry in vectors:
        bpath = vdir / entry["file"]
        actual_sha = file_sha256(bpath)
        if actual_sha != entry["sha256"]:
            sys.exit(
                f"[sektron-ctk] FATAL: frozen vector digest mismatch for {entry['id']} "
                f"(expected {entry['sha256']}, got {actual_sha})"
            )
        got, errs, _rc = invoke_adapter(args.partner_cmd, bpath)
        exp = entry["expected"]
        by_id[entry["id"]] = got

        if exp == "PASS" and got == "PASS":
            tp += 1
            outcome = "OK_PASS"
        elif exp == "REJECT" and got == "REJECT":
            tn += 1
            outcome = "OK_REJECT"
        elif exp == "REJECT" and got == "PASS":
            fn += 1
            outcome = "DANGEROUS_UNDETECTED_FAILURE"
        elif exp == "PASS" and got == "REJECT":
            fp += 1
            outcome = "FALSE_POSITIVE"
        else:
            if exp == "REJECT":
                fn += 1
            else:
                fp += 1
            outcome = got

        rows.append(
            {
                "id": entry["id"],
                "family": entry["family"],
                "failure_mode": entry["failure_mode"],
                "expected": exp,
                "got": got,
                "matched": got == exp,
                "outcome": outcome,
                "errors": errs,
            }
        )

    twin_pairs = manifest.get("repeatability_twins") or []
    repeatability_ok = all(by_id.get(a) == by_id.get(b) for a, b in twin_pairs)
    total = len(rows)
    matched = tp + tn
    kappa = cohens_kappa(tp, tn, fp, fn)
    w_low, w_high = wilson_95_ci(matched, total)
    conformant = (fn == 0) and (fp == 0) and repeatability_ok and (matched == total)

    report = {
        "client": args.client,
        "date": time.strftime("%Y-%m-%d"),
        "corpus_version": manifest["corpus_version"],
        "summary": {
            "total": total,
            "expected_pass": tp + fp,
            "expected_reject": tn + fn,
            "matched": matched,
            "dangerous_undetected": fn,
            "false_positives": fp,
            "repeatability_ok": repeatability_ok,
            "kappa": kappa,
            "wilson_low": w_low,
            "wilson_high": w_high,
            "conformant": conformant,
        },
        "vectors": rows,
    }

    if args.out_md:
        Path(args.out_md).write_text(render_markdown(report), encoding="utf-8", newline="\n")
    if args.out_sarif:
        Path(args.out_sarif).write_text(json.dumps(render_sarif(report), indent=2) + "\n", encoding="utf-8", newline="\n")

    print(
        f"[sektron-ctk] {'CONFORMANT' if conformant else 'NON-CONFORMANT'} | "
        f"{matched}/{total} exact | DUF={fn}/{tn+fn} | FP={fp}/{tp+fp} | "
        f"kappa={kappa:.4f} | Wilson95=[{w_low*100:.2f}%, {w_high*100:.2f}%]"
    )
    sys.exit(0 if conformant else 1)


if __name__ == "__main__":
    main()
