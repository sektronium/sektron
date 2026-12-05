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
import os
import select
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

# Tool version, used as the SARIF driver version. Bump with the release.
TOOL_VERSION = "0.1.5"

# An adapter verdict is ~200 bytes of JSON. Anything larger is junk or an
# attempt to exhaust the runner's memory: capture_output=True used to hold
# the whole stdout (measured: a 200 MB-printing adapter drove the runner
# to 617.9 MB peak RSS). The reader below kills the adapter past this cap.
MAX_ADAPTER_STDOUT_BYTES = 1_048_576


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


def _run_adapter_capped(argv: list[str], timeout: float) -> tuple[int, str, bool]:
    """Runs the adapter, reading stdout incrementally with a byte cap.

    Returns (returncode, stdout_text, exceeded). If the adapter prints more
    than MAX_ADAPTER_STDOUT_BYTES it is killed and exceeded=True; the caller
    scores that as INVALID_OUTPUT. stderr goes to /dev/null (it was also
    captured unboundedly before). Raises subprocess.TimeoutExpired on timeout.
    """
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert proc.stdout is not None
    out = bytearray()
    deadline = time.time() + timeout
    exceeded = False
    try:
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                proc.kill()
                raise subprocess.TimeoutExpired(argv, timeout)
            r, _, _ = select.select([proc.stdout], [], [], min(remaining, 0.5))
            if r:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                out += chunk
                if len(out) > MAX_ADAPTER_STDOUT_BYTES:
                    exceeded = True
                    proc.kill()
                    break
            elif proc.poll() is not None:
                break
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass
        raise
    finally:
        try:
            proc.stdout.close()
        except Exception:
            pass
    return proc.returncode, bytes(out).decode("utf-8", "replace"), exceeded


def invoke_adapter(cmd_template: str, bundle_path: Path, timeout: float = 15.0) -> tuple[str, list[str], int]:
    argv = [arg.replace("{bundle}", str(bundle_path)) for arg in shlex.split(cmd_template)]
    try:
        returncode, stdout, exceeded = _run_adapter_capped(argv, timeout)
    except subprocess.TimeoutExpired:
        # A hanging adapter is scored as a failure for this vector, not a
        # crash of the whole run: the caller counts unknown verdicts as
        # false negatives / false positives (see main()).
        return ("TIMEOUT", [f"adapter timed out after {timeout}s"], -1)
    if exceeded:
        return (
            "INVALID_OUTPUT",
            [f"adapter stdout exceeded {MAX_ADAPTER_STDOUT_BYTES} bytes"],
            returncode,
        )
    try:
        payload = json.loads(stdout.strip().splitlines()[-1])
        if not isinstance(payload, dict):
            raise ValueError("payload must be object")
        verdict = payload.get("verdict")
        raw_errors = payload.get("errors")
        if raw_errors is None:
            errors: list[Any] = []
        elif isinstance(raw_errors, list):
            errors = raw_errors
        else:
            return ("PROTOCOL_ERROR", ["adapter 'errors' field must be a list"], returncode)
    except Exception:
        return ("INVALID_OUTPUT", [f"unparseable stdout (rc={returncode})"], returncode)
    if verdict == "PASS" and returncode != 0:
        return ("PROTOCOL_ERROR", ["PASS verdict with non-zero exit code"], returncode)
    if verdict == "REJECT" and returncode == 0:
        return ("PROTOCOL_ERROR", ["REJECT verdict with zero exit code"], returncode)
    return (str(verdict), [str(e) for e in errors], returncode)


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
    # One rule per corpus vector, so strict SARIF consumers can resolve
    # every ruleId in results (the `rules` array was missing before).
    rules = [
        {
            "id": row["id"],
            "name": row["failure_mode"],
            "shortDescription": {"text": f"{row['family']} / {row['failure_mode']}"},
        }
        for row in report["vectors"]
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sektron-ctk",
                        "version": TOOL_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def _md_escape(val: Any) -> str:
    """Escapes untrusted text for Markdown tables/lines (strips C0/C1 controls, HTML, pipes)."""
    s = str(val).replace("\r", " ").replace("\n", " ")
    s = "".join(" " if (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F) else ch for ch in s)
    return (
        s.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )


def _md_code(val: Any) -> str:
    """Formats untrusted text safely inside a Markdown inline code span."""
    s = str(val).replace("\r", " ").replace("\n", " ")
    s = "".join(" " if (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F) else ch for ch in s)
    s = s.replace("\\", "\\\\").replace("`", "'").replace("|", "\\|")
    return f"`{s}`"


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"# sektron-ctk Qualification Report — {_md_escape(report['client'])}",
        "",
        f"* **Date:** {_md_escape(report['date'])}",
        f"* **Corpus:** {_md_code(report['corpus_version'])} ({s['total']} vectors: {s['expected_pass']} PASS, {s['expected_reject']} REJECT)",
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
            f"| {_md_escape(r['id'])} | {_md_escape(r['family'])} | {_md_escape(r['failure_mode'])} | "
            f"{_md_code(r['expected'])} | {_md_code(r['got'])} | {_md_code(r['outcome'])} |"
        )
    lines.extend(
        [
            "",
            "## Honest Limits",
            f"This report qualifies the tested verifier strictly against the {s['total']} frozen vectors in {_md_code(report['corpus_version'])} on {_md_escape(report['date'])}. It is not an ISO 27001, SOC 2, or DORA certification.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="sektron-ctk black-box qualification runner")
    ap.add_argument("--partner-cmd", required=True, help='Adapter command containing "{bundle}"')
    ap.add_argument("--vectors-dir", default=str(HERE / "vectors"))
    ap.add_argument("--client", default="Reference Evaluation")
    ap.add_argument("--timeout", type=float, default=15.0, help="Per-vector adapter timeout in seconds")
    ap.add_argument("--out-md", default=None)
    ap.add_argument("--out-sarif", default=None)
    args = ap.parse_args()

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        sys.exit(f"[sektron-ctk] FATAL: --timeout must be a positive finite number, got {args.timeout!r}")

    vdir = Path(args.vectors_dir)
    vdir_resolved = vdir.resolve()
    try:
        manifest = json.loads(
            (vdir / "expected_verdicts.json").read_text(encoding="utf-8"),
            object_pairs_hook=_no_duplicate_keys,
        )
    except FileNotFoundError:
        sys.exit(
            f"[sektron-ctk] FATAL: vectors dir not found or missing "
            f"expected_verdicts.json: {vdir}"
        )
    except (json.JSONDecodeError, ValueError) as exc:
        sys.exit(f"[sektron-ctk] FATAL: expected_verdicts.json is not valid JSON: {exc}")
    except RecursionError as exc:
        sys.exit(f"[sektron-ctk] FATAL: expected_verdicts.json exceeds maximum nesting depth: {exc}")
    except (OSError, UnicodeDecodeError) as exc:
        sys.exit(f"[sektron-ctk] FATAL: unable to read expected_verdicts.json: {exc}")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("vectors"), list):
        sys.exit(
            "[sektron-ctk] FATAL: expected_verdicts.json must be an object "
            "with a 'vectors' list"
        )
    if not isinstance(manifest.get("corpus_version"), str) or not manifest["corpus_version"].strip():
        sys.exit("[sektron-ctk] FATAL: expected_verdicts.json missing non-empty string 'corpus_version'")
    vectors = manifest["vectors"]
    if not vectors:
        # An empty corpus used to score CONFORMANT 0/0 (vacuous
        # qualification). A qualification with nothing to qualify is a
        # configuration error, not a pass.
        sys.exit("[sektron-ctk] FATAL: corpus is empty (no vectors to qualify against)")
    for entry in vectors:
        if not isinstance(entry, dict):
            sys.exit(f"[sektron-ctk] FATAL: vector entry is not an object: {entry!r}")
        for field in ("id", "file", "family", "failure_mode", "expected", "sha256"):
            if field not in entry:
                sys.exit(
                    f"[sektron-ctk] FATAL: vector entry missing field {field!r}: {entry!r}"
                )
    known_ids: set[str] = set()
    for entry in vectors:
        vid = entry.get("id")
        if not isinstance(vid, str) or not vid:
            sys.exit(f"[sektron-ctk] FATAL: vector id must be a non-empty string: {vid!r}")
        if vid in known_ids:
            sys.exit(f"[sektron-ctk] FATAL: duplicate vector id in manifest: {vid!r}")
        known_ids.add(vid)
    for entry in vectors:
        if entry.get("expected") not in ("PASS", "REJECT"):
            sys.exit(
                f"[sektron-ctk] FATAL: vector {entry.get('id')!r} has invalid "
                f"expected verdict: {entry.get('expected')!r} (must be PASS or REJECT)"
            )
    if not any(entry.get("expected") == "REJECT" for entry in vectors):
        # A corpus with no REJECT vector has zero negative-control power
        # and used to score CONFORMANT anyway. Require at least one.
        sys.exit(
            "[sektron-ctk] FATAL: corpus has no REJECT vector (no negative control)"
        )
    for pair in manifest.get("repeatability_twins") or []:
        if not isinstance(pair, list) or len(pair) != 2:
            sys.exit(f"[sektron-ctk] FATAL: malformed repeatability twin pair: {pair!r}")
        a, b = pair
        if a not in known_ids or b not in known_ids:
            sys.exit(
                f"[sektron-ctk] FATAL: repeatability twin references unknown "
                f"vector id: {a!r} / {b!r}"
            )

    rows = []
    tp = tn = fp = fn = 0
    by_id: dict[str, str] = {}

    for entry in vectors:
        if (
            not isinstance(entry["file"], str)
            or not entry["file"]
            or "\x00" in entry["file"]
            or any(ord(ch) < 32 for ch in entry["file"])
        ):
            sys.exit(f"[sektron-ctk] FATAL: vector {entry['id']!r} has invalid 'file' path")
        try:
            bpath = (vdir / entry["file"]).resolve()
        except (ValueError, OSError) as exc:
            sys.exit(f"[sektron-ctk] FATAL: vector {entry['id']!r} has invalid 'file' path: {exc}")
        if not bpath.is_relative_to(vdir_resolved):
            sys.exit(
                f"[sektron-ctk] FATAL: vector {entry['id']!r} escapes vectors dir: {entry['file']!r}"
            )
        if not bpath.is_file():
            sys.exit(f"[sektron-ctk] FATAL: vector file not found: {entry['file']}")
        actual_sha = file_sha256(bpath)
        if actual_sha != entry["sha256"]:
            sys.exit(
                f"[sektron-ctk] FATAL: frozen vector digest mismatch for {entry['id']} "
                f"(expected {entry['sha256']}, got {actual_sha})"
            )
        got, errs, _rc = invoke_adapter(args.partner_cmd, bpath, timeout=args.timeout)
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
