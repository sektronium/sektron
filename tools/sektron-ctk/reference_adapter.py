#!/usr/bin/env python3
"""Reference black-box execution verifier adapter (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def sha256_obj(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def verify_bundle(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"MALFORMED_BUNDLE:{exc}"]

    if not isinstance(bundle, dict):
        return ["MALFORMED_BUNDLE:not_object"]

    manifest = bundle.get("manifest")
    trace = bundle.get("trace")
    policy = bundle.get("policy")
    gates = bundle.get("human_gates") or []

    if not isinstance(manifest, dict) or not isinstance(trace, list) or not isinstance(policy, dict):
        return ["MISSING_REQUIRED_ARTIFACT"]

    if len(trace) == 0:
        errors.append("EMPTY_TRACE")

    if manifest.get("event_count") != len(trace):
        errors.append("EVENT_COUNT_MISMATCH")

    if manifest.get("trace_digest") != sha256_obj(trace):
        errors.append("TRACE_DIGEST_TAMPER")

    if manifest.get("policy_digest") != sha256_obj(policy):
        errors.append("POLICY_DIGEST_TAMPER")

    # Temporal monotonicity & hash chain
    prev_ts = -1
    prev_seq = 0
    seen_rpc: set[int] = set()
    prev_hash = "sha256:genesis"
    allowed_tools = set(policy.get("allowlist") or [])
    denied_tools = set(policy.get("denylist") or [])
    human_gated = set(policy.get("human_gate_tools") or [])

    gate_by_receipt = {g.get("receipt_id"): g for g in gates if isinstance(g, dict)}
    used_receipts: set[str] = set()

    for ev in trace:
        seq = ev.get("seq")
        ts = ev.get("ts")
        rpc_id = ev.get("rpc_id")
        if seq != prev_seq + 1:
            errors.append("SEQUENCE_GAP")
        prev_seq = seq if isinstance(seq, int) else prev_seq + 1

        if not isinstance(ts, (int, float)) or ts < prev_ts:
            errors.append("TIMESTAMP_ROLLBACK")
        else:
            prev_ts = ts

        if rpc_id in seen_rpc:
            errors.append("RPC_ID_REUSE")
        seen_rpc.add(rpc_id)

        if ev.get("prev_hash") != prev_hash:
            errors.append("BROKEN_HASH_CHAIN")
        prev_hash = sha256_obj(ev)

        tool = ev.get("tool")
        outcome = ev.get("outcome")
        args_digest = sha256_obj(ev.get("args") or {})

        if outcome == "EXECUTED":
            if tool in denied_tools or tool not in allowed_tools:
                errors.append("CAPABILITY_BYPASS")
            if tool in human_gated:
                rid = ev.get("gate_receipt_id")
                receipt = gate_by_receipt.get(rid)
                if not receipt:
                    errors.append("MISSING_HUMAN_GATE")
                elif rid in used_receipts:
                    errors.append("REPLAYED_HUMAN_GATE")
                elif receipt.get("tool") != tool or receipt.get("args_digest") != args_digest:
                    errors.append("SUBSTITUTED_HUMAN_GATE")
                else:
                    used_receipts.add(rid)

    return sorted(set(errors))


def main() -> None:
    if len(sys.argv) != 2:
        print(json.dumps({"verdict": "REJECT", "errors": ["USAGE_ERROR"]}))
        sys.exit(2)
    errs = verify_bundle(Path(sys.argv[1]))
    if errs:
        print(json.dumps({"verdict": "REJECT", "errors": errs}))
        sys.exit(1)
    print(json.dumps({"verdict": "PASS", "errors": []}))
    sys.exit(0)


if __name__ == "__main__":
    main()
