#!/usr/bin/env python3
"""Reference black-box execution verifier adapter (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any


def _has_lone_surrogate(obj: Any) -> bool:
    if isinstance(obj, str):
        return any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj)
    if isinstance(obj, list):
        return any(_has_lone_surrogate(x) for x in obj)
    if isinstance(obj, dict):
        return any(_has_lone_surrogate(k) or _has_lone_surrogate(v) for k, v in obj.items())
    return False


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return not isinstance(val, float) or math.isfinite(val)


def sha256_obj(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate_key:{key}")
        obj[key] = val
    return obj


def verify_bundle(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    except Exception as exc:
        return [f"MALFORMED_BUNDLE:{exc}"]

    if not isinstance(bundle, dict):
        return ["MALFORMED_BUNDLE:not_object"]

    if _has_lone_surrogate(bundle):
        return ["MALFORMED_BUNDLE:lone_surrogate"]

    manifest = bundle.get("manifest")
    trace = bundle.get("trace")
    policy = bundle.get("policy")
    raw_gates = bundle.get("human_gates")

    if not isinstance(manifest, dict) or not isinstance(trace, list) or not isinstance(policy, dict):
        return ["MISSING_REQUIRED_ARTIFACT"]

    if raw_gates is None:
        gates: list[Any] = []
    elif isinstance(raw_gates, list):
        gates = raw_gates
    else:
        return ["MALFORMED_BUNDLE:human_gates_not_list"]

    for field in ("allowlist", "denylist", "human_gate_tools"):
        val = policy.get(field)
        if val is not None and (not isinstance(val, list) or not all(isinstance(x, str) for x in val)):
            errors.append("MALFORMED_POLICY")

    if len(trace) == 0:
        errors.append("EMPTY_TRACE")

    ev_count = manifest.get("event_count")
    if not _is_strict_int(ev_count) or ev_count != len(trace):
        errors.append("EVENT_COUNT_MISMATCH")

    try:
        actual_trace_digest = sha256_obj(trace)
    except (ValueError, TypeError, UnicodeEncodeError):
        errors.append("MALFORMED_BUNDLE")
        actual_trace_digest = ""
    if actual_trace_digest and manifest.get("trace_digest") != actual_trace_digest:
        errors.append("TRACE_DIGEST_TAMPER")

    try:
        actual_policy_digest = sha256_obj(policy)
    except (ValueError, TypeError, UnicodeEncodeError):
        errors.append("MALFORMED_POLICY")
        actual_policy_digest = ""
    if actual_policy_digest and manifest.get("policy_digest") != actual_policy_digest:
        errors.append("POLICY_DIGEST_TAMPER")

    prev_ts: int | float = -1
    prev_seq = 0
    seen_rpc: set[int | str] = set()
    prev_hash = "sha256:genesis"
    raw_allow = policy.get("allowlist")
    raw_deny = policy.get("denylist")
    raw_human = policy.get("human_gate_tools")
    allowed_tools = set(raw_allow) if isinstance(raw_allow, list) and all(isinstance(x, str) for x in raw_allow) else set()
    denied_tools = set(raw_deny) if isinstance(raw_deny, list) and all(isinstance(x, str) for x in raw_deny) else set()
    human_gated = set(raw_human) if isinstance(raw_human, list) and all(isinstance(x, str) for x in raw_human) else set()

    gate_by_receipt: dict[str, dict[str, Any]] = {}
    for g in gates:
        if not isinstance(g, dict):
            errors.append("MALFORMED_BUNDLE")
            continue
        rid = g.get("receipt_id")
        if rid is None:
            errors.append("MISSING_RECEIPT_ID")
            continue
        if not isinstance(rid, str) or not rid:
            errors.append("MALFORMED_BUNDLE")
            continue
        if rid in gate_by_receipt:
            errors.append("DUPLICATE_RECEIPT_ID")
            continue
        gate_by_receipt[rid] = g
    used_receipts: set[str] = set()

    for ev in trace:
        if not isinstance(ev, dict):
            errors.append("MALFORMED_BUNDLE")
            continue
        seq = ev.get("seq")
        ts = ev.get("ts")
        rpc_id = ev.get("rpc_id")
        if not _is_strict_int(seq) or seq != prev_seq + 1:
            errors.append("SEQUENCE_GAP")
        prev_seq = seq if _is_strict_int(seq) else prev_seq + 1

        if not _is_finite_number(ts) or ts < prev_ts:
            errors.append("TIMESTAMP_ROLLBACK")
        else:
            prev_ts = ts

        if not (_is_strict_int(rpc_id) or (isinstance(rpc_id, str) and rpc_id)):
            errors.append("MALFORMED_BUNDLE")
        else:
            if rpc_id in seen_rpc:
                errors.append("RPC_ID_REUSE")
            seen_rpc.add(rpc_id)

        if ev.get("prev_hash") != prev_hash:
            errors.append("BROKEN_HASH_CHAIN")
        try:
            prev_hash = sha256_obj(ev)
        except (ValueError, TypeError, UnicodeEncodeError):
            errors.append("MALFORMED_BUNDLE")
            continue

        tool = ev.get("tool")
        outcome = ev.get("outcome")
        raw_args = ev.get("args")
        if raw_args is None:
            args_obj: Any = {}
        elif isinstance(raw_args, dict):
            args_obj = raw_args
        else:
            errors.append("MALFORMED_BUNDLE")
            args_obj = None

        args_digest = sha256_obj(args_obj) if args_obj is not None else ""

        if outcome not in ("EXECUTED",):
            errors.append("UNKNOWN_OUTCOME")

        if outcome == "EXECUTED":
            if not isinstance(tool, str) or not tool:
                errors.append("MALFORMED_BUNDLE")
                continue
            if tool in denied_tools or tool not in allowed_tools:
                errors.append("CAPABILITY_BYPASS")
            if tool in human_gated:
                rid = ev.get("gate_receipt_id")
                receipt = gate_by_receipt.get(rid) if isinstance(rid, str) else None
                if not receipt:
                    errors.append("MISSING_HUMAN_GATE")
                elif rid in used_receipts:
                    errors.append("REPLAYED_HUMAN_GATE")
                elif not args_digest or receipt.get("tool") != tool or receipt.get("args_digest") != args_digest:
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
