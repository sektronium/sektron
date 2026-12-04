# `sektron-gate`

Zero-dependency (Python 3.10+ stdlib only), fail-closed policy gate for AI agent tool calls.

## 5-Line Quickstart

```python
from sektron_gate import ArgConstraint, GateEngine, Policy

policy = Policy(
    allowlist=frozenset({"read_file"}),
    arg_constraints={"read_file": {"path": ArgConstraint(allowed_prefixes=("/workspace/",))}},
)
decision = GateEngine(policy).evaluate("read_file", {"path": "/workspace/report.txt"})
assert decision.allowed and decision.reason_code.value == "ALLOWED"
```

## 5-Stage Evaluation Pipeline (Fail-Closed)
1. `deny_all` kill-switch
2. `denylist` exact match
3. `allowlist` membership (missing/empty fails closed)
4. Canonicalization, payload byte cap, and reserved `_sektron_approval` key stripping (anti-smuggling)
5. `ArgConstraint` validation + optional human-gate token verification

## Honest Limits
Evaluates structural contracts and parameter constraints only. Does not perform semantic prompt-injection detection or inspect what a downstream tool does once permitted.
