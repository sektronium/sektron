# `sektron-gate`

Zero-dependency (Python 3.10+ stdlib only), fail-closed policy gate for AI agent tool calls.

## Installation

```bash
pip install sektron-gate
```

Requires **Python ≥ 3.10**. No dependencies. The package is `sektron-gate` on
PyPI; the import name is `sektron_gate`.

## 5-Line Quickstart

```python
from pathlib import Path
from sektron_gate import ArgConstraint, GateEngine, Policy

base = Path.home()
policy = Policy(
    allowlist=frozenset({"read_file"}),
    arg_constraints={"read_file": {"path": ArgConstraint(allowed_prefixes=(str(base) + "/",))}},
)
decision = GateEngine(policy).evaluate("read_file", {"path": str(base / "report.txt")})
assert decision.allowed and decision.reason_code.value == "ALLOWED"
```

## What happens after `allowed` — the protected call is manual

The gate **never calls the tool for you**. Evaluating is step one; forwarding
is step two, and it is yours:

```python
if not decision.allowed:
    raise SystemExit(f"denied: {decision.reason_code.value}: {decision.detail}")

# Forward decision.sanitized_args — NEVER the original args.
result = call_tool("read_file", decision.sanitized_args)
```

* `decision.sanitized_args` is the evaluated arguments **minus** the reserved
  top-level `_sektron_approval` key. Forwarding the original args would send
  that key to the server (the `SUR-001` failure of `v0.1.3`).
* A `DENY` must never be forwarded. If `decision.allowed` is `False`, do not
  call the tool — the `detail` field tells you why.
* For the full contract — every `reason_code`, the human-gate hook, drift
  checks, nested argument paths, and the complete `ArgConstraint` behavior
  table — see the [API Reference](https://github.com/sektronium/sektron/blob/v0.1.5/docs/API-REFERENCE.md).
  For a worked MCP walkthrough, see the [MCP tutorial](https://github.com/sektronium/sektron/blob/v0.1.5/docs/TUTORIAL-MCP.md).

## 5-Stage Evaluation Pipeline (Fail-Closed)
1. `deny_all` kill-switch
2. `denylist` exact match
3. `allowlist` membership (missing/empty fails closed)
4. Canonicalization, payload byte cap, and reserved `_sektron_approval` key stripping (anti-smuggling) — the stripped args are exposed as `decision.sanitized_args`
5. `ArgConstraint` validation + optional human-gate token verification

## `reason_code` — short table

| Code | Meaning |
|---|---|
| `ALLOWED` | All stages passed; forward `decision.sanitized_args`. |
| `DENY_ALL_ACTIVE` | `deny_all` kill-switch is on. |
| `TOOL_DENYLISTED` / `TOOL_NOT_ALLOWLISTED` | Tool is denylisted / not in the allowlist. |
| `INVALID_ARGUMENTS` | Bad tool name, non-mapping args, or canonicalization failure. |
| `PAYLOAD_TOO_LARGE` | Canonical args exceed `max_payload_bytes` (default 1 MiB). |
| `ARG_POLICY_VIOLATION` | An `ArgConstraint` failed, a required argument is missing, or an undeclared argument was passed (`strict_args_tools`). |
| `HUMAN_GATE_REQUIRED` / `HUMAN_GATE_INVALID` | Human approval missing / token did not verify (fail-closed). |
| `TOOL_SHADOWING_DETECTED` | Drift check found added/removed/modified tools (see API Reference §8). |

Full table with the producing stage and what to do for each code: [API Reference §4](https://github.com/sektronium/sektron/blob/v0.1.5/docs/API-REFERENCE.md#4-reasoncode--complete-table).

## Companion Rust component: `sektron-ssrf`

`sektron-gate` decides on the **argument string** — it never resolves DNS and
cannot express "only public hosts". The companion Rust crate
[`sektron-ssrf`](https://crates.io/crates/sektron-ssrf) classifies the
**resolved IP address** (`IpAddr`) against IANA special-purpose and non-public
ranges (RFC 1918, loopback, link-local/cloud metadata `169.254.0.0/16`, CGNAT,
Teredo, ORCHIDv2, 6to4, NAT64 local-use, IPv4-mapped IPv6, multicast,
documentation). Use the two together: the gate constrains the URL string, and
`sektron-ssrf` classifies the exact socket address at connect time.

* Crate: <https://crates.io/crates/sektron-ssrf>
* API docs: <https://docs.rs/sektron-ssrf>
* Source and the resolve → classify walkthrough: [`packages/sektron-ssrf`](https://github.com/sektronium/sektron/tree/v0.1.5/packages/sektron-ssrf)

## Verification via the installed package (no repo clone needed)

```bash
pip install sektron-gate
pip show sektron-gate   # check Home-page points at the sektron repo

python3 - <<'EOF'
from sektron_gate import ArgConstraint, GateEngine, Policy

policy = Policy(
    allowlist=frozenset({"read_file"}),
    arg_constraints={"read_file": {"path": ArgConstraint(allowed_prefixes=("/tmp/",))}},
)
decision = GateEngine(policy).evaluate("read_file", {"path": "/tmp/x.txt"})
print(decision.allowed, decision.reason_code.value, decision.args_digest)
assert decision.allowed
EOF
```

That is the whole check: install, import, evaluate. Nothing here needs a
clone of the repository. Full repository verification (all 6 gates) is
`bash run.sh` from a clone — see the [repo README](https://github.com/sektronium/sektron/blob/v0.1.5/README.md).

## Honest Limits
Evaluates structural contracts and parameter constraints only. Does not perform semantic prompt-injection detection or inspect what a downstream tool does once permitted. Does not resolve DNS, classify hosts, or call the tool for you — forwarding is the integrator's job, and a denied call must never be forwarded.
