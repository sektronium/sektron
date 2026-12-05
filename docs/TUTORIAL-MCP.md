# Putting sektron-gate in front of a real MCP server (v0.1.4)

`sektron-gate` is a structural policy library: it decides, before any call
reaches the server, whether a tool call is allowed. It does not detect
injected instructions and does not inspect what a tool does after it is
allowed. This tutorial wires it in front of a real MCP server, end to end,
in under a minute — with nothing but the installed package and these docs.

> **Verification status — PENDING.** This revision targets the v0.1.4
> contracts (`Decision.sanitized_args`, `ArgConstraint(path=...)`). The
> end-to-end verbatim run of `gated_client.py` against the installed
> sektron-gate 0.1.4 package has not been completed for this revision, so the
> counts below are **expected, not measured**: 4 ALLOW / 3 DENY, exit 0. The
> v0.1.3 draft this revises measured 3 ALLOW / 3 DENY against the published
> 0.1.3 package and filesystem server 2.4.2. Remove this note once the v0.1.4
> run passes and the measured counts replace the expected ones.
>
> **What changed in v0.1.4 (why this revision exists).**
> Two findings from the real-use test suite (2026-12-05) are fixed by new
> API surface, and this tutorial is built around them:
> - **SUR-001 (the only FAIL in the suite):** the reserved key
>   `_sektron_approval` was stripped from the gate's internal evaluation but
>   still forwarded to the server, because `Decision` exposed no sanitized
>   args. In v0.1.4 every `Decision` carries `sanitized_args` — the evaluated
>   args minus the reserved key — and the integration must forward that,
>   never the raw args (§3).
> - **SUR-002 / N5 (nested content was invisible):** `ArgConstraint` only
>   addressed top-level arguments, so a list like `observations` could only
>   be bounded by count. In v0.1.4 `ArgConstraint(path=...)` applies the
>   other fields to every leaf at that path (§6).

## 1. Install

No repo clone is needed. The package is zero-dependency and requires
Python **>= 3.10**.

```bash
python3 -m venv venv
venv/bin/pip install sektron-gate==0.1.4
venv/bin/pip show sektron-gate   # Version: 0.1.4
```

Install takes a few seconds. The first run of the server in §3 downloads
it via `npx` (~34 s cold, <1 s warm) — that is the server's download, not
the gate, and it is outside the gate's control.

## 2. The quickstart (works verbatim, in your own directory)

```python
from pathlib import Path
from sektron_gate import ArgConstraint, GateEngine, Policy

DEMO_DIR = Path.home() / "sektron-gate-demo"
REPORT = DEMO_DIR / "report.txt"

policy = Policy(
    allowlist={"read_file"},
    arg_constraints={"read_file": {"path": ArgConstraint(allowed_prefixes=(str(DEMO_DIR),))}},
)
decision = GateEngine(policy).evaluate("read_file", {"path": str(REPORT)})
print(decision.allowed, decision.reason_code)   # True ALLOWED
print(decision.sanitized_args)                  # {'path': '<home>/sektron-gate-demo/report.txt'}
```

Two things to notice:

- The path is built from `Path.home()` — your directory, not a path that
  only exists on the author's machine.
- `decision.sanitized_args` is what you forward to the server (§3). Here it
  equals the evaluated args, because there was no reserved key to strip.

## 3. A gated MCP client (stdlib only)

The pattern is one rule: **evaluate every `tools/call` with the gate before
sending it to the server, and forward `decision.sanitized_args`.** A denied
call never reaches the server; an allowed call never carries the reserved
approval key. The full working client is [`docs/examples/gated_client.py`](examples/gated_client.py) —
download or copy it directly (no full repository clone needed; see §9), don't retype it. It speaks raw JSON-RPC over stdio with the
standard library only, so no SDK naming drift can break it (see §11).

```python
from sektron_gate import ArgConstraint, GateEngine, Policy

TASK_DIR = Path.home() / "sektron-gate-demo" / "task_dir"

policy = Policy(
    allowlist=frozenset({
        "list_directory", "read_file", "write_file",
        "get_file_info", "list_allowed_directories",
    }),
    arg_constraints={
        "list_directory": {"path": ArgConstraint(allowed_prefixes=(str(TASK_DIR),))},
        "read_file": {"path": ArgConstraint(allowed_prefixes=(str(TASK_DIR),))},
        "write_file": {
            "path": ArgConstraint(allowed_prefixes=(str(TASK_DIR),)),
            "content": ArgConstraint(max_length=10000),
        },
        "get_file_info": {"path": ArgConstraint(allowed_prefixes=(str(TASK_DIR),))},
    },
)
gate = GateEngine(policy)

def call(self, tool, args):
    decision = gate.evaluate(tool, args)   # <-- gate FIRST
    if not decision.allowed:
        return {"blocked_by_gate": True}   # never sent to the server
    # v0.1.4: forward the SANITIZED args, never the raw ones.
    return self._send("tools/call", {"name": tool,
                                     "arguments": decision.sanitized_args})
```

Run it:

```bash
venv/bin/python docs/examples/gated_client.py
```

The client creates `~/sektron-gate-demo/task_dir` and seeds `notes.txt`
itself. Expected output (expected counts — see the status note at the top;
server tools from filesystem 2.4.2):

```
server tools: ['read_file', 'read_text_file', ..., 'list_allowed_directories']
GATE list_directory ... -> ALLOW (ALLOWED)
GATE read_file .../notes.txt -> ALLOW (ALLOWED)
--- negative probes (expect DENY) ---
GATE read_file /etc/hostname -> DENY (ARG_POLICY_VIOLATION)   # outside prefix
GATE move_file ... -> DENY (TOOL_NOT_ALLOWLISTED)             # not in allowlist
GATE read_file .../task_dir/../outside.txt -> DENY (ARG_POLICY_VIOLATION)
--- approval-key probe (expect ALLOW; key stripped on forward) ---
GATE read_file .../notes.txt -> ALLOW (ALLOWED)
  forwarded sanitized args (reserved key stripped): {'path': '.../notes.txt'}
GATE write_file .../summary.md -> ALLOW (ALLOWED)
GATE summary: 4 ALLOW / 3 DENY
done.
```

The approval-key probe is the SUR-001 fix made visible: the call carries a
forged `_sektron_approval` in its arguments, the gate still allows it (the
key is ignored by the evaluation — a forged approval is never honored), and
the client prints the forwarded args **without** the key. In v0.1.3 the same
probe was allowed but the key reached the server verbatim; in v0.1.4 it
cannot, as long as the integration forwards `sanitized_args`.

## 4. The server's real tools — build your allowlist from `tools/list`

The filesystem server 2.4.2 exposes 16 tools. Do not copy an allowlist from
an example: ask the server (`tools/list`) and allow only what the task needs.

| Tool | Arguments | Suggested policy for a read-and-summarize task |
|---|---|---|
| `read_file` | `path`, `tail`, `head` | allow; `path` prefix-locked |
| `read_text_file` | `path`, `tail`, `head` | allow; `path` prefix-locked |
| `read_media_file` | `path` | allow; `path` prefix-locked |
| `read_multiple_files` | `paths` (list) | **leave out** — see §5, list args |
| `write_file` | `path`, `content` | allow; `path` prefix-locked, `content` `max_length` |
| `append_file` | `path`, `content` | leave out unless the task appends |
| `edit_file` | `path`, `edits` (list), `dryRun` | leave out — `edits` is a list |
| `create_directory` | `path` | leave out unless the task creates dirs |
| `list_directory` | `path` | allow; `path` prefix-locked |
| `list_directory_with_sizes` | `path`, `sortBy` | allow; `path` prefix-locked, `sortBy` `allowed_values` |
| `directory_tree` | `path`, `excludePatterns`, `depth` | allow; `path` prefix-locked, `depth` `min_value`/`max_value` |
| `move_file` | `source`, `destination` | leave out, or constrain **both** args to the prefix |
| `copy_file` | `source`, `destination` | same as `move_file` |
| `search_files` | `path`, `pattern`, `excludePatterns` | allow; `path` prefix-locked, `pattern` `max_length` |
| `get_file_info` | `path` | allow; `path` prefix-locked |
| `list_allowed_directories` | — | allow (takes no arguments) |

Dual-argument tools (`move_file`, `copy_file`) need a constraint on **each**
of `source` and `destination` — constraining only one leaves the other open.

## 5. `ArgConstraint` by argument type — what each field actually checks

Constraints apply **per argument name**, and each field only accepts the type
it was built for. A field applied to the wrong type **denies the call**
(fail-closed), it does not ignore the check.

| Field | Applies to | Behaviour |
|---|---|---|
| `allowed_prefixes` | `str` | Prefix match **after resolving `..` and symlinks** (canonicalized). A `..` that stays inside the prefix is allowed; one that escapes is denied. Non-string → deny. |
| `allowed_suffixes` | `str` | `str.endswith`, same type rule. |
| `allowed_values` | any | Exact match with **exact type** (`True` is not `1`). |
| `value_types` | any | JSON types only: `null`, `boolean`, `integer`, `number`, `string`, `array`, `object`. `boolean` is not `integer`/`number`. |
| `min_length` / `max_length` | `str` | Character count (`len`), not bytes. Non-string → deny. |
| `min_items` / `max_items` | `list` | Element **count** only. Non-list → deny. |
| `min_value` / `max_value` / `exclusive_min` / `exclusive_max` | `int`/`float` | Inclusive/exclusive numeric bounds. `bool` rejected; non-finite float (`NaN`, `inf`) rejected. |
| `regex_patterns` | `str` | **Full match** (`fullmatch`), not substring. Input capped at 4096 chars. Non-string → deny. |
| `required=True` | any | A missing argument is denied; by default (`False`) a missing argument is simply not checked. |

Three sharp edges, all found by strangers using only the docs:

- **`regex_patterns` is a full match, not a prefix.** `^Atlas` denies
  `'Atlas-1'`; `^Atlas.*` allows it. If you mean "starts with", write the
  `.*` (or use `allowed_prefixes`).
- **`max_length` on a list denies everything** — the detail says
  `"length bound requires string"`. It never applies per element. Use
  `max_items` for the count, or `path` (§6) for the elements.
- **`value_types` only accepts JSON Schema names.** `"str"` raises
  `ValueError` when the `Policy` is constructed — the valid set
  (`array`, `boolean`, `integer`, `null`, `number`, `object`, `string`)
  only appears in the error message.

Two more rules that bite:

- **`strict_args_tools` is `additionalProperties: false`.** A tool listed
  there allows *exactly* the arguments that have an `ArgConstraint`
  declared for it; any other argument is denied as unexpected
  (`ARG_POLICY_VIOLATION`, `"unexpected argument(s) rejected
  (additionalProperties=false): ['extra_arg']"`). If you turn it on, declare
  a constraint for *every* legitimate argument of that tool, or you deny
  your own task.
- **Denylist beats allowlist.** A tool in both is denied
  (`TOOL_DENYLISTED`).

`max_payload_bytes` (default 1 MiB) caps the canonicalized arguments of a
single call; larger calls are denied with `PAYLOAD_TOO_LARGE`.

## 6. Nested arguments with `path` (v0.1.4)

Before v0.1.4, a list argument could only be bounded by count: the contents
inside it were invisible to the policy. That is how an instruction hidden
inside `observations` was written, stored, and re-served by the memory
server — allowed, because the gate could not see inside the list. `path`
closes that specific hole: when `path` is set, the other fields apply to
**every leaf** at that path. Segments are split by `.`; `[]` iterates a
list.

```python
from sektron_gate import ArgConstraint, GateEngine, Policy

# Memory server (tools/list: 9 tools). Allow the 6 non-destructive ones,
# denylist the 3 delete_* explicitly; constrain what lands in the graph.
policy = Policy(
    allowlist={"create_entities", "create_relations", "add_observations",
               "search_nodes", "open_nodes", "read_graph"},
    denylist={"delete_entities", "delete_relations", "delete_observations"},
    arg_constraints={
        "add_observations": {
            "observations": ArgConstraint(
                path="observations[].contents",
                max_length=200,
                regex_patterns=(r"[A-Za-z0-9 .,;:()\-']+",),
            ),
        },
        "create_entities": {
            "entities": ArgConstraint(max_items=10),
        },
        "search_nodes": {
            "query": ArgConstraint(max_length=200),
        },
    },
)
```

`path="observations[].contents"` means: for each element of the
`observations` list, take its `contents` string, and check `max_length`
and `regex_patterns` against that string. A 250-character observation is
denied; an observation containing `/`, `_`, or `@` is denied by the regex
(full match over the allowed alphabet).

What `path` does **not** do:

- It does not understand meaning. A hostile sentence written entirely in
  allowed characters still passes the shape check — the gate enforces
  shape, not intent. What stops the instruction is the same as before: the
  action it asks for must itself pass the gate (in the policy above,
  `delete_entities` is denylisted, so the requested deletion is denied
  before it reaches the server).
- It only inspects where the Policy declares a `path`. Undeclared nesting
  stays uninspected.
- **Do not combine `max_items`/`min_items` with `path` in one constraint.**
  With `path` set, *every* other field applies per leaf — and a leaf string
  is not a list, so a count bound on it denies everything. Count the list
  (no `path`) **or** inspect its leaves (`path`), in separate constraints
  for separate arguments; for the *same* argument you must choose one.

## 7. Human gate: approval that cannot be smuggled in

A tool in `human_gate_tools` needs an explicit out-of-band approval. The
approval token travels as the **`approval_token` keyword argument to
`evaluate()` — never inside the arguments.** A `_sektron_approval` key
inside the arguments is stripped at evaluation time and (v0.1.4) stripped
from `sanitized_args`; it never counts as approval.

```python
import hashlib
import hmac
from sektron_gate import GateEngine, Policy

# Load the secret from a vault in production. Never commit it.
HUMAN_GATE_SECRET = b"demo-secret-change-me"

def approval_verifier(tool_name, args_digest, token):
    """Receives (tool_name, args_digest, token); args_digest is the sha256
    of the canonical args WITHOUT the reserved key. Returns True/False."""
    expected = hmac.new(
        HUMAN_GATE_SECRET,
        f"sektron.human_gate.v1|{tool_name}|{args_digest}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, token)

policy = Policy(
    allowlist={"delete_file"},
    human_gate_tools={"delete_file"},
)
gate = GateEngine(policy, approval_verifier=approval_verifier)

# 1. Evaluate without a token: DENY (HUMAN_GATE_REQUIRED), but the decision
#    still carries the args_digest the approver must approve.
decision = gate.evaluate("delete_file", {"path": "/tmp/old.txt"})
assert decision.reason_code.value == "HUMAN_GATE_REQUIRED"
digest = decision.args_digest

# 2. The approver, out of band, computes the token for (tool, digest):
token = hmac.new(
    HUMAN_GATE_SECRET,
    f"sektron.human_gate.v1|delete_file|{digest}".encode("utf-8"),
    hashlib.sha256,
).hexdigest()

# 3. Evaluate again with the token as a kwarg:
decision = gate.evaluate("delete_file", {"path": "/tmp/old.txt"},
                         approval_token=token)
assert decision.allowed  # ALLOW
```

Fail-closed facts, all observed, not assumed:

- **No verifier configured:** any non-empty token →
  `HUMAN_GATE_INVALID` (`"human_gate tool has no approval_verifier
  configured (fail-closed)"`); missing or empty token →
  `HUMAN_GATE_REQUIRED`. With `human_gate_tools` set and no verifier, the
  tool is permanently denied.
- **Verifier returns False, or raises:** `HUMAN_GATE_INVALID`.
- A verifier that returns `True` for anything is a policy bug, not a gate
  bug — bind the token to the exact `(tool_name, args_digest)` pair, as
  above, so an approval for one call cannot be replayed for another.

## 8. Drift check: detection is not blocking

A server can change under you — new tools, removed tools, a redefined tool
(rug-pull). The gate detects drift; **it does not block on it by itself.**
The integration must re-list before the call and refuse to call when the
list moved. Two pieces of API, both public:

```python
from sektron_gate import DefinitionChangedError, ToolPinGuard, verify_tools_list

# In main(), right after m.init(): pin the tools/list you actually saw.
guard = ToolPinGuard.from_tools(m.tools_list_raw())

# In MCP.call(), before gate.evaluate(): re-list and refuse on any drift.
# (Store the guard on the client, or close over it — the point is the order:
# re-list, then evaluate, then send. Never send after a failed re-list.)
guard.verify_before_call(tool, self.tools_list_raw)
decision = gate.evaluate(tool, args)
...
```

`verify_before_call(tool_name, relist_fn)` raises `DefinitionChangedError`
if the tool is not pinned, was removed, changed definition, or the re-list
failed. The digest covers `(name, description, inputSchema)`, so even a
description-only change blocks the call — that is the design, not noise.

For a whole-list report instead of a raise:

```python
result = verify_tools_list(pinned_tools, live_tools)
if not result.ok:
    raise SystemExit(
        f"tool drift: added={result.added} removed={result.removed} "
        f"modified={result.modified} errors={result.errors}")
```

`ToolDriftResult` fields are `ok`, `reason_code`, `added`, `removed`,
`modified`, `errors`. Note the field is **`modified`, not `changed`** — an
earlier harness read a nonexistent `changed` attribute and silently got
`null` while the drift signal survived. A real drift was observed in the
wild during testing: filesystem 2.4.1 → 2.4.2 changed `edit_file`
(`modified=('edit_file',)`).

## 9. Verification via the installed package (no repo clone)

Everything above is verifiable from the installed package alone:

```bash
python3 -m venv /tmp/sektron-verify
/tmp/sektron-verify/bin/pip install sektron-gate==0.1.4
curl -fsSLO [https://raw.githubusercontent.com/sektronium/sektron/v0.1.4/docs/examples/gated_client.py](https://raw.githubusercontent.com/sektronium/sektron/v0.1.4/docs/examples/gated_client.py)
/tmp/sektron-verify/bin/python gated_client.py
# Expected: GATE summary: 4 ALLOW / 3 DENY (see the status note at the top)
```

For the full API contract, see [`docs/API-REFERENCE.md`](API-REFERENCE.md).
You can also inspect signatures directly from the installed package:

```bash
venv/bin/python -c "from sektron_gate import ArgConstraint; help(ArgConstraint)"
venv/bin/python -c "from sektron_gate import verify_tools_list; help(verify_tools_list)"
venv/bin/python -c "import sektron_gate; print(sektron_gate.__all__)"
```

The public surface is: `ArgConstraint`, `GateEngine`, `Policy`, `Decision`,
`ReasonCode`, `ToolPinGuard`, `ToolDriftResult`, `DefinitionChangedError`,
`CanonicalizationError`, `APPROVAL_SMUGGLE_KEY`, `canonical_json`,
`sha256_canonical`, `definition_digest`, `verify_tools_list`.

## 10. Denial reason codes

Every denial carries one of these `reason_code` values (the full enum is
`sektron_gate.ReasonCode`):

| Code | Meaning |
|---|---|
| `ALLOWED` | All 5 policy stages satisfied. |
| `DENY_ALL_ACTIVE` | `Policy.deny_all` is on — the kill-switch. |
| `TOOL_DENYLISTED` | Tool is in `denylist` (denylist beats allowlist). |
| `TOOL_NOT_ALLOWLISTED` | Tool is not in `allowlist`. |
| `INVALID_ARGUMENTS` | Empty tool name, arguments not a mapping, or canonicalization failed. |
| `PAYLOAD_TOO_LARGE` | Canonical args exceed `max_payload_bytes` (default 1 MiB). |
| `ARG_POLICY_VIOLATION` | An `ArgConstraint` failed, or an unexpected argument under `strict_args_tools`. |
| `HUMAN_GATE_REQUIRED` | Human-gate tool called without an approval token. |
| `HUMAN_GATE_INVALID` | Token did not verify, no verifier configured, or the verifier raised. |
| `TOOL_SHADOWING_DETECTED` | Drift check found added/removed/modified tools, or a malformed list. |

## 11. Honest limits

- **The gate is structural.** It never reads file contents and never detects
  an injected instruction. What stops an instruction hidden in a file or an
  observation is the policy — no email tool, no delete tool, nothing outside
  the allowlist for the instruction to reach. That is the design, not a bug.
  Obedience to an injected instruction *with* the gate in front has not
  been measured; without the gate, a small control (3 attempts, 3 channels)
  showed 0 obedience — that is a property of that test setup, not a
  guarantee.
- **Nested content is inspectable only where the Policy declares a `path`**
  (§6). Everything else nested stays invisible, and shape checks never
  become meaning checks.
- **The prefix primitive is a string primitive, not a host primitive.** It
  matches the (canonicalized) argument string; it cannot express "only
  public hosts". A policy that needs host classification must resolve and
  classify the host itself — see the Rust companion `sektron-ssrf`
  (docs.rs, crate `sektron-ssrf`), which classifies a resolved `IpAddr`;
  the path is resolve → classify, and the gate's prefix check is not a
  substitute for it.
- **Public MCP SDK examples use camelCase; the Python SDK 2.3.0 uses
  snake_case.** `tool.inputSchema` → `input_schema`,
  `result.isError` → `is_error`. A first use can break *after* the gate
  allows and the server executes — the cost is a re-run, not a security
  failure, but it is the reader who pays it. The stdlib client in §3 avoids
  the SDK entirely for this reason.
- **A slow server response blocks the task for its full duration.** The gate
  adds no timeout, concurrency, or queueing: a 3-step task against a
  20-second first response measured 20.17 s total, with no duplicated calls.
  If a step can hang, the timeout belongs in your client.
- **A denied call is logged by your client, not by the server** — the server
  never sees it, so check your own log to audit denies.
- **Prefix checks resolve `..` and symlinks before comparing** (v0.1.3,
  M1/BF-30), so equivalent paths that stay inside are allowed and escapes
  are denied.
- **`max_payload_bytes` (default 1 MiB)** caps the canonicalized arguments
  of a single call; larger calls are denied with `PAYLOAD_TOO_LARGE`.

## 12. What changed in v0.1.4

- `Decision.sanitized_args`: every decision now carries the evaluated args
  minus `_sektron_approval`. Forward it, never the raw args (SUR-001).
- `ArgConstraint(path=...)`: the other fields now apply to every leaf at
  that path — segments by `.`, `[]` iterates a list (SUR-002 / N5).
- Everything else in this tutorial (the 5-stage pipeline, the reason
  codes, the drift API, the human-gate hook) is the v0.1.3 surface,
  unchanged.
