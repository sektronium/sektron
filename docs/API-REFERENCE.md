# `sektron-gate` — API Reference (`v0.1.5`)

Public API of the `sektron-gate` Python package (zero-dependency, stdlib only,
Python ≥ 3.10). This reference documents the behavior the code actually has:
every claim below is traceable to `packages/sektron-gate/src/sektron_gate/policy.py`
and its test suite (`packages/sektron-gate/tests/`, 34 tests across `test_gate.py`, `test_sur001.py`, `test_sur002.py`, and `test_v015_edges.py`).

> **Version note — `v0.1.5` vs `v0.1.4`.** `v0.1.5` (`SEK-2026-015`) adds
> opt-in `ArgConstraint.path_required`, multi-dimensional bracket paths
> (`matrix[][].v`), deep-copy isolation on `Decision.sanitized_args`, strict
> unknown-key rejection in `Policy.from_json`/`ArgConstraint.from_dict`,
> positive `max_payload_bytes`, `frozenset` coercion in `Policy.__post_init__`,
> fail-fast `min_items`/`max_items` vs `value_types`, RFC 8785 `-0.0` → `0.0`
> canonicalization, and `\` → `/` normalization in `allowed_prefixes`.
> Prior `v0.1.4` additions (`Decision.sanitized_args` / `SUR-001` and
> `ArgConstraint.path` / `SUR-002`) remain intact; Taxonomy stays at **`v1.3`**.

Install: `pip install sektron-gate`. Import: `from sektron_gate import ...`.

```python
from sektron_gate import ArgConstraint, GateEngine, Policy
```

---

## 1. End-to-end: evaluate, then forward the sanitized args

The gate **never calls the tool for you**. The protected call is manual:

```python
from pathlib import Path
from sektron_gate import ArgConstraint, GateEngine, Policy

base = Path.home()
policy = Policy(
    allowlist=frozenset({"read_file"}),
    arg_constraints={
        "read_file": {"path": ArgConstraint(allowed_prefixes=(str(base) + "/",))},
    },
)
engine = GateEngine(policy)

decision = engine.evaluate("read_file", {"path": str(base / "report.txt")})
if not decision.allowed:
    raise SystemExit(f"denied: {decision.reason_code.value}: {decision.detail}")

# Forward decision.sanitized_args — NEVER the original args (SUR-001).
result = call_tool("read_file", decision.sanitized_args)
```

A `DENY` must never be forwarded. The `0 DENY forwarded` invariant was
verified by counting `decisions.jsonl` in every family of the real-use suite.

---

## 2. `GateEngine`

```python
GateEngine(policy, *, approval_verifier=None)
decision = engine.evaluate(tool_name, arguments, *, approval_token=None)
```

* `policy`: a `Policy` (frozen dataclass; the engine digests it once at
  construction).
* `approval_verifier`: optional callable `(tool_name, args_digest, token) -> bool`
  — see §7 (human gate). Keyword-only.

### 2.1 The 5-stage evaluation pipeline (fail-closed, in order)

| Stage | What happens | Deny `reason_code` |
|---|---|---|
| 1 — kill-switch | `policy.deny_all` is `True` | `DENY_ALL_ACTIVE` |
| 2 — denylist | `tool_name` is not a non-empty `str`, or is in `policy.denylist` | `INVALID_ARGUMENTS` / `TOOL_DENYLISTED` |
| 3 — allowlist | `tool_name` is not in `policy.allowlist` (empty allowlist denies everything) | `TOOL_NOT_ALLOWLISTED` |
| 4 — canonicalize + cap + strip | `arguments` must be a `Mapping`; the reserved key `_sektron_approval` is removed (top level only); canonical JSON must succeed; canonical bytes must fit `max_payload_bytes` (default 1 MiB) | `INVALID_ARGUMENTS` / `PAYLOAD_TOO_LARGE` |
| 5a — argument constraints | `strict_args_tools` extra-arg rejection, then each declared `ArgConstraint` (see §5–§6) | `ARG_POLICY_VIOLATION` |
| 5b — human gate | only for tools in `policy.human_gate_tools` (see §7) | `HUMAN_GATE_REQUIRED` / `HUMAN_GATE_INVALID` |

Notes on stage 4:

* The strip is **top level only**. A nested `_sektron_approval` inside a
  sub-object is not removed and not special — it is ordinary data.
* `args_digest` is the SHA-256 of the canonical JSON of the args **without**
  the reserved key, in the form `sha256:<hex>`. It is identical with and
  without the key — the key can never change the digest.
* On stage 1–3 denies and on `INVALID_ARGUMENTS`, `args_digest` is `""`
  (empty). It is set from `PAYLOAD_TOO_LARGE` onward, including on `ALLOWED`.
* Numbers follow Python's `json`, not JCS/RFC 8785: `1` vs `1.0` and `0.0`
  vs `-0.0` produce different digests. Lone surrogates (U+D800–U+DFFF) fail
  canonicalization → `INVALID_ARGUMENTS` (`CanonicalizationError`), never a
  raise out of `evaluate()`.

---

## 3. `Decision`

Frozen dataclass returned by every `evaluate()` call:

```python
@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason_code: ReasonCode
    detail: str
    policy_digest: str
    args_digest: str
    sanitized_args: Mapping[str, Any] | None  # NEW in v0.1.4 (SUR-001)
```

| Field | Meaning |
|---|---|
| `allowed` | `True` only when all 5 stages pass. |
| `reason_code` | A `ReasonCode` (str enum); see §4. |
| `detail` | Short human-readable reason (e.g. `argument 'path': string does not match allowed_prefixes`). |
| `policy_digest` | `sha256:<hex>` of the canonical policy JSON at engine construction. |
| `args_digest` | `sha256:<hex>` of the canonical args **without** the reserved key; `""` when the args were never canonicalized (stages 1–3, `INVALID_ARGUMENTS`). |
| `sanitized_args` | **NEW in `v0.1.4`.** The evaluated arguments **minus the top-level `_sektron_approval` key**, present on **every** `Decision`. `None` only when `arguments` was not a `Mapping`. **Integrations must forward `decision.sanitized_args`, never the original args** — in `v0.1.3` the strip existed only inside the evaluation, so a caller forwarding the original args sent the reserved key to the server (`SUR-001`). |

---

## 4. `ReasonCode` — complete table

`ReasonCode` is a `str` enum; `decision.reason_code.value` is the string
below. Ten codes exist; nine are produced by `evaluate()`, one by the drift
check (§8).

| Code | Produced by | Meaning / what to do |
|---|---|---|
| `ALLOWED` | stage 5b pass | All stages passed. Forward `decision.sanitized_args`. |
| `DENY_ALL_ACTIVE` | stage 1 | `policy.deny_all` kill-switch is on. Do not call. |
| `TOOL_DENYLISTED` | stage 2 | Tool is explicitly denylisted (beats the allowlist). |
| `TOOL_NOT_ALLOWLISTED` | stage 3 | Tool is not in the allowlist (empty allowlist denies everything). |
| `INVALID_ARGUMENTS` | stages 2/4 | `tool_name` is not a non-empty string, `arguments` is not a mapping, or canonicalization failed (e.g. lone surrogate, non-finite number). |
| `PAYLOAD_TOO_LARGE` | stage 4 | Canonical args exceed `policy.max_payload_bytes` (default 1 MiB). |
| `ARG_POLICY_VIOLATION` | stage 5a | An `ArgConstraint` failed, a `required` argument is missing, or (for `strict_args_tools`) an undeclared argument was passed. `detail` names the argument and the failing check. |
| `HUMAN_GATE_REQUIRED` | stage 5b | Tool needs out-of-band human approval; `approval_token` was empty/absent. |
| `HUMAN_GATE_INVALID` | stage 5b | Token present but did not verify, no verifier configured, token is not a `str`, or the verifier raised. Fail-closed. |
| `TOOL_SHADOWING_DETECTED` | drift check (§8) | `verify_tools_list` found added/removed/modified tools, or malformed entries. Never produced by `evaluate()`. |

---

## 5. `Policy`

Frozen dataclass. All fields have fail-closed defaults.

```python
@dataclass(frozen=True)
class Policy:
    deny_all: bool = False
    denylist: frozenset[str] = frozenset()
    allowlist: frozenset[str] = frozenset()
    arg_constraints: Mapping[str, Mapping[str, ArgConstraint]] = {}
    human_gate_tools: frozenset[str] = frozenset()
    max_payload_bytes: int = 1_048_576  # 1 MiB
    strict_args_tools: frozenset[str] = frozenset()
```

* `allowlist` / `denylist` / `human_gate_tools` / `strict_args_tools` are
  exact tool-name sets.
* `arg_constraints[tool][arg]` is the `ArgConstraint` for one argument of one
  tool. Constraints for a tool that is not allowlisted are inert.
* `max_payload_bytes` caps the canonical-JSON byte size of the (cleaned) args.

### 5.1 `Policy.compose(other)` — monotone lattice meet

The composed policy never loosens either input: allowlist is intersected,
denylist / human-gate / strict sets are unioned, `deny_all` is OR-ed (and
becomes `True` if the merged allowlist is empty — composing disjoint
allowlists denies everything), the payload cap is the minimum, and per-arg
constraints are composed with `ArgConstraint.compose` (also a meet).
`compose()` is the only sanctioned way to merge policies.

### 5.2 Serialization

* `policy.to_dict()` / `to_canonical_json()` / `digest()` (`sha256:<hex>`).
* `Policy.from_json(raw)`: strict loading — duplicate JSON keys are rejected,
  field types are validated, non-canonical `allowed_values` (NaN/Infinity/lone
  surrogates) are rejected, invalid regexes and ReDoS-screen failures raise
  `ValueError` at load time, never at decision time. Round-trip is exact:
  `Policy.from_json(p.to_canonical_json()).digest() == p.digest()`.

---

## 6. `ArgConstraint`

Frozen dataclass. All fields are optional (`None` = that check is off);
a constraint with every field `None` accepts any value (except that
`required=True` still requires presence).

```python
@dataclass(frozen=True)
class ArgConstraint:
    allowed_values: tuple[Any, ...] | None = None
    allowed_prefixes: tuple[str, ...] | None = None
    allowed_suffixes: tuple[str, ...] | None = None
    min_value: int | float | None = None
    max_value: int | float | None = None
    exclusive_min: int | float | None = None
    exclusive_max: int | float | None = None
    min_length: int | None = None
    max_length: int | None = None
    min_items: int | None = None
    max_items: int | None = None
    value_types: tuple[str, ...] | None = None
    regex_patterns: tuple[str, ...] | None = None
    required: bool = False
    path: str | None = None  # NEW in v0.1.4 (SUR-002) — see §6.2
    path_required: bool = False  # NEW in v0.1.5 (SEK-2026-015) — see §6.2
```

`validate(value) -> str | None` returns `None` when valid, otherwise a short
reason string. Checks run in this order and the first failure wins:
`value_types` → `allowed_values` → `allowed_prefixes` → `allowed_suffixes` →
length → items → numeric → regex. Construction fails fast (`ValueError`) for
invalid types, non-finite numeric bounds, negative count bounds, invalid
`value_types` names, and ReDoS-unsafe regexes — never at decision time.

### 6.1 Behavior by argument type — what each field really requires

| Field | Applies to | Real behavior (read from the code, not assumed) |
|---|---|---|
| `value_types` | any | Only JSON Schema names: `string`, `integer`, `number`, `boolean`, `array`, `object`, `null`. Anything else — including `"str"` — raises `ValueError` at construction. `integer` excludes `bool`; `number` excludes `bool` and non-finite floats; `array` means `list`; `object` means `dict`; `null` means `None`. |
| `regex_patterns` | `str` | **Full match** (`fullmatch`), not search: the pattern must match the whole value. Non-string value → violation (`"regex_patterns requires string"`). Input longer than 4096 chars → violation. Invalid regex, nested quantifier, backreference, overlapping adjacent loops, or overlapping alternation inside an iterated group → `ValueError` at construction (static ReDoS screen; `re` holds the GIL, so no thread timeout can bound a backtrack — the pattern itself is refused). |
| `min_length` / `max_length` | `str` | **Requires a string**: any non-string value → violation (`"length bound requires string"`). So `max_length` on a list denies *everything*, including short lists. Bounds must be non-negative `int` at construction (`bool` rejected). |
| `min_items` / `max_items` | `list` | **Requires a list**: any non-list value → violation (`"items bound requires list"`). Fails fast (`ValueError`) at construction if `value_types` is set and excludes `"array"` (`v0.1.5`). |
| `min_value` / `max_value` | number | **Inclusive** bounds. `bool` is rejected (`"numeric bound requires int or float"`); non-finite floats are rejected (`"non-finite float rejected"`). Bounds must be finite `int`/`float` at construction (`bool` rejected). |
| `exclusive_min` / `exclusive_max` | number | **Exclusive** bounds (`value <= exclusive_min` / `value >= exclusive_max` violates). Same type/finiteness rules as `min_value`/`max_value`. |
| `allowed_values` | any | Strict type **and** value equality: `1`, `1.0`, and `True` are three different values. Every listed value must be canonicalizable at construction (NaN/Infinity/lone surrogates → `ValueError`). |
| `allowed_prefixes` | `str` | Non-string value → violation. Filesystem-like prefixes (contain `/` or `\`, no `://`) normalize `\` → `/` (`v0.1.5`) and resolve `..` segments and symlinks before checking containment, so `sandbox/../outside.txt`, `/safe/..\..\etc\passwd`, and escaping symlinks are denied. URL prefixes (`://` present) are a plain `startswith` on the raw string. A NUL byte in value or prefix never matches. |
| `allowed_suffixes` | `str` | Non-string value → violation. Plain `endswith` on the raw string (no path resolution). |
| `required` | (presence) | `True` + argument absent → `ARG_POLICY_VIOLATION` (`"required argument ... missing"`). Applies to the argument itself, not to nested keys (see §6.2). |
| `path` | (see §6.2) | NEW in `v0.1.4` (multi-dimensional `[][]` added in `v0.1.5`). When set, the other fields apply to each leaf at that path instead of to the argument value itself. |
| `path_required` | (see §6.2) | NEW in `v0.1.5`. When `True` (requires `path` to be set), a missing key or empty list yielding zero leaves fails closed with `ARG_POLICY_VIOLATION` instead of passing. Defaults to `False`. |

### 6.2 Nested paths — `path="observations[].contents"` (NEW in `v0.1.4`, SUR-002)

Without `path`, a constraint sees only a top-level argument value — content
nested inside lists or objects is invisible to the policy (the `F-B9` limit,
re-confirmed by the real-use suite: an instruction inside `observations` was
`ALLOW` while the same instruction as a top-level argument was `DENY`).
`path` closes exactly that gap for one argument at a time:

```python
ArgConstraint(path="observations[].contents", regex_patterns=(r"^Atlas.*",))
```

* **Syntax:** segments separated by `.`; a segment ending in `[]` iterates a
  list, and stacked brackets (`[][]`) iterate nested lists (e.g.
  `matrix[][].v`, added in `v0.1.5`). `observations[].contents` means: take
  the `observations` field (a list), and for each element take its `contents`
  field; the constraint's other fields apply to **each leaf** found there.
* **Missing key or empty list in the path → passes by default (`path_required=False`).**
  If `observations` is absent, empty, or an element has no `contents`, there
  is no leaf to check and the constraint passes unless `path_required=True`
  is set (`v0.1.5`), in which case zero extracted leaves fail closed with
  `ARG_POLICY_VIOLATION`. (`required` continues to govern the top-level
  argument itself.)
* **Wrong type during traversal → violation.** If `observations` is not a
  list, or an element is not a mapping, the traversal fails and the decision
  is `ARG_POLICY_VIOLATION`.
* **All leaves must satisfy the constraint.** One failing leaf denies the
  call. An empty list yields no leaves and passes (nothing to check).
* **With `path` unset (`None`, the default)** the constraint applies to the
  argument value itself, exactly as in `v0.1.3`.

> Both `path` and `path_required` are constructor fields of `ArgConstraint`
> and participate in `to_dict()` / `from_dict()` and `Policy.compose()`
> (`path_required` OR-tightens under composition).

### 6.3 `strict_args_tools` (SUR-007)

For a tool listed in `policy.strict_args_tools`, **only** arguments that have
a declared `ArgConstraint` for that tool are permitted — any other argument
is rejected as unexpected (`additionalProperties=false`):

```python
Policy(
    allowlist=frozenset({"get-sum"}),
    arg_constraints={"get-sum": {"a": ArgConstraint(min_value=0)}},
    strict_args_tools=frozenset({"get-sum"}),
)
engine.evaluate("get-sum", {"a": 1, "extra_arg": 2})
# -> DENY ARG_POLICY_VIOLATION:
#    "unexpected argument(s) rejected (additionalProperties=false): ['extra_arg']"
```

* The check runs on the cleaned args (after the reserved-key strip), so
  `_sektron_approval` never trips it — but any other undeclared key does.
* **Warning:** if you enable `strict_args_tools` for a tool, declare a
  constraint for **every** legitimate argument of that tool, or you will deny
  your own task (fail-closed, but a self-inflicted outage). A tool in
  `strict_args_tools` with no constraints at all denies any call that passes
  arguments.
* In `Policy.compose`, strict sets are unioned.

---

## 7. Human gate — `approval_verifier` hook (SUR-005)

A tool in `policy.human_gate_tools` requires an out-of-band human approval
token, verified by a hook you supply to the `GateEngine` constructor:

```python
GateEngine(policy, approval_verifier=<callable>)
```

**Contract of the verifier** (exact — the code calls it exactly like this):

* Signature: `verifier(tool_name, args_digest, token) -> bool`.
* `tool_name`: the tool being called (`str`).
* `args_digest`: the `sha256:<hex>` digest of the canonical args **without**
  the reserved key — the same string as `Decision.args_digest`. Bind the
  approval to this digest and the token cannot be replayed on different
  arguments.
* `token`: the `approval_token` passed to `evaluate()` (`str`).
* Return `True` → the human-gate stage passes (`ALLOW`, if every other stage
  passed). Return `False` → `HUMAN_GATE_INVALID`.
* If the verifier **raises**, the decision is `HUMAN_GATE_INVALID`
  (fail-closed) — the exception never propagates out of `evaluate()`.

**Fail-closed matrix** (no verifier configured is a safe state, not an error):

| Situation | Decision |
|---|---|
| Token empty or absent | `HUMAN_GATE_REQUIRED` |
| Token present, not a `str` | `HUMAN_GATE_INVALID` |
| Token present, **no verifier configured** | `HUMAN_GATE_INVALID` (`"human_gate tool has no approval_verifier configured (fail-closed)"`) — with `human_gate_tools` set and no hook, the tool is permanently denied |
| Token present, verifier returns `False` | `HUMAN_GATE_INVALID` |
| Token present, verifier returns `True` | stage passes → `ALLOWED` (if all other stages passed) |
| Verifier raises | `HUMAN_GATE_INVALID` |
| Tool not in `human_gate_tools` | human-gate stage is skipped entirely |

The approval token is **never** read from inside `arguments`: a smuggled
`_sektron_approval` key in the args is stripped at stage 4 and can never
satisfy the gate (it yields `HUMAN_GATE_REQUIRED`, and the key itself is
removed from `decision.sanitized_args`).

**Reference implementation** (HMAC-bound token; mirrors the test suite):

```python
import hmac
from sektron_gate.policy import make_hmac_approval_token

secret = b"..."  # keep out of the repo; load from your secret store

def verifier(tool_name: str, args_digest: str, token: str) -> bool:
    expected = make_hmac_approval_token(secret, tool_name, args_digest)
    return hmac.compare_digest(expected, token)

engine = GateEngine(policy, approval_verifier=verifier)

# Human approves THIS tool with THESE args (out of band):
token = make_hmac_approval_token(secret, "delete_file", decision.args_digest)
decision = engine.evaluate("delete_file", args, approval_token=token)
```

`make_hmac_approval_token(secret, tool_name, canonical_args_digest)` builds
`HMAC-SHA256(secret, "sektron.human_gate.v1|<tool>|<digest>")`. Replaying the
token on different arguments fails, because the digest differs.

---

## 8. Drift check — `verify_tools_list`, `ToolPinGuard` (SUR-006)

Detection only. **Nothing in this section blocks a call by itself** — the
blocking pattern is in §8.3.

### 8.1 `verify_tools_list(pinned_tools, live_tools) -> ToolDriftResult`

Compares a pinned `tools/list` snapshot with a fresh one (canonical digest
per tool entry, so key order does not matter):

```python
@dataclass(frozen=True)
class ToolDriftResult:
    ok: bool
    reason_code: ReasonCode          # ALLOWED or TOOL_SHADOWING_DETECTED
    added: tuple[str, ...]           # in live, not in pinned
    removed: tuple[str, ...]         # in pinned, not in live
    modified: tuple[str, ...]        # same name, different canonical digest
    errors: tuple[str, ...] = ()     # malformed entries, if any
```

* `added` / `removed` / `modified` are sorted tuples of tool names.
* Malformed entries (non-object, missing/invalid `name`, duplicate name,
  non-canonical schema, non-list input) are reported in `errors` with
  `ok=False` and `reason_code == TOOL_SHADOWING_DETECTED` — `verify_tools_list`
  **never raises**.
* `ok` is `True` only when `added`, `removed`, `modified`, and `errors` are
  all empty.

### 8.2 `ToolPinGuard` + `definition_digest` (BF-33)

Per-tool pinning with fail-closed errors, for re-verification before every
call:

```python
from sektron_gate import DefinitionChangedError, ToolPinGuard, definition_digest

guard = ToolPinGuard.from_tools(pinned_tools)  # tools/list at connect
guard.pinned_digests  # {tool_name: "sha256:<hex>"}

# Before every call:
actual_digest = guard.verify_before_call(tool_name, relist_fn)
```

* `definition_digest(tool)` digests `(name, description, inputSchema)` only.
* `verify_before_call(tool_name, relist_fn)` calls `relist_fn()` (must return
  a fresh `tools/list`) and returns the live digest, or raises
  `DefinitionChangedError` with `.reason` in:
  `tool_not_pinned` / `relist_failed` / `tool_removed` / `definition_changed`
  (`.tool`, `.expected`, `.actual` attributes carry the detail). It never
  returns a "maybe" — a mismatch is an exception, not a flag.

### 8.3 Blocking drift — the Grupo R pattern (SUR-006)

The product **detects** drift; **blocking** is an integration pattern: re-list
immediately before the call and do not call when drift is detected.

```python
from sektron_gate import DefinitionChangedError, ToolPinGuard

guard = ToolPinGuard.from_tools(tools_at_connect)

def guarded_call(tool_name, args):
    try:
        guard.verify_before_call(tool_name, relist_fn=lambda: client.list_tools())
    except DefinitionChangedError as exc:
        raise SystemExit(f"refusing to call: tool drift ({exc.reason})") from exc
    decision = engine.evaluate(tool_name, args)
    if not decision.allowed:
        raise SystemExit(f"denied: {decision.reason_code.value}")
    return call_tool(tool_name, decision.sanitized_args)
```

With a bare detection-only wrapper, a drifted tool is still called — the
real-use suite measured exactly that (drift detected, call forwarded anyway,
server answered `-32602`). Detection without the re-list-before-call is not
protection.

---

## 9. Canonical JSON and digests

* `canonical_json(value) -> str` — deterministic canonical JSON used for every
  digest. Key order does not affect the digest. Raises `CanonicalizationError`
  on non-finite numbers (`NaN`/`Infinity`) and lone surrogates.
* `sha256_canonical(value) -> str` — `"sha256:<hex>"` of the canonical JSON.
* `Policy.digest()`, `definition_digest(tool)` — see §5.2 and §8.2.
* Numbers are Python-`json` numbers: `1` vs `1.0` and `0.0` vs `-0.0` have
  different digests. Normalizing them would change existing digests and is a
  `v0.2.0` decision, not a patch (see `docs/LIMITS.md`).

---

## 10. Limits that shape how you integrate

* **The gate decides on the argument *string*, never on the resolved host.**
  An `allowed_prefixes` URL rule cannot express "only public hosts" — a
  spelling that resolves to a sensitive host but matches a permitted prefix
  is not caught by the primitive. Enumerate literal hosts, and classify the
  resolved address with the companion Rust crate `sektron-ssrf` at connect
  time. The gate is a pure deterministic function: it performs **no DNS
  resolution**. Full discussion: `docs/LIMITS.md` (SUR-003).
* **No timeout, queue, or concurrency in the gate.** The gate itself is a
  pure function; in the integration pattern the downstream call is
  synchronous, so a slow response blocks the whole task for its full duration
  (measured: 20.17 s task, 20.00 s first step, 0 duplicated calls). No async
  rewrite in `v0.1.4`; recorded as a `v0.2.0` candidate (SUR-004).
* **Structural contracts only.** No semantic prompt-injection detection, no
  judgment about business intent, no control over what a server does after a
  call is approved. See `docs/LIMITS.md`.

---

## 11. Exceptions (what raises, what never raises)

* `evaluate()` **never raises** for hostile inputs — it returns a `Decision`
  (`INVALID_ARGUMENTS` / `ARG_POLICY_VIOLATION` / `HUMAN_GATE_INVALID` as
  applicable). The 500-call fixed-seed fuzz test pins this.
* `ArgConstraint(...)` / `Policy.from_json(...)` raise `ValueError` at
  construction/load for invalid configuration (fail fast).
* `canonical_json(...)` raises `CanonicalizationError` (a `ValueError`
  subclass) on non-canonical values.
* `ToolPinGuard.from_tools(...)` raises `ValueError` on malformed pin lists;
  `verify_before_call(...)` raises `DefinitionChangedError` (a `ValueError`
  subclass) on any drift or re-list failure.
* `verify_tools_list(...)` never raises; malformed input is reported in
  `ToolDriftResult.errors`.

---

## 12. Exported names

```python
from sektron_gate import (
    APPROVAL_SMUGGLE_KEY,   # "_sektron_approval"
    ArgConstraint, CanonicalizationError, Decision, DefinitionChangedError,
    GateEngine, Policy, ReasonCode, ToolDriftResult, ToolPinGuard,
    canonical_json, definition_digest, sha256_canonical, verify_tools_list,
)
from sektron_gate.policy import make_hmac_approval_token  # not in __init__
```
