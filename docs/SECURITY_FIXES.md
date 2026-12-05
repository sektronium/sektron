# Security Fixes Ledger (`v0.1.0` → `v0.1.5`)

Every security fix in `sektron` is recorded using a fixed 6-field structure so engineers, TPRM reviewers, and auditors can verify what broke, what invariant replaced it, how regression is proven, and where the fix stops.

---

### `SEK-2026-001` · `BF-03` (`CWE-1333`) · High · Fixed in `v0.1.1`
* **Surface:** `packages/sektron-gate/src/sektron_gate/policy.py` (`has_nested_quantifier`, `ArgConstraint.__post_init__`)
* **Failure before fix:** Patterns such as `^(a+)+$` stalled Python's `re` engine for `56.3 s` on 30 chars (thread timeouts fail because `re` holds the GIL). A first-pass scanner was still bypassed by nested wrapper groups (`^((a+))+$`, `^(?:(a+))+$` > `2.0 s` on 28 chars), adjacent iterating quantifiers (`^a+a+a+a+b$` > `2.0 s` on 4 KiB), overlapping alternations (`^(a|aa)+$`), and backreferences (`^(a+)\1+b$`).
* **Invariant enforced:** Patterns are compiled and statically screened at construction (`ValueError` at load time, never at decision time). Quantifier presence propagates through wrapper groups, backreferences are denied, adjacent iterating quantifiers without a separator are denied, and overlapping alternations inside iterated groups are denied while preserving disjoint literal alternations (`(a|b)+`, `(foo|bar|baz)+`).
* **Regression proof:** `TestSektronGate.test_regex_invalid_and_nested_quantifier_patterns_rejected_at_construction` and `test_wave9_redos_bypasses_and_fail_closed_edges` (`PYTHONPATH=packages/sektron-gate/src python3 -W error -m unittest discover -s packages/sektron-gate/tests`).
* **Declared limit:** Conservative structural screen for stdlib `re`; does not replace a linear-time NFA/DFA engine (e.g. RE2) for arbitrary user-authored regexes.

### `SEK-2026-002` · `BF-04`, `BF-05`, `BF-17`, `BF-29` (`CWE-20`) · High · Fixed in `v0.1.1`
* **Surface:** `packages/sektron-gate/src/sektron_gate/policy.py` (`Policy.from_json`, `ArgConstraint`) and `canonical.py` (`_validate_str`)
* **Failure before fix:** Duplicate JSON keys used last-wins semantics; malformed policy field types surfaced as `TypeError` during evaluation; `allowed_values: [NaN]` passed load and crashed `Policy.digest()`; lone UTF-16 surrogates (`\ud800`) in keys or values escaped `CanonicalizationError` as `UnicodeEncodeError`.
* **Invariant enforced:** `Policy.from_json` rejects duplicate keys via `object_pairs_hook`, validates all field types and `allowed_values` canonicalizability at load time, and `canonical_json` rejects lone surrogates in both object keys and string values.
* **Regression proof:** `test_policy_from_json_rejects_bad_types_at_load`, `test_policy_from_json_rejects_duplicate_keys`, `test_lone_surrogate_arguments_deny_without_raising`, `test_wave9_redos_bypasses_and_fail_closed_edges`.
* **Declared limit:** JSON numeric normalization (`1` vs `1.0`, `BF-06`) remains intentionally unchanged in `v0.1.x` and is documented in `docs/LIMITS.md`.

### `SEK-2026-003` · `BF-04`, `BF-08`, `BF-09` (`CWE-20` / `CWE-754`) · High · Fixed in `v0.1.1`
* **Surface:** `packages/sektron-gate/src/sektron_gate/policy.py` (`GateEngine.evaluate`, `_tools_index`, `verify_tools_list`)
* **Failure before fix:** `verify_tools_list` raised `KeyError`/`TypeError`/`CanonicalizationError` on non-list inputs, missing names, `NaN`, or lone surrogates and accepted duplicate tool names; `GateEngine.evaluate` propagated exceptions from `approval_verifier` and forwarded non-string `approval_token` (e.g. `True`) directly to the verifier.
* **Invariant enforced:** `verify_tools_list` never raises — malformed lists, duplicate names, and non-canonical schemas return `ToolDriftResult(ok=False, reason_code=TOOL_SHADOWING_DETECTED, errors=...)`. `GateEngine.evaluate` requires `str` `approval_token` and turns any `approval_verifier` `Exception` into `Decision(allowed=False, reason_code=HUMAN_GATE_INVALID)` (`BaseException` such as `KeyboardInterrupt`/`SystemExit` propagates).
* **Regression proof:** `test_verify_tools_list_malformed_entries_deny_without_raising`, `test_wave9_redos_bypasses_and_fail_closed_edges`.
* **Declared limit:** Verifies structural contract and callback safety; cryptographic strength of custom `approval_verifier` callbacks remains the caller's responsibility.

### `SEK-2026-004` · `BF-01`, `BF-20`, `BF-28` (`CWE-400` / `CWE-404`) · High · Fixed in `v0.1.1`
* **Surface:** `tools/sektron-ctk/run_ctk.py` (`_run_adapter_capped`, `invoke_adapter`)
* **Failure before fix:** Unbounded `subprocess.run(capture_output=True)` allowed a 200 MB-printing adapter to drive peak RSS to `617.9 MB`; hanging adapters crashed the entire run with `TimeoutExpired`; timed-out or capped subprocesses leaked open `stdout` pipes (`ResourceWarning`).
* **Invariant enforced:** Incremental stdout reader caps adapter output at `1 MiB` (killing overflow adapters and scoring `INVALID_OUTPUT`), routes stderr to `/dev/null`, converts timeouts (`--timeout`) into per-vector `TIMEOUT` verdicts, and closes `proc.stdout` + reaps children in `finally`/`except`.
* **Regression proof:** `TestRunCtk.test_chatty_adapter_stdout_is_capped` under `python3 -W error -m unittest discover -s tools/sektron-ctk/tests`.
* **Declared limit:** Uses POSIX `select.select` on pipes (Linux/macOS/WSL2); does not sandbox adapter CPU or network activity outside stdout/timeout bounds.

### `SEK-2026-005` · `BF-02`, `BF-08`, `BF-09`, `BF-26` (`CWE-22` / `CWE-754`) · Critical · Fixed in `v0.1.1`
* **Surface:** `tools/sektron-ctk/run_ctk.py` (`main`, `invoke_adapter`) and `run.sh` (gate 3)
* **Failure before fix:** Empty or pass-only corpora scored `CONFORMANT`; manifest entries with `"file": "../outside.json"` escaped `--vectors-dir` and passed qualification; duplicate vector IDs overwrote results silently; missing `corpus_version`/fields/files raised tracebacks; `--timeout <= 0` was accepted; string `errors` unpacked char-by-char; a crashing adapter satisfied exit-code-only negative control.
* **Invariant enforced:** Runner fails closed (`FATAL`) on empty/pass-only corpora, missing `corpus_version`/fields/files, duplicate IDs, non-positive `--timeout`, and any resolved vector path outside `--vectors-dir` (`is_relative_to`). Non-list adapter `errors` scores `PROTOCOL_ERROR`. `run.sh` requires `NON-CONFORMANT` plus `DANGEROUS_UNDETECTED_FAILURE` in the negative-control Markdown report.
* **Regression proof:** `TestRunCtk` (`8/8` tests under `python3 -W error`) and `bash run.sh` gate 3.
* **Declared limit:** Confinement prevents path traversal relative to `--vectors-dir`; operator must still trust the integrity of the local directory holding the frozen corpus.

### `SEK-2026-006` · `BF-04`, `BF-12`, `BF-17`, `BF-29` (`CWE-20`) · Critical · Fixed in `v0.1.1`
* **Surface:** `tools/sektron-ctk/reference_adapter.py` (`verify_bundle`) and `tools/sektron-ctk/vectors/` (`CTK-011`..`CTK-019`)
* **Failure before fix:** `ts=NaN` followed by rollback (`-999999`) returned `PASS`; `args=[]` matched a human-gate receipt bound to `args={}`; `bool` (`True`) passed as `seq`/`ts`/`event_count`; string policy lists (`"exec_shell"`) became character sets; unhashable fields (`rpc_id=[]`, `tool=[]`, `receipt_id=[]`), `human_gates=123`, and lone surrogates crashed `verify_bundle`; unknown `outcome` values skipped capability checks; 5 adapter checks had zero corpus vectors proving them.
* **Invariant enforced:** Strict type and finiteness checks (`_is_strict_int`, `_is_finite_number`, dict-only `args`, closed `outcome == "EXECUTED"` enum, lone-surrogate rejection, list-of-str policy fields). Corpus expanded to `19/19` (`3 PASS`, `16 REJECT`), killing `5/5` adapter check mutants.
* **Regression proof:** `TestRunCtk.test_wave9_reference_adapter_fail_closed` + `19/19` CTK qualification run.
* **Declared limit:** Reference adapter qualifies the `sektron.ctk_vector.v1` JSON format; third-party verifiers must be independently qualified via `--partner-cmd`.

### `SEK-2026-007` · `BF-01`, `BF-04`, `BF-07`, `BF-26`, `BF-27`, `BF-28` (`CWE-20` / `CWE-22` / `CWE-400` / `CWE-404` / `CWE-674`) · High · Fixed in `v0.1.1`
* **Surface:** `tools/sektron-mcp/sektron_mcp.py` (`McpProc`, `classify_verdict`, `collect_schema_keywords`, `evaluate_server`, `main`)
* **Failure before fix:** Endless stdout lines without `\n` grew memory unboundedly (`13.7 -> 55.9 MB` in 5 s); non-dict JSON-RPC responses/results raised `AttributeError`; 1,500-level schemas raised `RecursionError`; `serverInfo: null` and non-dict `tools/list` entries crashed inventory; `spec["name"]` allowed path separators (`../`); 50-page truncation went unflagged; error paths skipped `proc.close()` leaking child processes and pipes.
* **Invariant enforced:** `4 MiB` single-line ceiling, dict validation for JSON-RPC messages/results/errors, iterative depth-64 schema traversal, strict server-name path validation, `protocolVersion == "2024-11-05"` and pagination-truncation checks, and unconditional `try/finally` subprocess cleanup.
* **Regression proof:** `TestSektronMcpHarness` (`9/9` tests under `python3 -W error -m unittest discover -s tools/sektron-mcp/tests`).
* **Declared limit:** Covers `stdio` JSON-RPC transport only; Streamable HTTP/SSE servers are out of scope for `v0.1.x`.

### `SEK-2026-008` · `BF-10` · Low · Fixed in `v0.1.1`
* **Surface:** `tools/sektron-ctk/run_ctk.py` (`render_sarif`)
* **Failure before fix:** SARIF 2.1.0 output placed `corpus_version` in `tool.driver.version` and omitted `tool.driver.rules`, breaking strict SARIF consumers that resolve `ruleId`.
* **Invariant enforced:** `tool.driver.version` emits `TOOL_VERSION` (`0.1.1`) and `tool.driver.rules` declares one rule per corpus vector ID.
* **Regression proof:** `TestRunCtk.test_sarif_driver_version_and_rules`.
* **Declared limit:** Structural SARIF 2.1.0 export for CTK verdicts; full GRC/OSCAL multi-control mapping belongs to engagement-specific profiles.

### `SEK-2026-009` · `BF-03` (`CWE-1333`) · Medium (False-Positive Reduction) · Fixed in `v0.1.2`
* **Surface:** `packages/sektron-gate/src/sektron_gate/policy.py` (`_CharSet`, `_parse_char_class`, `has_nested_quantifier`)
* **Failure before fix:** The `v0.1.1` static ReDoS screen rejected any pair of adjacent iterating quantifiers regardless of character alphabet (causing ~37% false positives on safe policy regexes such as `^a+b+$`, `^[a-z]+[0-9]+$`, `^\s+\S+$`, and delimiter-separated repeated groups like `^[a-z0-9]+(?:\.[a-z0-9]+)*$`).
* **Invariant enforced:** Adjacent iterating quantifiers are checked via exact ASCII + 4-partition non-ASCII alphabet intersection (`LAST(A) ∩ FIRST(B) != ∅`), preserving overlap detection across nullable bridges (`^a+b*a+$`, `^a+b?a+$`), inline `(?i)` flags (`(?i)^a+A+$`), and overlapping shorthands (`^\d+\w+$`), while permitting disjoint adjacent loops (`^a+b+$`, `^[a-z]+[0-9]+$`) and single-branch repeated groups guarded by a mandatory disjoint delimiter.
* **Regression proof:** `TestSektronGate.test_w9_c1_alphabet_aware_redos_screen` (`PYTHONPATH=packages/sektron-gate/src python3 -B -W error -m unittest discover -s packages/sektron-gate/tests`).
* **Declared limit:** Conservative structural screen for stdlib `re`; quantified lookaheads (`(?=a+)+$`) are accepted and measured linear up to `n=12800` under CPython's empty-match guard, while multi-branch nested groups remain conservatively rejected. Two false-negative gaps found in Group L (`L-01`, `L-02`) were closed in `SEK-2026-010`.

### `SEK-2026-010` · `BF-03` (`CWE-1333`) · Medium · Fixed in `v0.1.3`
- **Surface:** `packages/sektron-gate/src/sektron_gate/policy.py` (`_read_escape`, `_branch_first_charset`, `has_nested_quantifier`)
- **Failure before fix:** Two Group L bypasses evaded the `v0.1.2` screen with measured quadratic (`~4x` per doubling of `n`) backtracking: nullable bare-group bridges (`a+(b?)[a-c]+$`, `a+((b)?)[a-c]+$`, `a+(z*c?)[a-c]+$`) discarded the preceding iterating alphabet on group close (`L-01`), and multi-character escapes (`\x41+\x41+$`, `\07+\07+$`, `\u0061+\u0061+$`, `\N{LATIN SMALL LETTER A}+...`) only consumed 2 chars so trailing digits reset adjacency (`L-02`).
- **Invariant enforced:** Group frames track per-branch nullability so nullable bare groups preserve `prev_before ∪ inner_tail` without rejecting non-nullable groups (`a+(z*c)[a-c]+$`, `a+(xy)[a-c]+$`), and `_read_escape` consumes complete hex, Unicode, named, and octal escapes as single atoms.
- **Regression proof:** `TestSektronGate.test_v013_l01_l02_redos_screen_regressions`.
- **Declared limit:** Conservative static screen for stdlib `re`; does not replace RE2 for untrusted user-authored regexes.

### `SEK-2026-011` · `BF-14`, `BF-30`, `BF-33` (`CWE-20` / `CWE-367` / `CWE-436`) · Medium · Fixed in `v0.1.3`
- **Surface:** `packages/sektron-gate/src/sektron_gate/policy.py` (`_prefix_matches`, `ArgConstraint`, `Policy.strict_args_tools`, `ToolPinGuard`, `definition_digest`)
- **Failure before fix:** `allowed_prefixes` checked literal strings, permitting `sandbox/../outside.txt` (`1/1`) and symlinks escaping `sandbox/` (`2/2`) through the gate (`M1`); `ArgConstraint` lacked JSON Schema `type`, `min/maxLength`, `min/maxItems`, `exclusiveMin/Max`, and `additionalProperties=false` (`M4`); and no client-side TOCTOU pin helper existed in-repo (`BF-33`).
- **Invariant enforced:** Filesystem-like `allowed_prefixes` resolve `..` segments and symlinks via `Path.resolve()` + `is_relative_to` before deciding; `ArgConstraint` enforces the extended JSON Schema primitives monotonically under `compose()`; `Policy.strict_args_tools` rejects undeclared arguments; and `ToolPinGuard.verify_before_call` enforces canonical SHA-256 definition pins fail-closed with `DefinitionChangedError`.
- **Regression proof:** `TestSektronGate.test_v013_m1_path_and_symlink_confinement`, `test_v013_m4_extended_arg_constraints_and_strict_args`, and `test_v013_bf33_tool_pin_guard_regression`.
- **Declared limit:** Path resolution evaluates the local filesystem where `sektron-gate` runs; remote server filesystems and DNS rebinding TOCTOU require resolver-side enforcement.

### `SEK-2026-012` · `BF-01`, `BF-09`, `BF-12`, `BF-16`, `BF-21`, `BF-27` (`CWE-20` / `CWE-117` / `CWE-400`) · Medium · Fixed in `v0.1.3`
- **Surface:** `tools/sektron-mcp/sektron_mcp.py` (`McpProc._drain_oversized_line`, `collect_schema_keywords`, `summarize_schema_coverage`, `evaluate_server`, `render_markdown`, `main`)
- **Failure before fix:** After tripping the `4 MiB` line ceiling, residual bytes poisoned the next session call deterministically (`2/2`, `M3`); deeply nested manifests (`W9-A-1`) and hostile server names (`W9-A-3`) raised uncaught tracebacks; legitimate names like `a..b` were over-denied (`W9-A-2`); server-controlled `serverInfo.version` and schema keys injected Markdown rows/headers into evidence reports (`L-04`); depth-64 truncation was silent; and `0/0` probe reports did not surface schema coverage gaps (`M4`).
- **Invariant enforced:** Oversized lines drain their tail within a bounded budget so subsequent calls remain clean; manifest `RecursionError` and invalid server names exit with named `FATAL`; `a..b` is permitted while `.`, `..`, path separators, and control/NUL chars remain denied; Markdown output escapes server-controlled strings; depth-64 truncation is flagged; and reports include `Gate schema coverage: X/Y` denominators.
- **Regression proof:** `TestSektronMcpHarness.test_v013_m3_oversize_drain_does_not_poison_next_call`, `test_v013_w9a_and_l04_markdown_escape_and_coverage`.
- **Declared limit:** Serial `stdio` loop still exhibits head-of-line blocking when an upstream tool hangs (`docs/LIMITS.md`, `M2`).

### `SEK-2026-013` · `BF-04`, `BF-05`, `BF-09`, `BF-12`, `BF-17`, `BF-29` (`CWE-20`) · Medium · Fixed in `v0.1.3`
- **Surface:** `tools/sektron-ctk/run_ctk.py`, `tools/sektron-ctk/reference_adapter.py`, `tools/sektron-ctk/vectors/` (`CTK-042`, `044`, `047`, `051`, `055`)
- **Failure before fix:** Deeply nested `expected_verdicts.json` (`W9-A-1`) and NUL bytes in vector `file` paths (`W9-A-4`) raised uncaught tracebacks; `reference_adapter.py` accepted duplicate JSON keys with last-wins semantics; and 5 failure modes (`BF-17`, `BF-29`, `BF-05`, `BF-04`, `BF-09`) lacked frozen smoke corpus vectors.
- **Invariant enforced:** `run_ctk.py` converts manifest `RecursionError` and NUL/invalid `file` paths into `FATAL`; `reference_adapter.py` rejects duplicate JSON keys fail-closed via `object_pairs_hook`; and the public smoke corpus expands to `24/24` (`3 PASS`, `21 REJECT`, Wilson 95% `[86.20%, 100.00%]`), with matching adversarial variants stored in the private sealed corpus.
- **Regression proof:** `TestRunCtk.test_v013_w9a1_w9a4_and_duplicate_key_adapter` + `24/24` CTK smoke run.
- **Declared limit:** Numeric normalization (`BF-06`, `CTK-049`/`050`) remains deferred to `v0.2.0`.

### `SEK-2026-014` · `SUR-001`, `SUR-002` (`CWE-20` / `CWE-436`) · Medium · Fixed in `v0.1.4`
- **Surface:** `packages/sektron-gate/src/sektron_gate/policy.py` (`Decision.sanitized_args`, `ArgConstraint.path`, `_parse_constraint_path`, `_extract_path_leaves`)
- **Failure before fix:** `GateEngine.evaluate()` stripped the top-level reserved `_sektron_approval` key internally but did not expose sanitized arguments on `Decision`, causing compliant integrations to forward the reserved key downstream (`SUR-001`); and `ArgConstraint` only constrained top-level arguments, leaving nested list/dict payloads such as `observations[].contents` uninspected (`SUR-002`).
- **Invariant enforced:** Every `Decision` carries `sanitized_args` (mapping minus `_sektron_approval`, or `None` for non-mappings) and `ArgConstraint(path=...)` evaluates leaf values along dot/bracket paths with monotone `compose()` preservation.
- **Regression proof:** `TestSur001SanitizedArgs` (`test_sur001.py`) and `TestSur002NestedPathConstraint` (`test_sur002.py`).
- **Declared limit:** `SUR-003` (semantic content inspection) and `SUR-004` (async timeout/queue concurrency) remain explicit non-goals documented in `docs/LIMITS.md`.

### `SEK-2026-015` · `BF-01`, `BF-04`, `BF-06`, `BF-16`, `BF-30` (`CWE-20` / `CWE-22` / `CWE-117`) · Medium · Fixed in `v0.1.5`
- **Surface:** `packages/sektron-gate/src/sektron_gate/policy.py`, `packages/sektron-gate/src/sektron_gate/canonical.py`, `tools/sektron-mcp/sektron_mcp.py`, `tools/sektron-ctk/run_ctk.py`
- **Failure before fix:** Adversarial probing (Batteries 1–5) identified 12 fail-closed gaps: missing leaves/empty lists silently passed `ArgConstraint(path=...)` (`P1`); multi-dimensional list paths (`matrix[][].v`) were rejected by the path parser (`P2b`); `min_items`/`max_items` did not fail-fast when `value_types` excluded `"array"` (`P3`); `sanitized_args` shared mutable nested references with caller input (`P4`); unknown keys in `Policy.from_json`/`ArgConstraint.from_dict` were ignored (`P12`); non-positive `max_payload_bytes` was accepted (`P13`); non-`frozenset` iterables passed to `Policy(...)` raised `TypeError` in `compose()` (`P15`); `canonical_json` serialized `-0.0` differently from `0.0` (`P20`); `_prefix_matches` permitted backslash traversal (`/safe/..\..\etc\passwd`) on POSIX (`P21`); `sektron-mcp` Markdown escaping leaked raw HTML, C1 control bytes (`0x7F`–`0x9F`), and `\|` pipe bypasses (`M2`); and `sektron-ctk` accepted duplicate JSON keys in `expected_verdicts.json` (`C5`) and interpolated untrusted report fields into Markdown unescaped (`C6a`).
- **Invariant enforced:** Added opt-in `path_required=True`, nested `[][]` path parsing, fail-fast items/type validation, `copy.deepcopy` isolation on `sanitized_args`, strict unknown-key rejection on JSON load, positive `max_payload_bytes`, `frozenset` coercion in `Policy.__post_init__`, RFC 8785 `-0.0` → `0.0` canonical normalization, `\` → `/` path normalization before `Path.resolve()`, C0/C1/HTML/backslash-pipe escaping in both `sektron-mcp` and `sektron-ctk` Markdown renderers, and `object_pairs_hook` duplicate-key rejection on `expected_verdicts.json`.
- **Regression proof:** `TestV015HardeningEdges` (`test_v015_edges.py`), `TestSektronMcpHarness.test_v015_m2_markdown_blocks_html_c1_and_escaped_pipe_bypass`, and `TestRunCtk.test_v015_c5_duplicate_keys_in_manifest_rejected_and_c6_markdown_sanitized`.
- **Declared limit:** `path_required` defaults to `False` for backwards compatibility with `v0.1.4` optional-key schemas; local filesystem path resolution does not observe remote server symlinks.
