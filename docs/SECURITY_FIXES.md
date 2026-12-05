# Security Fixes Ledger (`v0.1.0` → `v0.1.2`)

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
* **Invariant enforced:** `verify_tools_list` never raises — malformed lists, duplicate names, and non-canonical schemas return `ToolDriftResult(ok=False, reason_code=TOOL_SHADOWING_DETECTED, errors=...)`. `GateEngine.evaluate` requires `str` `approval_token` and turns any `approval_verifier` exception into `Decision(allowed=False, reason_code=HUMAN_GATE_INVALID)`.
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
* **Declared limit:** Conservative structural screen for stdlib `re`; complex lookarounds or multi-branch nested groups remain conservatively rejected rather than evaluated with a full NFA equivalence solver.
