# Changelog

All notable changes to `sektron` are documented in this file.
This repository follows [Semantic Versioning](https://semver.org/) and [Keep a Changelog](https://keepachangelog.com/).

## `v0.1.4` — Bounded Untrusted Output (onda 8 fixes)

### Fixed
* **`tools/sektron-mcp` (W8-1a):** `McpProc` caps a single JSON-RPC line at 4 MiB — a server streaming an endless line without `\n` used to grow the read buffer until the deadline (measured: 13.7 → 55.9 MB in 5 s, ~250 MB at the 30 s default). Now a named `ValueError` fires as soon as the cap is passed.
* **`tools/sektron-ctk` (W8-1b):** the runner reads adapter stdout incrementally with a 1 MiB cap (stderr goes to `/dev/null`, also previously captured unboundedly) — an adapter printing 200 MB per vector used to drive the runner to 617.9 MB peak RSS. Past the cap the adapter is killed and scored `INVALID_OUTPUT`.
* **`tools/sektron-ctk` (W8-2):** the runner refuses an empty corpus and a corpus with no `REJECT` vector (both used to score CONFORMANT vacuously: `0/0 exact`, exit 0).
* **`tools/sektron-ctk` (W8-3):** manifest and vector-file validation is now complete — a missing vector file or a missing entry field used to raise an uncaught `FileNotFoundError`/`KeyError` traceback; both are clean `FATAL`s now (same pattern as N7).
* **`tools/sektron-mcp` (W8-4):** `McpProc.request()` validates that the parsed message is a dict — a server returning a JSON array used to surface as an opaque `AttributeError`; now a named `ValueError` (`non-object JSON-RPC message`).
* **`tools/sektron-ctk` (W8-5):** SARIF `driver.version` is now the tool version (`TOOL_VERSION`, bumped with the release) instead of the corpus version, and the driver carries a `rules` array (one rule per vector id) so strict consumers can resolve every `ruleId`.
* **`tools/sektron-mcp` (W8-6):** the example server is pinned (`@modelcontextprotocol/server-everything@2.4.0`, the version verified live) in the README and `servers.json` instead of unpinned `latest`.
* **`run.sh` (W8-7):** the gate-3 echo said `11/11 smoke corpus` while the corpus is `19/19` since v0.1.3; corrected.

### Added
* **`tools/sektron-ctk/tests/test_run_ctk.py`:** 6 unit tests for the runner (empty corpus, PASS-only corpus, missing file, missing field, chatty-adapter cap, SARIF shape). Gate 3 of `run.sh` now runs them before the qualification run (gates stay 6/6).

## `v0.1.3` — Adapter Checks Proven by the Corpus (onda 7 fixes)

### Fixed
* **`tools/sektron-ctk` (W7-1):** the reference adapter validates policy shape before checking it — `allowlist`/`denylist`/`human_gate_tools` must be lists of str, otherwise `MALFORMED_POLICY`. A JSON string used to silently become a set of characters (`set("exec_shell")`), so a denylist given as a string was ignored and a human-gate list given as a string skipped the receipt check entirely (both verified live: PASSED before, REJECT after). Non-dict trace elements now return `MALFORMED_BUNDLE` instead of crashing `verify_bundle` with `AttributeError`.
* **`tools/sektron-ctk` (W7-2):** five adapter checks had no corpus vector proving them (mutation testing: removing any one of them still scored CONFORMANT 10/10). Eight new vectors close the gap, so every adapter check now has at least one vector: `CTK-012` replayed human gate, `CTK-013` sequence gap, `CTK-014` RPC id reuse, `CTK-015` policy digest tamper, `CTK-016` missing human gate, `CTK-017` denylist as string, `CTK-018` human-gate list as string, `CTK-019` non-dict trace element. Corpus bumped to `v0.1.3-smoke` (`19/19`: 3 `PASS`, 16 `REJECT`).
* **`packages/sektron-gate` (W7-3):** numeric bounds are now pinned inclusive (`value == min_value` and `value == max_value` are allowed) — before this test, a mutant changing `<` to `<=` (or `>` to `>=`) passed the suite. A fixed-seed fuzz test (500 random hostile structures, seed 20261204) now runs in the suite: `evaluate()` must always return a decision, never raise (regression for W1, values and keys).
* **`packages/sektron-ssrf` (W7-3):** the catalog now pins range boundaries (`172.31.255.255`, `100.127.255.255`, `198.19.255.255`, `2001:2:1::1`, `64:ff9b:2::1`) — a mutant narrowing `172.16/12` to `172.16..=30` used to pass the suite.
* **`tools/sektron-mcp` (W7-5):** added the missing example manifest `tools/sektron-mcp/servers.json` referenced by the README (the command could not run as written before).

### Changed
* **`docs/LIMITS.md`:** documents the four deliberate SSRF over-denies (192.0.0.9/10, 2001:1::/48, 2001:4:112::/48 — IANA-global anycast addresses denied as part of their parent ranges) and the corpus-coverage rule (every adapter check needs a vector).
* **`CHANGELOG.md` (correction):** the `v0.1.2` N1 entry said the negative control requires `DUF>0`; the shipped check requires `DANGEROUS_UNDETECTED_FAILURE` in the markdown report — the `DUF>0` formulation was refuted during verification (a crashing adapter scores DUF=8/8) and the entry is corrected here.

## `v0.1.2` — Fail-Closed Verification Paths (onda 6 fixes)

### Fixed
* **`packages/sektron-gate` (W1):** strings containing lone surrogate code points (U+D800–U+DFFF) are rejected at canonicalization with `CanonicalizationError` → `INVALID_ARGUMENTS`, instead of crashing `evaluate()` with an uncaught `UnicodeEncodeError` (a compromised MCP server could send `{"path": "\ud800"}` and DoS the decision path).
* **`packages/sektron-gate` (W3):** `Policy.from_json` rejects duplicate JSON keys (`ValueError`) instead of silently keeping the last one.
* **`tools/sektron-ctk` (N5):** the reference adapter rejects trace events whose `outcome` is not in the documented closed enum (currently only `"EXECUTED"`) with `UNKNOWN_OUTCOME` — a denylisted execution relabeled as `"EXECUTE"`/`"ALLOWED"` no longer passes verification. The bundle format is now published as `tools/sektron-ctk/vectors/bundle-schema.json`.
* **`tools/sektron-ctk` (N6):** duplicate or missing `receipt_id`s in `human_gates` are flagged (`DUPLICATE_RECEIPT_ID` / `MISSING_RECEIPT_ID`) instead of silently collapsing in the receipt map.
* **`tools/sektron-ctk` (N3, N4, N7):** the runner validates the manifest at load: `expected` must be `PASS`/`REJECT`, `repeatability_twins` ids must exist, and a missing or invalid `expected_verdicts.json` is a clean `FATAL` instead of a traceback.
* **`tools/sektron-mcp` (N2):** `tools/list` pagination hitting the 50-page cap now records an `inventory incomplete` error (instead of silently reporting a partial inventory), and duplicate tool names in the inventory are flagged.
* **`tools/sektron-mcp` (N8, N9, N10):** `--manifest` entries are validated before use (missing `name`/`argv` is a clean `FATAL`, not a `KeyError`); `classify_verdict` no longer raises `AttributeError` on a non-dict `error`; the `initialize` `protocolVersion` is checked against `2024-11-05` and a mismatch is recorded as an error.
* **`run.sh` (N1):** the negative control no longer checks only the exit code — it requires the bad adapter's run to print `NON-CONFORMANT` with `DANGEROUS_UNDETECTED_FAILURE` in the markdown report. A crashing adapter used to pass the gate (an earlier `DUF>0` formulation was refuted: a crashing adapter scores DUF=8/8 because the runner counts unknown verdicts as DUF/FP).
* **`packages/sektron-gate` (packaging):** `pyproject.toml` now declares `[project.urls]` (Repository/Homepage), so PyPI links back to the repo.

### Added
* **`tools/sektron-ctk`:** 11th smoke vector `CTK-011` (`unknown_outcome_hides_denylisted_tool`, family F5, expected `REJECT`); corpus bumped to `v0.1.2-smoke` (`11/11`: 3 `PASS`, 8 `REJECT`). Gate tests grow 8 → 10; MCP harness tests grow 3 → 6.

### Changed
* **`docs/LIMITS.md`:** documents that canonical numbers are Python-json numbers, not JCS/RFC 8785 (`1` vs `1.0` and `0.0` vs `-0.0` have different digests; normalization is a v0.2.0 decision with a corpus re-freeze).

## `v0.1.1` — Fail-Fast Input Validation (onda 5 fixes)

### Fixed
* **`packages/sektron-gate` (S-1):** `ArgConstraint` regex patterns are now screened at construction: invalid regex and nested-quantifier shapes (`(a+)+`, `(\w+)+`, `([a-z]+){2,}`) raise `ValueError` at load time instead of hanging `evaluate()` (measured: `^(a+)+$` took 56.3 s against 30 chars; a thread timeout cannot bound it because stdlib `re` holds the GIL during matching). Documented in `docs/LIMITS.md`.
* **`packages/sektron-gate` (G-1):** `verify_tools_list` no longer raises `KeyError`/`TypeError` on malformed `tools/list` entries; missing/invalid `name` or duplicate names return `ok=False` with `TOOL_SHADOWING_DETECTED` and a per-entry `errors` list (new `ToolDriftResult.errors` field).
* **`packages/sektron-gate` (G-2):** `Policy.from_json` / `ArgConstraint.from_dict` validate types at load (`min_value`/`max_value` must be finite int/float, never bool; `max_payload_bytes` must be a non-negative int; list fields must be lists of str; `required` must be bool). Malformed policies raise `ValueError` at load, never `TypeError` at decision time.
* **`tools/sektron-ctk` (C-1):** `invoke_adapter` catches `TimeoutExpired` and scores the vector `TIMEOUT` instead of crashing the whole run; new `--timeout` CLI flag (default 15.0 s).

### Added
* **`packages/sektron-gate`:** 3 new tests (8 total) proving the S-1, G-1 and G-2 fixes.

## `v0.1.0` — Initial Stable Skeleton

### Added
* **Repository governance:** `docs/PROMOTION_POLICY.md` (private labs → stable promotion contract), `docs/LIMITS.md`, `docs/TRACEABILITY.md`, `scripts/verify_traceability.py`, ADRs `0001`–`0002`, fail-closed `run.sh`, and Linux-only SHA-pinned `.github/workflows/ci.yml`.
* **`packages/sektron-ssrf` (`0.1.0`):** Zero-dependency `#![forbid(unsafe_code)]` Rust IP classifier (`is_public`, `classify`) covering IANA special-purpose and exotic SSRF ranges with per-range tests and public controls.
* **`packages/sektron-gate` (`0.1.0`):** Zero-dependency Python 3.10+ fail-closed 5-stage policy engine (`Policy`, `ArgConstraint`, `GateEngine`, monotone `compose`, canonical JSON, `_sektron_approval` anti-smuggling strip, `verify_tools_list`).
* **`tools/sektron-mcp` (`0.1.0`):** Stdlib Python black-box MCP adversarial harness supporting both `--cmd` intake discovery and `--manifest` drift detection, with accurate JSON Schema keyword extraction and offline fake-server unit tests.
* **`tools/sektron-ctk` (`0.1.0`):** Black-box `--partner-cmd` qualification runner with SHA-256 vector verification, Cohen's kappa, 95% Wilson CI, SARIF 2.1.0 export, reference adapter, deliberately weak negative-control adapter, and a frozen `10/10` smoke corpus ready for full `42`-vector corpus promotion.
