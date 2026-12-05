# Changelog

All notable changes to `sektron` are documented in this file.
This repository follows [Semantic Versioning](https://semver.org/) and [Keep a Changelog](https://keepachangelog.com/).
Detailed per-finding security records (root cause, regression proof, and declared limits) live in [`docs/SECURITY_FIXES.md`](docs/SECURITY_FIXES.md) and map directly to [`docs/TAXONOMY.md`](docs/TAXONOMY.md).

## `v0.1.3` — 2026-12-05

### Security & Hardening
- **ReDoS Screen (`SEK-2026-010`, `BF-03`):** Closed two false-negative gaps in `sektron-gate`'s static ReDoS screen — nullable bare-group bridges (`L-01`, e.g. `a+(b?)[a-c]+$`) and multi-character escapes (`L-02`, e.g. `\x41+\x41+$`, `\07+\07+$`, `\u0061+\u0061+$`, `\N{...}+...`) — while preserving linear non-nullable groups.
- **Path/Symlink Confinement & Extended Schema Constraints (`SEK-2026-011`, `BF-14`, `BF-30`, `BF-33`):** `ArgConstraint.allowed_prefixes` now resolves `..` traversal and symlinks (`M1`); `ArgConstraint` adds strict JSON Schema `value_types`, `min_length`/`max_length`, `min_items`/`max_items`, and `exclusive_min`/`exclusive_max` under monotone `compose()`, paired with `Policy.strict_args_tools` (`additionalProperties=false`, `M4`); added `definition_digest`, `DefinitionChangedError`, and `ToolPinGuard` (`BF-33` reference fix + 5 regressions).
- **MCP Harness & Report Integrity (`SEK-2026-012`, `BF-01`, `BF-09`, `BF-12`, `BF-16`, `BF-21`, `BF-27`):** Drained oversized line tails in `McpProc` so the next call is not poisoned (`M3`); converted manifest `RecursionError` and hostile server names into `FATAL` (`W9-A-1`, `W9-A-3`); removed `a..b` over-deny (`W9-A-2`); escaped server-controlled fields in `render_markdown` (`L-04`); added depth-64 truncation flag and gate schema coverage denominators (`M4`).
- **CTK Hardening & Smoke Corpus Expansion (`SEK-2026-013`, `BF-04`, `BF-05`, `BF-09`, `BF-12`, `BF-17`, `BF-29`):** Converted manifest `RecursionError` (`W9-A-1`) and NUL/control vector paths (`W9-A-4`) into `FATAL`; added fail-closed `object_pairs_hook` duplicate-key rejection to `reference_adapter.py`; expanded the public smoke corpus from `19/19` to `24/24` (`CTK-042`, `044`, `047`, `051`, `055`; Wilson 95% `[86.20%, 100.00%]`).

### Alignment & Documentation
- Aligned version `0.1.3` across all five version surfaces (`Cargo.toml`, `pyproject.toml`, `run_ctk.py`, `sektron_mcp.py` `clientInfo`, `README.md`) and added executable acceptance check `scripts/check_v013.py`.
- Published **Taxonomy `v1.3`** (`32` verified including `BF-33`, `3` verified-partial `BF-32`/`BF-34`/`BF-36`, `1` candidate `BF-35`) with explicit `in-repo` vs. `private-vault` evidence attribution.
- Clarified `SEK-2026-003` (`Exception` vs. `BaseException`), `SEK-2026-009` (lookahead measurement, `L-03`), `docs/LIMITS.md` (serial head-of-line blocking `M2`), and noted that `v0.1.0` was a tag-only baseline (never a GitHub Release; `sektron-ssrf 0.1.0` yanked on crates.io).

## `v0.1.2` — Version Alignment, Alphabet-Aware ReDoS Screen (`W9-C1`) & Taxonomy `v1.2`

### Security & Fixes
* **`packages/sektron-gate` `[SEK-2026-009 / BF-03 / W9-C1]`:** Narrowed the load-time static ReDoS screen using exact ASCII + 4-partition non-ASCII alphabet intersection (`LAST(A) ∩ FIRST(B)`). Disjoint adjacent quantifiers (`^a+b+$`, `^[a-z]+[0-9]+$`, `^\s+\S+$`) and mandatory disjoint-delimiter repeated groups (`^[a-z0-9]+(?:\.[a-z0-9]+)*$`) now pass without false positives, while overlapping loops (`^\d+\w+$`, `^a+b*a+$`, `(?i)^a+A+$`) and nested quantifiers (`^((a+))+$`, `^(a|aa)+$`) remain rejected at load time.

### Changed
* **Workspace version alignment (`0.1.2`):** Aligned `Cargo.toml` (`sektron-ssrf 0.1.2`), `packages/sektron-gate/pyproject.toml` (`0.1.2`), and `tools/sektron-ctk/run_ctk.py` (`TOOL_VERSION = "0.1.2"`), resolving the `0.1.0`/`0.1.1` version skew.
* **Documentation:** Published Boundary Failure Taxonomy **`v1.2`** (`31/31` verified classes: added `BF-30` validator/executor differential with C1/C2 + UTS46/IDNA sub-pattern and `BF-31` error-as-success result; clarified `BF-14` two faces and `BF-19` concurrent instance) and added `SEK-2026-009` to `docs/SECURITY_FIXES.md`.

## `v0.1.1` — Consolidated Security Hardening & Boundary Taxonomy `v1.1`

### Security
* **`packages/sektron-gate` `[SEK-2026-001 / BF-03]`:** Static ReDoS screening at policy construction rejects nested quantifiers across arbitrary group depth (`(a+)+`, `((a+))+`, `(?:(a+))+`), backreferences (`\1`, `(?P=...)`), adjacent iterating quantifiers (`a+a+a+b`), and overlapping alternations inside iterated groups (`(a|aa)+`) before regex compilation.
* **`packages/sektron-gate` `[SEK-2026-002 / BF-04, BF-05, BF-29]`:** Strict fail-closed policy loading rejects invalid field types, duplicate JSON keys (`object_pairs_hook`), and non-canonical `allowed_values` (such as `NaN`/Infinity/lone surrogates). `canonical_json` rejects lone UTF-16 surrogates in both keys and values.
* **`packages/sektron-gate` `[SEK-2026-003 / BF-04, BF-08]`:** `GateEngine.evaluate` enforces `str` `approval_token` and catches raising `approval_verifier` callbacks as `HUMAN_GATE_INVALID`; `verify_tools_list` handles non-list inputs, duplicate/missing names, and non-canonical tool schemas without raising.
* **`tools/sektron-ctk` `[SEK-2026-004 / BF-01, BF-20, BF-28]`:** Adapter invocation enforces a 1 MiB incremental stdout cap (`INVALID_OUTPUT` on overflow), discards unbounded stderr, converts timeouts (`--timeout`) into per-vector `TIMEOUT` verdicts without tracebacks, and deterministically closes pipes and reaps timed-out subprocesses (`python3 -W error` clean).
* **`tools/sektron-ctk` `[SEK-2026-005 / BF-02, BF-08, BF-09, BF-26]`:** Manifest validation rejects empty corpora, pass-only corpora (no negative control), missing `corpus_version`/fields/files, duplicate vector IDs, non-positive `--timeout`, non-list adapter `errors`, and vector paths escaping `--vectors-dir` (`../`). `run.sh` requires `NON-CONFORMANT` + `DANGEROUS_UNDETECTED_FAILURE` in the negative-control report.
* **`tools/sektron-ctk` `[SEK-2026-006 / BF-04, BF-12, BF-29]`:** `reference_adapter.py` enforces strict types (rejecting `NaN`/Infinity timestamps, `bool` masquerading as `seq`/`ts`/`event_count`, non-dict `args` coalesced to `{}`, unhashable IDs, lone surrogates, closed `outcome` enum, and non-list policy fields). Smoke corpus expanded from `10/10` to `19/19` (`CTK-011`..`CTK-019`, 3 `PASS` / 16 `REJECT`, Wilson 95% `[83.18%, 100.00%]`) so every adapter check is proven by at least one vector.
* **`tools/sektron-mcp` `[SEK-2026-007 / BF-01, BF-04, BF-07, BF-26, BF-27, BF-28]`:** Caps single JSON-RPC lines at 4 MiB, validates dict JSON-RPC responses and `protocolVersion` (`2024-11-05`), flags 50-page pagination truncation and duplicate/malformed tools, replaces recursive schema traversal with an iterative depth-64 walk, rejects path traversal in server names, and guarantees subprocess cleanup via `try/finally`.

### Fixed & Changed
* **`tools/sektron-ctk` `[SEK-2026-008 / BF-10]`:** SARIF 2.1.0 output sets `driver.version` to `TOOL_VERSION` (`0.1.1`) and emits a complete `rules` array (1 rule per vector).
* **`packages/sektron-ssrf` `[BF-18, BF-21]`:** Added exact range-boundary and documented IANA over-deny assertions (`172.31.255.255`, `100.127.255.255`, `198.19.255.255`, `192.0.0.9/10`, `2001:1::1`, `2001:2:1::1`, `2001:4:112::1`, `64:ff9b:2::1`) in `tests/catalog.rs`. Zero changes to `src/lib.rs` (`0.1.0` crate remains unchanged).
* **`tools/sektron-mcp` `[BF-11]`:** Added example `servers.json` and pinned `@modelcontextprotocol/server-everything@2.4.0`.
* **`packages/sektron-gate`:** Added `[project.urls]` to `pyproject.toml`, inclusive numeric-bound tests, and a 500-call fixed-seed fuzz test.
* **Documentation:** Published [`docs/TAXONOMY.md`](docs/TAXONOMY.md) (`v1.1`, 29 verified boundary failure classes `BF-01..BF-29`) and [`docs/SECURITY_FIXES.md`](docs/SECURITY_FIXES.md).

## `v0.1.0` — Initial Stable Core (`02f483c`)

### Added
* `packages/sektron-ssrf`: zero-dependency, `#![forbid(unsafe_code)]` Rust IPv4/IPv6 SSRF classifier.
* `packages/sektron-gate`: zero-dependency Python 5-stage fail-closed tool policy engine with monotone `compose()`.
* `tools/sektron-mcp`: black-box `stdio` MCP harness (`--cmd` intake mode + `--manifest` drift check).
* `tools/sektron-ctk`: black-box `--partner-cmd` verifier qualification runner with `10/10` smoke corpus, Cohen's kappa, 95% Wilson CI, and SARIF 2.1.0 export.
* `run.sh` + CI: 6/6 fail-closed gates and 11/11 requirement-to-test traceability verification.
