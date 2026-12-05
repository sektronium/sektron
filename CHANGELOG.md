# Changelog

All notable changes to `sektron` are documented in this file.
This repository follows [Semantic Versioning](https://semver.org/) and [Keep a Changelog](https://keepachangelog.com/).
Detailed per-finding security records (root cause, regression proof, and declared limits) live in [`docs/SECURITY_FIXES.md`](docs/SECURITY_FIXES.md) and map directly to [`docs/TAXONOMY.md`](docs/TAXONOMY.md).

## `v0.1.5` — 2026-12-05

Adversarial hardening across `sektron-gate`, `sektron-mcp`, and `sektron-ctk` (Batteries 1–5, `SEK-2026-015`), plus documentation/CI coherence fixes (G2/G3/G4). Smoke corpus unchanged (`24/24`, `sektron-ctk-v0.1.3-smoke`).

### Hardening (`SEK-2026-015`, 12 fail-closed fixes)
- **`sektron-gate` (`policy.py`):** added `ArgConstraint.path_required` (`P1`); fixed multi-dimensional bracket parsing `matrix[][].v` (`P2b`); enforced fail-fast validation for `min_items`/`max_items` vs `value_types` (`P3`); isolated `Decision.sanitized_args` via `copy.deepcopy` (`P4`); rejected unknown keys in `Policy.from_json` and `ArgConstraint.from_dict` (`P12`); required `max_payload_bytes > 0` (`P13`); normalized iterable fields to `frozenset` in `Policy.__post_init__` (`P15`); normalized `\` → `/` before `Path.resolve()` in `_prefix_matches` to block backslash traversal (`P21`).
- **`sektron-gate` (`canonical.py`):** normalized `-0.0` → `0.0` recursively before serialization (`P20`, RFC 8785 / JCS alignment) so `args_digest` never diverges on signed zero.
- **`sektron-mcp` (`sektron_mcp.py`):** hardened `_md_escape` and `_md_code` against raw HTML (`<script>`, `<img>`), C1/DEL control characters (`0x7F`–`0x9F`), Markdown links, and `\|` table-break bypasses (`M2`).
- **`sektron-ctk` (`run_ctk.py`):** rejected duplicate JSON keys in `expected_verdicts.json` fail-closed via `object_pairs_hook` (`C5`) and escaped all untrusted fields in `render_markdown` (`C6a`).

### Documentation, CI & Delivery Coherence (G2 / G3 / G4)
- Fixed `run.sh` executable bit in Git (`100755`) so `./run.sh` succeeds directly without `exit 126`, and wired `python3 scripts/check_v015.py` into `.github/workflows/ci.yml`.
- Resolved `README.md` count/version drifts (`19/19` → `24/24`, Taxonomy `v1.2`/`31/31` → `v1.3`/`36` classes, `SEK-2026-001`–`SEK-2026-015`) and replaced all 5 literal `?` placeholders with proper separators.
- Updated `tools/sektron-ctk/README.md` to reflect the `24/24` smoke corpus without publishing sealed-corpus size, fixed `docs/TUTORIAL-MCP.md` §3/§9 (`API-REFERENCE.md` link + standalone `gated_client.py` fetch), and recorded `SEK-2026-014`/`SEK-2026-015` in `docs/SECURITY_FIXES.md`.
- Replaced `scripts/check_v014.py` with `scripts/check_v015.py`, enforcing live README numeric/version coherence, literal `?` placeholder rejection, `run.sh` executable permission, and hard `SUR-001`/`SUR-002`/`v0.1.5` code invariants.
- Unchanged declared limits: `SUR-003` (semantic content inspection) and `SUR-004` (async timeout/queue concurrency) remain documented non-goals in `docs/LIMITS.md`.

## `v0.1.4` — 2026-12-05

Real-use suite of `v0.1.3` (`~/workspace/tools/naive_suite/RELATORIO-SUITE-USO-REAL.md`):
1 FALHA, 3 LIMITES, 16 GAPS — 18 findings (`SUR-001`..`SUR-018`), all addressed
below. Taxonomy stays **`v1.3`** — `SUR-001` is a candidate class (pending the
full verification bar), not a verified class, so the class counter does not
move. Smoke corpus unchanged (`24/24`, `sektron-ctk-v0.1.3-smoke`).

### Added
- **`Decision.sanitized_args` (`SUR-001`, FALHA Média):** every `Decision` now exposes the evaluated arguments minus the top-level reserved `_sektron_approval` key (`None` when arguments are not a `Mapping`). Integrations must forward `decision.sanitized_args`, never the original args — in `v0.1.3` the strip existed only inside the evaluation, so a caller following the docs sent the key to the server.
- **Nested `ArgConstraint` paths (`SUR-002`, LIMITE Média):** `ArgConstraint(path="observations[].contents")` applies the constraint's other fields to each leaf at the path (`.` segments, `[]` iterates a list). Missing key in the path passes; wrong type during traversal is a violation.

### Documentation
- **Human-gate hook (`SUR-005`):** documented the `GateEngine(policy, approval_verifier=<callable>)` contract — verifier receives `(tool_name, args_digest, token)` and returns `bool`; no verifier + non-empty token → `HUMAN_GATE_INVALID` (fail-closed).
- **Drift-blocking pattern (`SUR-006`):** documented the Grupo R pattern — re-list before the call + do not call on drift; detection alone does not block.
- **`strict_args_tools` semantics (`SUR-007`):** documented that only arguments with a declared `ArgConstraint` for that tool are permitted (any other → `ARG_POLICY_VIOLATION`, `additionalProperties=false`).
- **Drift-out field (`SUR-008`):** no product change — the product returns `modified` correctly; the frozen suite harness read a nonexistent `changed` attribute (harness-side, outside this repo).
- **SSRF resolve→classify path (`SUR-009`):** `packages/sektron-ssrf/README.md` now shows the `getaddrinfo → IpAddr → classify` stitching with a fail-closed example.
- **API Reference (`SUR-010`):** new `docs/API-REFERENCE.md` — complete public API: `GateEngine`, `Policy`, `ArgConstraint`, `Decision` (incl. `sanitized_args`), full `reason_codes` table, human-gate hook, drift check, `strict_args_tools`, nested paths, and the per-argument-type behavior table.
- **Quickstart path (`SUR-011`):** the gate quickstart now uses the user's own home directory (`Path.home()`), not `/workspace/report.txt`.
- **After `allowed` (`SUR-012`):** the PyPI README now states that the protected call is manual — evaluate, then forward `decision.sanitized_args`.
- **Install command (`SUR-013`):** the PyPI page now shows `pip install sektron-gate`.
- **Python ≥3.10 (`SUR-014`):** minimum version now stated on the PyPI page.
- **Installed-package verification (`SUR-015`):** the PyPI README now has a "Verification via the installed package" section using only the installed package, no repo clone.
- **Rust component on PyPI (`SUR-016`):** the PyPI page now has a `sektron-ssrf` section explaining the companion crate.
- **`reason_codes` table (`SUR-017`):** short table on the PyPI page with a link to the full table in the API Reference.
- **docs.rs link (`SUR-018`):** the PyPI page now links to `docs.rs/sektron-ssrf`.
- **Prefix-primitive limit (`SUR-003`) and concurrency/timeout (`SUR-004`):** documented as limits in `docs/LIMITS.md` — the prefix primitive cannot express "only public hosts" (gate decides on the URL string, never the resolved host; `sektron-ssrf` is the companion for the resolved host; the gate performs no DNS resolution) and a slow downstream response blocks the whole task for its full duration (measured 20.17 s, 0 duplicated calls).

### Alignment & Tooling
- Aligned version `0.1.4` across all five version surfaces (`Cargo.toml`, `pyproject.toml`, `run_ctk.py`, `sektron_mcp.py` `clientInfo`, `README.md`) and replaced the executable acceptance check with `scripts/check_v014.py` (removed `scripts/check_v013.py`; nothing referenced it except the historical `v0.1.3` changelog line).

### Deliberadamente não alterado
- **Code of `SUR-003`/`SUR-004`:** both are documented limits, not fixes — no code change in this release (prefix primitive and sync integration pattern unchanged; async/timeout is a `v0.2.0` candidate).
- **`OBS-B1` (canonicalization):** the round-1 vs. family-B disagreement on `..` paths is still unresolved and pending a directed probe (same policy, same paths, both arrangements) before any conclusion or code change.
- **Cold `npx`:** out of scope for this release.
- **Taxonomy `v1.3` and the `24/24` smoke corpus:** unchanged by this release.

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
