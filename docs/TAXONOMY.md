# Sektron Boundary Failure Taxonomy — `v1.3`

A versioned public catalog of boundary failure classes (`BF-01`–`BF-36`) occurring at the seam between what an agent system controls and what it does not control (tool policy engines, MCP servers, JSON-RPC proxies, execution verifiers, URL/IP parsers, and SSRF filters).

- **Status (`v1.3`):** **`32` verified classes** (`BF-01`–`BF-31`, `BF-33`), **`3` verified-partial classes** (`BF-32`, `BF-34`, `BF-36`), and **`1` candidate** (`BF-35`). Proposed expansion classes (`BF-37`–`BF-45`) remain frozen outside the published catalog until `BF-01`–`BF-36` have full corpus coverage.
- **Governance & Honesty Rules:**
  1. **Stable IDs:** A class ID (`BF-NN`) is never reassigned. Clarifications and new faces bump the taxonomy version, never the ID.
  2. **Verification bar:** A class enters `verified` only with (a) reproducible origin, (b) measurement before fix with denominator, (c) reference fix or documented product limit, and (d) a regression test that fails without the fix and passes with it.
  3. **In-repo vs. private-vault transparency:** The `Evidence Location` column below explicitly distinguishes classes with executable regression tests inside this public repository (`in-repo`) from classes whose regression evidence lives in the private Sektron vault / ecosystem baseline (`private-vault`).
  4. **Honest scope:** Passing regression checks proves that the tested inputs do not reproduce the failure — it is verifiable evidence, not an absolute security guarantee or ISO 27001 / SOC 2 / DORA certification.

## Dimensions

| Dimension | Scope | Classes |
| :--- | :--- | :--- |
| **D1 — Untrusted Input** | Parsing, types, canonicalization, network ranges, path confinement, parser differentials, data-as-instruction | `BF-03`, `BF-04`, `BF-05`, `BF-06`, `BF-09`, `BF-17`, `BF-18`, `BF-26`, `BF-29`, `BF-30`, `BF-32` |
| **D2 — Time & Resources** | Memory ceilings, timeouts, stack depth, descriptor cleanup, TOCTOU windows | `BF-01`, `BF-20`, `BF-27`, `BF-28`, `BF-33` |
| **D3 — Protocol & Framing** | Pagination, request/response correlation, notification semantics, error signaling | `BF-07`, `BF-19`, `BF-25`, `BF-31` |
| **D4 — Enforcement** | Policy/schema coverage, config composition, over-deny limits, origin-inferred auth, guard/guarded co-location | `BF-13`, `BF-14`, `BF-15`, `BF-21`, `BF-34`, `BF-36` |
| **D5 — Evidence & Proof** | Non-vacuous qualification, negative controls, mutation coverage, audit/report integrity | `BF-02`, `BF-08`, `BF-10`, `BF-12`, `BF-16`, `BF-24` |
| **D6 — Contract & Version** | Dependency pinning, single-source cryptography, complete migrations, artifact-vs-source integrity | `BF-11`, `BF-22`, `BF-23`, `BF-35` |

## Verified Classes (`32`)

| ID | Class Name | Dim | Approx. CWE | Mechanism | Evidence Location | Sektron `v0.1.3` Status / Reference |
| :--- | :--- | :---: | :---: | :--- | :---: | :--- |
| `BF-01` | Unbounded untrusted output | D2 | CWE-400 | Line/stdout streaming grows memory unboundedly or poisons the next frame after cap trip | `in-repo` | Fixed (`4 MiB` MCP line + tail drain `M3`, `1 MiB` CTK stdout) · `SEK-2026-004`, `SEK-2026-007`, `SEK-2026-012` |
| `BF-02` | Vacuous qualification | D5 | CWE-754 | Empty or pass-only corpus scores `CONFORMANT` (`0/0`) | `in-repo` | Fixed (`FATAL` on empty or zero-`REJECT` corpus) · `SEK-2026-005` |
| `BF-03` | Unguarded regex (ReDoS) | D1 | CWE-1333 | Catastrophic backtracking via nested quantifiers, backrefs, overlapping adjacent loops (incl. nullable bare-group bridges & multi-char escapes), or overlapping alts | `in-repo` | Fixed (alphabet-aware static load-time screen + `L-01`/`L-02`) · `SEK-2026-001`, `SEK-2026-009`, `SEK-2026-010` |
| `BF-04` | Field type confusion | D1 | CWE-20 | Wrong JSON type (`str` for `list`, `bool` for `int`, `[]` for `{}`, non-dict response) bypasses checks or crashes | `in-repo` | Fixed across `gate`, `ctk` (`CTK-051` smoke), `mcp` · `SEK-2026-002`, `SEK-2026-003`, `SEK-2026-006`, `SEK-2026-007`, `SEK-2026-013` |
| `BF-05` | Last-wins duplicate JSON keys | D1 | CWE-20 | Duplicate object keys silently overwrite earlier policy or bundle fields | `in-repo` | Fixed (`object_pairs_hook` in `Policy.from_json` and `reference_adapter.py`; `CTK-047` smoke) · `SEK-2026-002`, `SEK-2026-013` |
| `BF-06` | Non-normalized JSON numbers | D1 | CWE-20 | `1` vs `1.0` or `0.0` vs `-0.0` yield different canonical digests and approval tokens | `in-repo` (limit) | Documented limit (`docs/LIMITS.md`, decision scheduled for `v0.2.0`) |
| `BF-07` | Silent pagination truncation | D3 | CWE-754 | Bounded `tools/list` pagination reports partial inventory as complete (positive face: compliant clients paginate exhaustively with cursor validation) | `in-repo` | Fixed (`pagination_truncated` error flag in `sektron-mcp`) · `SEK-2026-007` |
| `BF-08` | Fail-open masked as green | D5 | CWE-754 | Weak negative control (exit code only) or raising verifier passes/crashes instead of proving detection | `in-repo` | Fixed (`DANGEROUS_UNDETECTED_FAILURE` report check; `Exception` fails closed) · `SEK-2026-003`, `SEK-2026-005` |
| `BF-09` | Malformed input traceback | D1 | CWE-20 | Deeply nested manifests, NUL paths, missing fields, or hostile CLI names raise uncaught tracebacks | `in-repo` | Fixed (`FATAL` across `run_ctk.py` and `sektron_mcp.py`, `W9-A-1..A-4`; `CTK-055` smoke) · `SEK-2026-003`, `SEK-2026-005`, `SEK-2026-012`, `SEK-2026-013` |
| `BF-10` | Misleading report metadata | D5 | — | SARIF `driver.version` reports corpus version or omits `rules` definitions | `in-repo` | Fixed (`TOOL_VERSION` + 1 rule per vector) · `SEK-2026-008` |
| `BF-11` | Unpinned execution dependency | D6 | — | Example commands pull floating `@latest` or unpinned packages lacking upper bounds | `in-repo` | Fixed (`@modelcontextprotocol/server-everything@2.4.0`) · `CHANGELOG.md` |
| `BF-12` | Proof weaker than claimed | D5 | — | Verifier checks lack frozen corpus vectors or report claims enforcement with `0/0` probes | `in-repo` + `private-vault` | Fixed (`24/24` smoke corpus in-repo; mutation suite in private vault; `M4` honest report text) · `SEK-2026-006`, `SEK-2026-012`, `SEK-2026-013` |
| `BF-13` | Placeholder validation | D4 | CWE-20 | Hardcoded `true` or absent schema validation forwards invalid tool arguments | `private-vault` | Verified in private proxy baseline & SDK probes (Python/TS/`rmcp`) |
| `BF-14` | Partial contract enforcement | D4 | CWE-20 | Validator enforces a subset of JSON Schema constraints, omits `additionalProperties` closure, or coerces disallowed types by default (`strict` opt-in) | `in-repo` + `private-vault` | Extended `ArgConstraint` (`type`, lengths, items, exclusive bounds) + `strict_args_tools` + report gap denominator (`M4`) · `SEK-2026-011` |
| `BF-15` | Lossy configuration merge | D4 | CWE-20 | Spec/policy merge silently drops base path prefix or operation-level overrides | `in-repo` (compose) + `private-vault` | Monotone lattice `Policy.compose()` tested in-repo; proxy baseline in private vault |
| `BF-16` | Tamper-tolerant audit / report integrity | D5 | CWE-117 | Hash covers partial field set, ignores tail truncation, or unescaped server strings inject Markdown rows/headers into evidence reports | `in-repo` + `private-vault` | CTK hash-chain vectors + `render_markdown` escaping (`L-04`) in-repo · `SEK-2026-012` |
| `BF-17` | Invisible / confusable Unicode | D1 | CWE-20 | Incomplete invisible-codepoint list or lone surrogates evade inspection / crash UTF-8 | `in-repo` (surrogates) + `private-vault` | Lone surrogates blocked in `gate`/`ctk` (`CTK-042` smoke); full Unicode suite in private vault · `SEK-2026-002`, `SEK-2026-006`, `SEK-2026-013` |
| `BF-18` | Omitted network range (SSRF) | D1 | CWE-20 | Naive IP filters miss NAT64 local-use, Teredo, ORCHIDv2, deprecated 6to4 relay, or exotic IP spellings | `in-repo` | Fixed (`sektron-ssrf v0.1.3`, fail-closed outside `2000::/3`, boundary tests) |
| `BF-19` | Uncorrelated JSON-RPC error ID | D3 | — | Parse-error or concurrent-request deny returns `id: null` or mismatched ID, hanging/desynchronizing clients | `private-vault` | Verified in private proxy baseline & probe suite |
| `BF-20` | Missing execution timeout | D2 | CWE-400 | Hanging adapter/server blocks runner or serial session indefinitely without timeout/cancel | `in-repo` | Fixed (`--timeout` -> `TIMEOUT` verdict); serial head-of-line blocking limit (`M2`) documented in `docs/LIMITS.md` · `SEK-2026-004` |
| `BF-21` | Documented over-deny limit | D4 | — | Fail-closed ceiling denies legitimate edge cases (e.g. `192.0.0.9/10` inside `192.0.0.0/24`) | `in-repo` (limit) | Documented product limit (`docs/LIMITS.md`); `a..b` server name over-deny (`W9-A-2`) removed in `v0.1.3` |
| `BF-22` | Dual implementation, one name | D6 | — | Two verifiers compute divergent roots/digests under the same spec name | `private-vault` | Recorded in private vault (`pearl @ d393314`) & private probe suite |
| `BF-23` | Half-completed migration | D6 | — | Schema/SDK v1→v2 migration breaks ecosystem composition (e.g. silent downgrade or `ImportError`) or leaves divergent flags | `private-vault` | Recorded in private vault (`pearl @ d393314`) & ecosystem probe (`FastMCP 4.x × langchain-mcp-adapters`) |
| `BF-24` | Verification against a stub | D5 | — | Self-test passes against deterministic stub or incomplete formal proof | `private-vault` | Recorded in private vault (`pearl @ d393314`) & private probe suite |
| `BF-25` | Error reply to notification | D3 | — | Proxy sends JSON-RPC error (`id: null`) for a notification lacking `id` | `private-vault` | Verified in private proxy baseline & probe suite |
| `BF-26` | Path confinement escape | D1/D4 | CWE-22 | Relative `../` vector paths or hostile server names escape target directory | `in-repo` | Fixed (`is_relative_to` in `run_ctk.py`; strict name check in `sektron_mcp.py`) · `SEK-2026-005`, `SEK-2026-007`, `SEK-2026-012` |
| `BF-27` | Unbounded recursion depth | D2 | CWE-674 | Deeply nested JSON Schema triggers `RecursionError` below byte limits | `in-repo` | Fixed (iterative depth-64 walk + truncation flag in `collect_schema_keywords`) · `SEK-2026-007`, `SEK-2026-012` |
| `BF-28` | Error-path resource leak | D2 | CWE-404 | Failing/timed-out subprocesses leak live child processes and open pipes | `in-repo` | Fixed (`try/finally` close & reap; clean under `python3 -B -W error`) · `SEK-2026-004`, `SEK-2026-007` |
| `BF-29` | `NaN` invariant poisoning | D1/D4 | CWE-20 | `NaN < prev` evaluates `False`, bypassing monotonic checks or crashing digests | `in-repo` | Fixed (`math.isfinite` + canonical checks; `CTK-044` smoke) · `SEK-2026-002`, `SEK-2026-006`, `SEK-2026-013` |
| `BF-30` | Validator/executor differential | D1/D4 | CWE-436 | `N >= 2` interpreters disagree on the same input (URL/IP parser, OS resolver, literal prefix vs. resolved symlink) so the validator approves what the executor resolves differently | `in-repo` (IP + path) + `private-vault` | `sektron-ssrf` IP layer + `GateEngine` resolved-path/symlink `allowed_prefixes` (`M1`) in-repo · `SEK-2026-011` |
| `BF-31` | Error returned as success result | D3/D5 | CWE-754 | Failed tool execution returns a nominal `result` payload (`isError: true`) instead of an error channel | `in-repo` (audit) + `private-vault` | `sektron-mcp` classifies `isError` / non-dict `result` as `server_error` in audit (`M6`; proxy responses pass verbatim on wire) · `SEK-2026-007` |
| `BF-33` | Time-of-check to time-of-use (TOCTOU) | D2 | CWE-367 | Tool definition or binding mutates between discovery (`tools/list`) and invocation (`tools/call`) with no pin or notification | `in-repo` | Verified (Grupo R): `definition_digest`, `DefinitionChangedError`, and `ToolPinGuard` reference fix + 5 regression cases in-repo · `SEK-2026-011` |

## Verified-Partial & Candidate Classes (`3` Verified-Partial, `1` Candidate)

| ID | Class Name | Dim | Approx. CWE | Status | Evidence & Declared Gap |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `BF-32` | Data-as-instruction / code | D1 | CWE-94 | **Verified-partial** | End-to-end channel demonstrated with deterministic oracle (`1/1` naive acts, `0/1` provenance-aware, `0/1` benign) and shell-vs-argv control; pending live-LLM confirmation and production-scale reference fix |
| `BF-34` | Authorization inferred from network origin | D4 | CWE-346 | **Verified-partial** | Anchored in published localhost/DNS-rebinding CVEs (`CVE-2025-49596`, `CVE-2025-66414`, `CVE-2025-66416`); pending live HTTP/SSE SDK reproducer + regression |
| `BF-36` | Guard co-located in guarded writable surface | D4 | CWE-732 | **Verified-partial** | Demonstrated with negative control on `OpenCode 1.19.6` (`1/1` vs `0/2` control); pending reference fix, regression test, and larger `N` replication |
| `BF-35` | Artifact diverges from source | D6 | CWE-829 | **Candidate** | Not reproduced on tested baseline (`mcp 1.30.0` `110/110` identical; `server-filesystem 2.4.1` attestation digest matches tarball/commit); remains candidate |
