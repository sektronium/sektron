# Sektron Boundary Failure Taxonomy — `v1.2`

A versioned public catalog of **31 verified failure classes (`BF-01`–`BF-31`)** that occur specifically at the boundary between what a system controls and what it does not control (agent tool policies, MCP servers, JSON-RPC proxies, execution verifiers, URL/IP parsers, and SSRF filters).

* **Status:** `v1.2` — `31` verified classes (`BF-01`–`BF-31`). Unverified candidates remain outside the verified catalog until they satisfy all four verification criteria.
* **Governance rules:**
  1. **Stable IDs:** A class ID (`BF-NN`) is never reassigned. Clarifications bump the taxonomy version, not the ID.
  2. **Verification bar:** A class enters `verified` only with (a) exact file/line origin, (b) reproducible measurement before fix, (c) fix or documented product limit, and (d) a regression test that fails without the fix and passes with it.
  3. **Public vocabulary, private probe suite:** This catalog publishes mechanism definitions, CWE approximations, and `sektron` coverage transparently. The multi-target executable probe suite and the sealed qualification corpus live in the private Sektron vault; the smoke corpus is a representative public sample while the sealed corpus remains private.
  4. **Honest scope:** Passing a regression check for a class proves that the tested input does not reproduce the flaw — it is verifiable evidence, not an absolute security guarantee or ISO 27001 / SOC 2 / DORA certification.

## Dimensions

| Dimension | Scope | Classes |
| :--- | :--- | :--- |
| **D1 — Untrusted Input** | Parsing, types, canonicalization, network ranges, path confinement, parser differentials | `BF-03`, `BF-04`, `BF-05`, `BF-06`, `BF-09`, `BF-17`, `BF-18`, `BF-26`, `BF-29`, `BF-30` |
| **D2 — Time & Resources** | Memory ceilings, timeouts, stack depth, descriptor cleanup | `BF-01`, `BF-20`, `BF-27`, `BF-28` |
| **D3 — Protocol & Framing** | Pagination, request/response correlation, notification semantics, error signaling | `BF-07`, `BF-19`, `BF-25`, `BF-31` |
| **D4 — Enforcement** | Policy/schema coverage, config composition, deliberate over-deny | `BF-13`, `BF-14`, `BF-15`, `BF-21` |
| **D5 — Evidence & Proof** | Non-vacuous qualification, negative controls, mutation coverage, audit integrity | `BF-02`, `BF-08`, `BF-10`, `BF-12`, `BF-16`, `BF-24` |
| **D6 — Contract & Version** | Dependency pinning, single-source cryptography, complete migrations | `BF-11`, `BF-22`, `BF-23` |

## Verified Classes (`31/31`)

| ID | Class Name | Dim | Approx. CWE | Mechanism | Sektron `v0.1.2` Status / Reference |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `BF-01` | Unbounded untrusted output | D2 | CWE-400 | Line/stdout streaming grows memory unboundedly | Fixed (`4 MiB` MCP line, `1 MiB` CTK stdout) · `SEK-2026-004`, `SEK-2026-007` |
| `BF-02` | Vacuous qualification | D5 | CWE-754 | Empty or pass-only corpus scores `CONFORMANT` (`0/0`) | Fixed (`FATAL` on empty or zero-`REJECT` corpus) · `SEK-2026-005` |
| `BF-03` | Unguarded regex (ReDoS) | D1 | CWE-1333 | Catastrophic backtracking via nested quantifiers, backrefs, overlapping adjacent loops, or overlapping alts | Fixed (alphabet-aware static load-time screen) · `SEK-2026-001`, `SEK-2026-009` |
| `BF-04` | Field type confusion | D1 | CWE-20 | Wrong JSON type (`str` for `list`, `bool` for `int`, `[]` for `{}`, non-dict response) bypasses checks or crashes | Fixed across `gate`, `ctk`, `mcp` · `SEK-2026-002`, `SEK-2026-003`, `SEK-2026-006`, `SEK-2026-007` |
| `BF-05` | Last-wins duplicate JSON keys | D1 | CWE-20 | Duplicate object keys silently overwrite earlier policy constraints | Fixed (`object_pairs_hook` fail-closed) · `SEK-2026-002` |
| `BF-06` | Non-normalized JSON numbers | D1 | CWE-20 | `1` vs `1.0` or `0.0` vs `-0.0` yield different canonical digests | Documented limit (`docs/LIMITS.md`, decision scheduled for `v0.2.0`) |
| `BF-07` | Silent pagination truncation | D3 | CWE-754 | Bounded `tools/list` pagination reports partial inventory as complete | Fixed (`pagination_truncated` error flag) · `SEK-2026-007` |
| `BF-08` | Fail-open masked as green | D5 | CWE-754 | Weak negative control (exit code only) or raising verifier passes/crashes instead of proving detection | Fixed (markdown `DANGEROUS_UNDETECTED_FAILURE` check; verifier exceptions fail closed) · `SEK-2026-003`, `SEK-2026-005` |
| `BF-09` | Malformed input traceback | D1 | CWE-20 | Missing manifest fields, files, or bad CLI args raise uncaught tracebacks | Fixed (named `FATAL` / `ValueError` / `ToolDriftResult`) · `SEK-2026-003`, `SEK-2026-005` |
| `BF-10` | Misleading report metadata | D5 | — | SARIF `driver.version` reports corpus version or omits `rules` definitions | Fixed (`TOOL_VERSION` + 1 rule per vector) · `SEK-2026-008` |
| `BF-11` | Unpinned execution dependency | D6 | — | Example harness commands pull floating `@latest` packages | Fixed (`@modelcontextprotocol/server-everything@2.4.0`) · `CHANGELOG.md` |
| `BF-12` | Proof weaker than claimed | D5 | — | Verifier checks lack corpus vectors (mutants survive `CONFORMANT`) | Fixed (`19/19` smoke corpus; `5/5` mutants killed) · `SEK-2026-006` |
| `BF-13` | Placeholder validation | D4 | CWE-20 | Hardcoded `true` schema check forwards invalid tool arguments | Covered in private proxy baseline (`pier v0.5.2`) & private probe suite |
| `BF-14` | Partial contract enforcement | D4 | CWE-20 | Validator enforces a subset of JSON Schema / contract constraints (two faces: omitted keywords such as `exclusiveMinimum`/`format` or omitted `additionalProperties` closure — same fix, same class) | Covered in private proxy baseline (`pier v0.5.2`) & private probe suite |
| `BF-15` | Lossy configuration merge | D4 | CWE-20 | Spec/policy merge silently drops base path prefix or operation-level overrides | Covered in private proxy baseline (`pier v0.5.2`) & monotone `Policy.compose()` |
| `BF-16` | Tamper-tolerant audit log | D5 | CWE-117 | Hash covers partial field set or ignores tail truncation | Covered in private audit baseline (`pier-audit`) & CTK hash-chain vectors |
| `BF-17` | Invisible / confusable Unicode | D1 | CWE-20 | Incomplete invisible-codepoint list or lone surrogates evade inspection / crash UTF-8 | Fixed for lone surrogates in `gate`/`ctk` (`SEK-2026-002`, `SEK-2026-006`); full Unicode suite in private vault |
| `BF-18` | Omitted network range (SSRF) | D1 | CWE-20 | Naive IP filters miss NAT64 local-use, Teredo, ORCHIDv2, deprecated 6to4 relay | Fixed (`sektron-ssrf v0.1.2`, fail-closed outside `2000::/3`, boundary tests) |
| `BF-19` | Uncorrelated JSON-RPC error ID | D3 | — | Parse-error or concurrent-request deny returns `id: null` or mismatched ID, hanging/desynchronizing clients awaiting request `id` | Covered in private proxy baseline (`pier v0.5.2`) & private probe suite |
| `BF-20` | Missing execution timeout | D2 | CWE-400 | Hanging adapter/server blocks runner or crashes without per-vector verdict | Fixed (`--timeout` -> `TIMEOUT` verdict) · `SEK-2026-004` |
| `BF-21` | Documented over-deny limit | D4 | — | Fail-closed ceiling denies legitimate edge cases (e.g. `192.0.0.9/10` inside `192.0.0.0/24`) | Documented product limit (`docs/LIMITS.md`, `tests/catalog.rs`) |
| `BF-22` | Dual implementation, one name | D6 | — | Two verifiers compute divergent Merkle roots under the same spec name | Recorded in private vault (`pearl @ d393314`) & private probe suite |
| `BF-23` | Half-completed migration | D6 | — | Canonicalization flags diverge across v1/v2 or unpublished package references | Recorded in private vault (`pearl @ d393314`) & private probe suite |
| `BF-24` | Verification against a stub | D5 | — | Self-test passes against deterministic stub or incomplete formal proof | Recorded in private vault (`pearl @ d393314`) & private probe suite |
| `BF-25` | Error reply to notification | D3 | — | Proxy sends JSON-RPC error (`id: null`) for a notification lacking `id` | Covered in private proxy baseline (`pier v0.5.2`) & private probe suite |
| `BF-26` | Path confinement escape | D1/D4 | CWE-22 | Relative `../` vector paths or server names escape target directory | Fixed (`is_relative_to` confinement in `run_ctk.py`; server name validation in `sektron_mcp.py`) · `SEK-2026-005`, `SEK-2026-007` |
| `BF-27` | Unbounded recursion depth | D2 | CWE-674 | Deeply nested JSON Schema triggers `RecursionError` below byte limits | Fixed (iterative depth-64 walk in `collect_schema_keywords`) · `SEK-2026-007` |
| `BF-28` | Error-path resource leak | D2 | CWE-404 | Failing/timed-out subprocesses leak live child processes and open pipes | Fixed (`try/finally` close & reap; clean under `python3 -W error`) · `SEK-2026-004`, `SEK-2026-007` |
| `BF-29` | `NaN` invariant poisoning | D1/D4 | CWE-20 | `NaN < prev` evaluates `False`, bypassing monotonic checks or crashing downstream digests | Fixed (`math.isfinite` in `reference_adapter.py`; canonical load check on `allowed_values`) · `SEK-2026-002`, `SEK-2026-006` |
| `BF-30` | Validator/executor differential | D1/D4 | CWE-436 | `N >= 2` interpreters (e.g. URL parser, IP parser, Unicode/UTS46/IDNA normalizer, OS resolver) disagree on the same input so the validator approves what the executor resolves differently; validator/executor orientation is recorded as an instance field | Verified with reference fix & regression in private suite; SSRF IP-layer classification covered by `sektron-ssrf` |
| `BF-31` | Error returned as success result | D3/D5 | CWE-754 | Failed tool/protocol execution returns a nominal success payload (`result` / `200` / missing `isError` propagation) instead of an explicit fail-closed error verdict, hiding failures from callers and verifiers | Verified with reference fix & regression; `sektron-mcp` classifies `isError` / non-dict `result` as `server_error` (`SEK-2026-007`) |
