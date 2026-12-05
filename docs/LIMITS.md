# Honest Limits

Every component in `sektron` enforces narrow, verifiable structural invariants. None of them is a complete security solution on its own.

## `packages/sektron-ssrf`
* **Does:** Classifies a parsed `std::net::IpAddr` against IANA special-purpose and non-public ranges (including NAT64 local-use `64:ff9b:1::/48`, Teredo `2001::/32`, ORCHIDv2 `2001:20::/28`, 6to4 `192.88.99.0/24` / `2002::/16`, IPv4-mapped IPv6 `::ffff:0:0/96`, RFC 1918, loopback, link-local/metadata, multicast, documentation, and unallocated IPv6 space).
* **Does NOT:** Resolve DNS (cannot prevent DNS rebinding TOCTOU alone), parse URLs, handle HTTP redirects, or decide whether a public IP is an authorized business destination. Callers must resolve first, classify the resolved socket address at connect time, and re-check on every redirect.
* **Deliberate over-deny (W7-4):** four addresses IANA marks globally reachable are denied anyway, because the crate denies their whole parent range fail-closed: `192.0.0.9/32` and `192.0.0.10/32` (PCP/TURN anycast, inside `192.0.0.0/24`), `2001:1::/48` (PCP anycast) and `2001:4:112::/48` (AS112-v6), both inside `2001::/23`. A 64-case registry sweep (wave 7) found zero fail-open misses; these four are the only deviations and they are all in the safe direction.

## `packages/sektron-gate`
* **Does:** Enforces deterministic 5-stage tool-call policy evaluation, monotone lattice policy composition, argument constraints, canonical JSON serialization, approval-key stripping, and pinned tool-list drift detection.
* **Does NOT:** Detect prompt injection semantically, judge whether an allowed call is benign in business intent, or govern what an external MCP server does after a call is approved.
* **Regex safety rule:** `ArgConstraint` regex patterns are screened at construction and REJECTED if they contain a nested quantifier (a quantified group containing a quantified element, e.g. `(a+)+`, `(\w+)+`, `([a-z]+){2,}`). The Python stdlib `re` engine holds the GIL during matching, so no thread timeout can bound a catastrophic backtrack — the only stdlib-safe defense is refusing the pattern at load time. Patterns that match at most once per group (`(a+)?`, `(a+){1}`, `(a|b)+`) are accepted.
* **Canonical numbers are Python-json numbers, not JCS/RFC 8785:** `canonical_json` writes numbers as Python's `json` does — `1` and `1.0`, `0.0` and `-0.0` produce different digests even though they are numerically equal. Two semantically identical policies or tool schemas can therefore have different digests (e.g. `verify_tools_list` flags a schema whose numeric default changed from `1` to `1.0` as `modified`). Normalizing numbers (e.g. `-0.0` → `0.0`, integral floats → int) would change existing digests and requires a corpus re-freeze, so it is a v0.2.0 decision, not a patch.
* **Lone surrogates are rejected:** strings containing surrogate code points (U+D800–U+DFFF) fail canonicalization with `CanonicalizationError` → `INVALID_ARGUMENTS`, because they cannot be encoded as UTF-8 and would otherwise crash the decision path with `UnicodeEncodeError`.

## `tools/sektron-mcp`
* **Does:** Runs black-box structural and protocol probes against `stdio` MCP servers (inventory, schema keyword discovery, pinning, Unicode hazards, bounds, timeout, oversized payload correlation when paired with `cleat >= 0.5.2`).
* **Does NOT:** Test Streamable HTTP/SSE transports, audit server source code, test endpoints requiring live third-party credentials without a sandbox account, or guarantee absence of server logic bugs.
* **Read cap:** a single JSON-RPC line larger than 4 MiB is rejected (a tools/list response with hundreds of tools is ~100 KiB); a server streaming an endless line without a newline used to grow the read buffer until the deadline (~250 MB at the 30 s default).

## `tools/sektron-ctk`
* **Does:** Evaluates an external execution verifier via `--partner-cmd` against a frozen, SHA-256-indexed corpus and reports concordance, Cohen's kappa, 95% Wilson CI, and SARIF 2.1.0 findings with explicit denominators.
* **Does NOT:** Test failure modes outside the frozen corpus, prove overall vendor security, or constitute ISO 27001, SOC 2, or DORA certification. The `v0.1.2` repository ships with a `19/19` smoke corpus (`v0.1.3-smoke`: 3 `PASS`, 16 `REJECT`) ready for direct drop-in of the sealed `42`-vector corpus. Every check the reference adapter performs has at least one corpus vector proving it (wave 7 mutation testing: removing any single check still scored CONFORMANT before CTK-012..019 were added); a new check without a vector is an incomplete change.
* **Corpus minimum:** the runner refuses an empty corpus and a corpus with no `REJECT` vector (both used to score CONFORMANT vacuously). An adapter's stdout is capped at 1 MiB (the verdict is the last line); past the cap the adapter is killed and scored `INVALID_OUTPUT`.

## Static Security Guards (`v0.1.2`)
* **Regex guard (`sektron-gate`):** Rejects nested quantifiers (except single-branch groups guarded by a mandatory disjoint leading/trailing delimiter), backreferences (`\1`..`\9`, `(?P=...)`), overlapping adjacent iterating quantifiers (checked via ASCII + 4-bucket non-ASCII alphabet intersection `LAST(A) ∩ FIRST(B)`), and overlapping alternations inside iterated groups at policy load time. Disjoint adjacent quantifiers such as `^a+b+$` or `^[a-z]+[0-9]+$` are permitted; overlapping pairs such as `^\d+\w+$` remain rejected. This is a conservative structural screen for Python stdlib `re`, not a full linear-time NFA/DFA engine.
* **Path confinement & recursion cap:** `sektron-ctk` confines every vector file inside `--vectors-dir`; `sektron-mcp` rejects path separators/`..` in server names and caps JSON Schema keyword traversal at depth 64.
