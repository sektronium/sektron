# Honest Limits

Every component in `sektron` enforces narrow, verifiable structural invariants. None of them is a complete security solution on its own.

## `packages/sektron-ssrf`
* **Does:** Classifies a parsed `std::net::IpAddr` against IANA special-purpose and non-public ranges (including NAT64 local-use `64:ff9b:1::/48`, Teredo `2001::/32`, ORCHIDv2 `2001:20::/28`, 6to4 `192.88.99.0/24` / `2002::/16`, IPv4-mapped IPv6 `::ffff:0:0/96`, RFC 1918, loopback, link-local/metadata, multicast, documentation, and unallocated IPv6 space).
* **Does NOT:** Resolve DNS (cannot prevent DNS rebinding TOCTOU alone), parse URLs, handle HTTP redirects, or decide whether a public IP is an authorized business destination. Callers must resolve first, classify the resolved socket address at connect time, and re-check on every redirect.

## `packages/sektron-gate`
* **Does:** Enforces deterministic 5-stage tool-call policy evaluation, monotone lattice policy composition, argument constraints, canonical JSON serialization, approval-key stripping, and pinned tool-list drift detection.
* **Does NOT:** Detect prompt injection semantically, judge whether an allowed call is benign in business intent, or govern what an external MCP server does after a call is approved.

## `tools/sektron-mcp`
* **Does:** Runs black-box structural and protocol probes against `stdio` MCP servers (inventory, schema keyword discovery, pinning, Unicode hazards, bounds, timeout, oversized payload correlation when paired with `cleat >= 0.5.2`).
* **Does NOT:** Test Streamable HTTP/SSE transports, audit server source code, test endpoints requiring live third-party credentials without a sandbox account, or guarantee absence of server logic bugs.

## `tools/sektron-ctk`
* **Does:** Evaluates an external execution verifier via `--partner-cmd` against a frozen, SHA-256-indexed corpus and reports concordance, Cohen's kappa, 95% Wilson CI, and SARIF 2.1.0 findings with explicit denominators.
* **Does NOT:** Test failure modes outside the frozen corpus, prove overall vendor security, or constitute ISO 27001, SOC 2, or DORA certification. The `v0.1.0` repository ships with a `10/10` smoke corpus (`v0.1.0-smoke`) ready for direct drop-in of the sealed `42`-vector corpus.
