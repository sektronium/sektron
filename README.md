# sektron

Deterministic, fail-closed security boundaries for AI agents — **stable promotion repository**.

`sektron` is intentionally small. Experimental protocol work, formal-methods exploration, and draft adversarial probes live in private R&D lab repositories; only clean, zero-bloat, verified components are promoted here under [`docs/PROMOTION_POLICY.md`](docs/PROMOTION_POLICY.md).

> **Proof, not promises.** Every claim in this repository has a runnable command, an explicit denominator, and a declared limit in [`docs/LIMITS.md`](docs/LIMITS.md).

## Architecture: Private Labs → Stable Core

```text
Private R&D Labs (Rust protocol lab + Python CTK lab)
        │
        │  Promotion gates: zero bloat · fail-closed · negative controls · green Linux CI
        ▼
sektronium/sektron (stable, minimal, SemVer-governed)
  ├── packages/sektron-ssrf   (Rust crate, 0 deps)
  ├── packages/sektron-gate   (Python pkg, 0 deps)
  ├── tools/sektron-mcp       (MCP black-box adversarial harness, stdlib)
  └── tools/sektron-ctk       (Black-box verifier qualification runner, stdlib)
```

## Components (`v0.1.5`)

| Component | Type & Deps | What it does | What it does NOT do |
| :--- | :--- | :--- | :--- |
| [`packages/sektron-ssrf`](packages/sektron-ssrf/README.md) | Rust crate · **0 deps** · `#![forbid(unsafe_code)]` | Classifies `IpAddr` across IANA special-purpose & exotic SSRF ranges (`64:ff9b:1::/48`, Teredo, ORCHIDv2, 6to4, RFC 1918, metadata) | Does not resolve DNS (TOCTOU), parse URLs, or follow redirects |
| [`packages/sektron-gate`](packages/sektron-gate/README.md) | Python 3.10+ · **0 deps** (stdlib) | 5-stage fail-closed tool policy engine, monotone `compose()`, anti-smuggling approval stripping, canonical JSON, tool-list drift check | Does not perform semantic DLP or inspect downstream server behavior |
| [`tools/sektron-mcp`](tools/sektron-mcp/README.md) | Python 3.10+ · **stdlib** (+ `cleat` binary) | Black-box adversarial & compatibility harness for any `stdio` MCP server (`--cmd` intake mode + manifest drift alarm) | `stdio` only; does not audit source code or authenticated SaaS APIs |
| [`tools/sektron-ctk`](tools/sektron-ctk/README.md) | Python 3.10+ · **stdlib** | Black-box `--partner-cmd` verifier qualification runner with SHA-256 frozen vectors, Cohen's kappa, 95% Wilson CI, and SARIF 2.1.0 export | Qualifies only against the frozen corpus (`24/24` smoke set shipped; sealed corpus kept private); not ISO/SOC 2/DORA certification |

## Quick Verification (Fail-Closed)

Run every local gate in one command (exits non-zero if any required tool is missing unless `--allow-skip` is passed explicitly):

```bash
bash run.sh
```

Run individual components directly:

```bash
# 1. Rust SSRF classifier (0 external deps)
cargo test --workspace

# 2. Python zero-dep policy engine
PYTHONPATH=packages/sektron-gate/src python3 -m unittest discover -s packages/sektron-gate/tests -v

# 3. MCP adversarial harness self-tests (offline fake stdio server)
python3 -m unittest discover -s tools/sektron-mcp/tests -v

# 4. CTK qualification runner (24/24 smoke corpus + mandatory negative control)
python3 tools/sektron-ctk/run_ctk.py --partner-cmd "python3 tools/sektron-ctk/reference_adapter.py {bundle}"
python3 tools/sektron-ctk/run_ctk.py --partner-cmd "python3 tools/sektron-ctk/bad_adapter_example.py {bundle}" # expected to FAIL

# 5. Requirement-to-test traceability gate
python3 scripts/verify_traceability.py
```

## Documentation

* [`docs/PROMOTION_POLICY.md`](docs/PROMOTION_POLICY.md) — How code graduates from private testbed repos into `sektron`.
* [`docs/LIMITS.md`](docs/LIMITS.md) — Honest boundaries and non-goals for every component.
* [`docs/TRACEABILITY.md`](docs/TRACEABILITY.md) — CI-enforced mapping from `Must` requirements to concrete automated tests.
* [`docs/adr/`](docs/adr/0001-lab-to-stable-promotion.md) — Short Architecture Decision Records.
* [`CHANGELOG.md`](CHANGELOG.md) — Semantic release history.

## License

Apache-2.0 — see [`LICENSE`](LICENSE). Libraries are open-source and free to use; adversarial MCP assessments and custom vendor qualification engagements are available on request.

## Security Taxonomy & Fix Ledger
* [`docs/TAXONOMY.md`](docs/TAXONOMY.md) — Public Boundary Failure Taxonomy `v1.3` (`36` classes `BF-01`–`BF-36`: `32` verified, `3` partial, `1` candidate)
* [`docs/SECURITY_FIXES.md`](docs/SECURITY_FIXES.md) — Structured 6-field security fix records (`SEK-2026-001`–`SEK-2026-015`)
* [`docs/LIMITS.md`](docs/LIMITS.md) — Explicit scope and non-goals for every component
## Documentation & Guides (`v0.1.5`)

- **API Reference (`sektron-gate`):** [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md) — `GateEngine`, `Policy`, `ArgConstraint` (including nested `path` and `path_required`), `Decision.sanitized_args`, all 10 `ReasonCode` values, `approval_verifier`, `strict_args_tools`, and `ToolPinGuard`.
- **End-to-End MCP Tutorial:** [`docs/TUTORIAL-MCP.md`](docs/TUTORIAL-MCP.md) + runnable example [`docs/examples/gated_client.py`](docs/examples/gated_client.py).
- **Package Guides:** [`packages/sektron-gate/README.md`](packages/sektron-gate/README.md) (`pip install sektron-gate==0.1.5`) · [`packages/sektron-ssrf/README.md`](packages/sektron-ssrf/README.md) (`cargo add sektron-ssrf@0.1.5` · [docs.rs](https://docs.rs/sektron-ssrf/0.1.5/sektron_ssrf/)).
- **Security & Boundaries:** [`docs/TAXONOMY.md`](docs/TAXONOMY.md) (`v1.3`) · [`docs/LIMITS.md`](docs/LIMITS.md) · [`docs/SECURITY_FIXES.md`](docs/SECURITY_FIXES.md).
