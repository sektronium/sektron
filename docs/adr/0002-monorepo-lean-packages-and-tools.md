# ADR-0002: Lean Polyglot Monorepo (`packages/` + `tools/`)

* **Status:** Accepted (2026-12-04)
* **Context:** The four core assets span Rust (network/IP classification) and Python (agent policy gating, MCP black-box harness, CTK qualification runner).
* **Decision:** House reusable zero-dependency libraries under `packages/` (`sektron-ssrf`, `sektron-gate`) and runnable operational CLIs under `tools/` (`sektron-mcp`, `sektron-ctk`), verified by a single fail-closed `run.sh` and Linux-only `.github/workflows/ci.yml`.
* **Consequences:** One consistent governance bar and traceability gate across all four pieces without splitting into four tiny repositories too early; individual packages remain cleanly publishable to crates.io and PyPI.
