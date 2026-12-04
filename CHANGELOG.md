# Changelog

All notable changes to `sektron` are documented in this file.
This repository follows [Semantic Versioning](https://semver.org/) and [Keep a Changelog](https://keepachangelog.com/).

## `v0.1.0` — Initial Stable Skeleton

### Added
* **Repository governance:** `docs/PROMOTION_POLICY.md` (private labs → stable promotion contract), `docs/LIMITS.md`, `docs/TRACEABILITY.md`, `scripts/verify_traceability.py`, ADRs `0001`–`0002`, fail-closed `run.sh`, and Linux-only SHA-pinned `.github/workflows/ci.yml`.
* **`packages/sektron-ssrf` (`0.1.0`):** Zero-dependency `#![forbid(unsafe_code)]` Rust IP classifier (`is_public`, `classify`) covering IANA special-purpose and exotic SSRF ranges with per-range tests and public controls.
* **`packages/sektron-gate` (`0.1.0`):** Zero-dependency Python 3.10+ fail-closed 5-stage policy engine (`Policy`, `ArgConstraint`, `GateEngine`, monotone `compose`, canonical JSON, `_sektron_approval` anti-smuggling strip, `verify_tools_list`).
* **`tools/sektron-mcp` (`0.1.0`):** Stdlib Python black-box MCP adversarial harness supporting both `--cmd` intake discovery and `--manifest` drift detection, with accurate JSON Schema keyword extraction and offline fake-server unit tests.
* **`tools/sektron-ctk` (`0.1.0`):** Black-box `--partner-cmd` qualification runner with SHA-256 vector verification, Cohen's kappa, 95% Wilson CI, SARIF 2.1.0 export, reference adapter, deliberately weak negative-control adapter, and a frozen `10/10` smoke corpus ready for full `42`-vector corpus promotion.
