# ADR-0001: Private R&D Labs to Stable Promotion Model

* **Status:** Accepted (2026-12-04)
* **Context:** Combining rapid experimental R&D (formal methods, protocol fuzzing, draft corpora) with a public deliverable creates noisy history, unstable releases, and bloated documentation.
* **Decision:** Keep experimental repositories private as R&D testbeds and maintain `sektronium/sektron` strictly as a stable promotion repository governed by [`docs/PROMOTION_POLICY.md`](../PROMOTION_POLICY.md).
* **Consequences:** Public users only ever see minimal, verified, zero-bloat packages and tools; experimental velocity in private labs is never slowed down by SemVer compatibility rules.
