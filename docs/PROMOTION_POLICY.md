# Lab-to-Stable Promotion Policy

`sektron` is the **stable surface**. Experimental development, fuzzing campaigns, protocol spikes, and research prototypes happen in private lab repositories.

Code enters `sektron` **only by deliberate promotion** when all six gates hold:

1. **Minimal surface, zero bloat:** Zero third-party runtime dependencies for `packages/*` unless approved by a dedicated ADR. No half-migrated versions, dead stubs, or unused abstractions.
2. **Fail-closed defaults:** Every parser, classifier, policy evaluator, and CI gate fails closed on unknown, malformed, or missing input. Skipped gates never report green.
3. **Negative controls included:** Every security check ships with at least one test that deliberately breaks an invariant and proves the check catches it.
4. **Honest limits declared:** Every promoted component updates [`docs/LIMITS.md`](LIMITS.md) with what it explicitly does *not* cover.
5. **Traceability intact:** Every `Must` requirement in [`docs/TRACEABILITY.md`](TRACEABILITY.md) points to an executable test verified by `scripts/verify_traceability.py`.
6. **Clean Linux CI:** `bash run.sh` passes locally and `.github/workflows/ci.yml` passes on `ubuntu-latest` with SHA-pinned Actions.

## Versioning & Deprecation
* Every package under `packages/*` follows strict **SemVer**: breaking public API changes require a major bump (`0.x` → `0.(x+1)` prior to `1.0.0`).
* Frozen test corpora (`tools/sektron-ctk/vectors/`) are **never edited silently**; changing or expanding vectors requires a version bump in `expected_verdicts.json` and a `CHANGELOG.md` entry.
