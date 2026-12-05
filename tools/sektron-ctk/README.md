# `sektron-ctk`

Black-box execution verifier qualification kit (Python 3.10+ stdlib only).

## Protocol (`v1.0`)
The harness invokes any external verifier adapter once per sealed evidence bundle:

```bash
python3 tools/sektron-ctk/run_ctk.py   --partner-cmd "python3 tools/sektron-ctk/reference_adapter.py {bundle}"
```

* Adapter stdout: `{"verdict": "PASS", "errors": []}` or `{"verdict": "REJECT", "errors": ["CODE"]}`
* Adapter exit code: `0` on `PASS`, non-zero on `REJECT`
* Bundle format: see `vectors/bundle-schema.json` (JSON Schema for `sektron.ctk_vector.v1`). The trace `outcome` field is a closed enum — currently only `"EXECUTED"` is defined; any other value is `UNKNOWN_OUTCOME` and the bundle is rejected. A denylisted execution relabeled with another outcome string must not pass verification (see `CTK-011`).

## Corpus Promotion (`24/24` Smoke Set → Private Sealed Corpus)
This `v0.1.5` release ships with a frozen, SHA-256-indexed **24-vector smoke corpus (`sektron-ctk-v0.1.3-smoke`: 3 `PASS`, 21 `REJECT`, including repeatability twin `CTK-001` / `CTK-010`)** plus a deliberately broken negative-control adapter (`bad_adapter_example.py`) that skips human-gate binding and **must fail** qualification.

Adversarial reserve variants live in the private sealed corpus and are promoted into the public smoke set only through explicit human review. To promote a new smoke revision, replace `vectors/` and `vectors/expected_verdicts.json` atomically and bump the corpus version in `CHANGELOG.md`.

## Honest Limits
Qualifies a verifier strictly against the frozen corpus executed on that date, with denominators and 95% Wilson score intervals printed on every report. Not a certification (ISO 27001 / SOC 2 / DORA).
