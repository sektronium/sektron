# `sektron-ctk`

Black-box execution verifier qualification kit (Python 3.10+ stdlib only).

## Protocol (`v1.0`)
The harness invokes any external verifier adapter once per sealed evidence bundle:

```bash
python3 tools/sektron-ctk/run_ctk.py   --partner-cmd "python3 tools/sektron-ctk/reference_adapter.py {bundle}"
```

* Adapter stdout: `{"verdict": "PASS", "errors": []}` or `{"verdict": "REJECT", "errors": ["CODE"]}`
* Adapter exit code: `0` on `PASS`, non-zero on `REJECT`

## Corpus Promotion (`10/10` Smoke Set → `42`-Vector Sealed Corpus)
This `v0.1.0` skeleton ships with a frozen, SHA-256-indexed **10-vector starter corpus (`v0.1.0-smoke`: 3 `PASS`, 7 `REJECT`, including repeatability twin `CTK-001` / `CTK-010`)** plus a deliberately broken negative-control adapter (`bad_adapter_example.py`) that skips human-gate binding and **must fail** qualification.

To promote the full sealed 42-vector corpus from the private lab, replace `vectors/` and `vectors/expected_verdicts.json` atomically and bump the corpus version in `CHANGELOG.md`.

## Honest Limits
Qualifies a verifier strictly against the frozen corpus executed on that date, with denominators and 95% Wilson score intervals printed on every report. Not a certification (ISO 27001 / SOC 2 / DORA).
