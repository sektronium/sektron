# Requirement-to-Test Traceability Matrix

Enforced by `python3 scripts/verify_traceability.py`. Every `Must` requirement must reference an existing test file and test symbol in this repository.

| Req ID | Component | Priority | Requirement | Test File | Test Symbol |
| :--- | :--- | :---: | :--- | :--- | :--- |
| REQ-SSRF-01 | `sektron-ssrf` | Must | Classify exotic IANA SSRF ranges (`64:ff9b:1::/48`, Teredo, ORCHIDv2, 6to4, IPv4-mapped) as non-public | `packages/sektron-ssrf/tests/catalog.rs` | `blocks_exotic_iana_ssrf_ranges` |
| REQ-SSRF-02 | `sektron-ssrf` | Must | Classify standard private/loopback/metadata ranges as non-public and allow genuine public controls | `packages/sektron-ssrf/tests/catalog.rs` | `allows_genuine_public_ipv4_and_ipv6_controls` |
| REQ-GATE-01 | `sektron-gate` | Must | Enforce 5-stage fail-closed evaluation with reason codes and bound human gates | `packages/sektron-gate/tests/test_gate.py` | `test_five_stage_pipeline_nominal_and_denies` |
| REQ-GATE-02 | `sektron-gate` | Must | Strip reserved `_sektron_approval` key from arguments before validation (anti-smuggling) | `packages/sektron-gate/tests/test_gate.py` | `test_anti_smuggling_strips_reserved_approval_key` |
| REQ-GATE-03 | `sektron-gate` | Must | Compose policies monotonically (lattice meet; disjoint allowlists yield `deny_all=True`) | `packages/sektron-gate/tests/test_gate.py` | `test_monotone_compose_lattice_and_disjoint_allowlists` |
| REQ-GATE-04 | `sektron-gate` | Must | Round-trip canonical JSON deterministically and reject NaN/Infinity fail-closed | `packages/sektron-gate/tests/test_gate.py` | `test_canonical_json_round_trip_and_non_finite_fail_closed` |
| REQ-GATE-05 | `sektron-gate` | Must | Detect `tools/list` shadowing / rug-pull drift | `packages/sektron-gate/tests/test_gate.py` | `test_verify_tools_list_detects_rug_pull` |
| REQ-MCP-01 | `sektron-mcp` | Must | Extract actual JSON Schema keywords without leaking object property names | `tools/sektron-mcp/tests/test_mcp_harness.py` | `test_schema_keyword_extractor_excludes_property_names` |
| REQ-MCP-02 | `sektron-mcp` | Must | Inventory any `stdio` MCP server in intake mode without manual manifest editing | `tools/sektron-mcp/tests/test_mcp_harness.py` | `test_intake_mode_inventories_fake_stdio_server` |
| REQ-CTK-01 | `sektron-ctk` | Must | Qualify a conformant black-box adapter with kappa=1.0 and Wilson 95% CI | `tools/sektron-ctk/run_ctk.py` | `cohens_kappa` |
| REQ-CTK-02 | `sektron-ctk` | Must | Reject a deliberately weak adapter (negative control) via `--partner-cmd` | `tools/sektron-ctk/bad_adapter_example.py` | `main` |
