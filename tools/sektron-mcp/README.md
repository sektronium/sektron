# `sektron-mcp`

Black-box adversarial & compatibility harness for any `stdio` MCP server (Python 3.10+ stdlib only; pairs with `cleat >= 0.5.2`).

## Usage

```bash
# Intake / discovery mode against ANY stdio MCP server (no JSON editing required)
python3 tools/sektron-mcp/sektron_mcp.py   --name my-server   --cmd "npx -y @modelcontextprotocol/server-everything@2.4.0"   --out report.md

# Manifest drift mode (fail-closed in CI)
python3 tools/sektron-mcp/sektron_mcp.py   --manifest servers.json   --out docs/COMPATIBILITY.md   --fail-on-change
```

## Honest Limits
Black-box `stdio` transport only. Measures structural contract compliance (pinning, list parity, JSON Schema keywords, Unicode hazards, bounds, timeout, oversized deny correlation). Does not audit source code or semantic business logic.
