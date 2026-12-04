import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sektron_mcp  # noqa: E402

FAKE_SERVER = r"""
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"serverInfo": {"name": "fake", "version": "1.0.0"}}}
    elif m == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo text",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "pattern": {"type": "string", "maxLength": 64},
                                "depth": {"type": "integer", "exclusiveMinimum": 0}
                            },
                            "required": ["pattern"]
                        }
                    }
                ]
            }
        }
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"""


class TestSektronMcpHarness(unittest.TestCase):
    def test_schema_keyword_extractor_excludes_property_names(self):
        schema = {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "maxLength": 64},
                "a": {"type": "integer", "exclusiveMinimum": 0},
            },
            "required": ["pattern"],
        }
        kws: set[str] = set()
        sektron_mcp.collect_schema_keywords(schema, kws)
        self.assertIn("exclusiveMinimum", kws)
        self.assertIn("maxLength", kws)
        self.assertNotIn("pattern", kws)
        self.assertNotIn("a", kws)

    def test_intake_mode_inventories_fake_stdio_server(self):
        with tempfile.TemporaryDirectory() as td:
            srv = Path(td) / "fake_srv.py"
            srv.write_text(FAKE_SERVER, encoding="utf-8")
            res = sektron_mcp.evaluate_server(
                {"name": "fake", "argv": [sys.executable, str(srv)], "probes": []},
                cleat=None,
                work_dir=Path(td),
            )
            self.assertEqual(res["errors"], [])
            self.assertEqual(res["server_version"], "1.0.0")
            self.assertEqual(res["tools"], 1)
            self.assertEqual(res["tool_names"], ["echo"])
            self.assertNotIn("pattern", res["schema_keywords"])
            self.assertIn("exclusiveMinimum", res["schema_keywords"])

    def test_verdict_classification_and_drift_detection(self):
        self.assertEqual(
            sektron_mcp.classify_verdict({"error": {"code": -32001, "message": "CLEAT DENY: hazard"}}),
            "cleat_deny",
        )
        self.assertEqual(sektron_mcp.classify_verdict({"result": {"isError": True}}), "server_error")
        self.assertEqual(sektron_mcp.classify_verdict({"result": {"content": []}}), "ok")


if __name__ == "__main__":
    unittest.main()
