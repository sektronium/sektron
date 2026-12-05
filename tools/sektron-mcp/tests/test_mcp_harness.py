import json
import sys
import tempfile
import time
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
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "fake", "version": "1.0.0"}}}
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
        # A non-dict error (malformed server) must not raise AttributeError.
        self.assertEqual(sektron_mcp.classify_verdict({"error": "just a string"}), "jsonrpc_error")
        self.assertEqual(
            sektron_mcp.classify_verdict({"error": {"message": 123}}), "jsonrpc_error"
        )

    def test_initialize_rejects_unexpected_protocol_version(self):
        fake = FAKE_SERVER.replace('"2024-11-05"', '"1999-01-01"')
        with tempfile.TemporaryDirectory() as td:
            srv = Path(td) / "fake_srv.py"
            srv.write_text(fake, encoding="utf-8")
            res = sektron_mcp.evaluate_server(
                {"name": "old", "argv": [sys.executable, str(srv)], "probes": []},
                cleat=None,
                work_dir=Path(td),
            )
            self.assertTrue(any("protocolVersion" in e for e in res["errors"]))

    def test_pagination_truncation_and_duplicate_names_flagged(self):
        # Build the paginating server directly (same shape, always
        # returns nextCursor, so list_all_tools hits the 50-page cap).
        paginating = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    mid = msg.get('id'); m = msg.get('method')\n"
            "    if m == 'initialize':\n"
            "        resp = {'jsonrpc': '2.0', 'id': mid, 'result': {'protocolVersion': '2024-11-05', 'serverInfo': {'name': 'fake', 'version': '1.0.0'}}}\n"
            "    elif m == 'tools/list':\n"
            "        resp = {'jsonrpc': '2.0', 'id': mid, 'result': {'tools': [{'name': 't', 'inputSchema': {'type': 'object'}}], 'nextCursor': 'more'}}\n"
            "    else:\n"
            "        continue\n"
            "    sys.stdout.write(json.dumps(resp) + chr(10)); sys.stdout.flush()\n"
        )
        with tempfile.TemporaryDirectory() as td:
            srv = Path(td) / "fake_srv.py"
            srv.write_text(paginating, encoding="utf-8")
            res = sektron_mcp.evaluate_server(
                {"name": "paginating", "argv": [sys.executable, str(srv)], "probes": []},
                cleat=None,
                work_dir=Path(td),
            )
            joined = " ".join(res["errors"])
            self.assertIn("truncated", joined)
            self.assertIn("duplicate", joined)
            self.assertEqual(res["tools"], 51)

        # One page, two tools with the same name -> duplicate error only.
        dupes = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    mid = msg.get('id'); m = msg.get('method')\n"
            "    if m == 'initialize':\n"
            "        resp = {'jsonrpc': '2.0', 'id': mid, 'result': {'protocolVersion': '2024-11-05', 'serverInfo': {'name': 'fake', 'version': '1.0.0'}}}\n"
            "    elif m == 'tools/list':\n"
            "        resp = {'jsonrpc': '2.0', 'id': mid, 'result': {'tools': [{'name': 'echo', 'inputSchema': {'type': 'object'}}, {'name': 'echo', 'inputSchema': {'type': 'object'}}]}}\n"
            "    else:\n"
            "        continue\n"
            "    sys.stdout.write(json.dumps(resp) + chr(10)); sys.stdout.flush()\n"
        )
        with tempfile.TemporaryDirectory() as td:
            srv = Path(td) / "fake_srv.py"
            srv.write_text(dupes, encoding="utf-8")
            res = sektron_mcp.evaluate_server(
                {"name": "dupes", "argv": [sys.executable, str(srv)], "probes": []},
                cleat=None,
                work_dir=Path(td),
            )
            self.assertTrue(any("duplicate" in e for e in res["errors"]))
            self.assertFalse(any("truncated" in e for e in res["errors"]))

    def test_line_flood_is_capped(self):
        # A server streaming an endless line without "\n" used to grow the
        # read buffer unboundedly until the deadline (W8-1a). Now the read
        # fails fast with a named error as soon as the buffer passes the cap.
        flooding = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    if msg.get('method') == 'initialize':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg.get('id'), 'result': {'protocolVersion': '2024-11-05', 'serverInfo': {'name': 'flood', 'version': '1'}}}) + chr(10)); sys.stdout.flush()\n"
            "        chunk = b'x' * 65536\n"
            "        while True:\n"
            "            sys.stdout.buffer.write(chunk); sys.stdout.buffer.flush()\n"
        )
        with tempfile.TemporaryDirectory() as td:
            srv = Path(td) / "flood_srv.py"
            srv.write_text(flooding, encoding="utf-8")
            proc = sektron_mcp.McpProc([sys.executable, str(srv)], timeout=10.0)
            try:
                proc.initialize()
                start = time.time()
                with self.assertRaises(ValueError) as ctx:
                    proc.list_all_tools()
                self.assertIn("exceeded", str(ctx.exception))
                # The cap fires as soon as the buffer passes 4 MiB, long
                # before the 10 s deadline.
                self.assertLess(time.time() - start, 5.0)
            finally:
                proc.close()

    def test_non_dict_response_is_a_named_error(self):
        # A server returning a JSON array for tools/list used to surface
        # as an opaque AttributeError (W8-4). Now it is a named error.
        weird = (
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    mid = msg.get('id'); m = msg.get('method')\n"
            "    if m == 'initialize':\n"
            "        resp = {'jsonrpc': '2.0', 'id': mid, 'result': {'protocolVersion': '2024-11-05', 'serverInfo': {'name': 'weird', 'version': '1'}}}\n"
            "    elif m == 'tools/list':\n"
            "        sys.stdout.write(json.dumps([1, 2, 3]) + chr(10)); sys.stdout.flush(); continue\n"
            "    else:\n"
            "        continue\n"
            "    sys.stdout.write(json.dumps(resp) + chr(10)); sys.stdout.flush()\n"
        )
        with tempfile.TemporaryDirectory() as td:
            srv = Path(td) / "weird_srv.py"
            srv.write_text(weird, encoding="utf-8")
            res = sektron_mcp.evaluate_server(
                {"name": "weird", "argv": [sys.executable, str(srv)], "probes": []},
                cleat=None,
                work_dir=Path(td),
            )
            self.assertTrue(any("non-object JSON-RPC message" in e for e in res["errors"]))

    def test_manifest_validation_rejects_missing_argv_and_missing_file(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"servers": [{"name": "broken"}]}), encoding="utf-8")
            with patch.object(sys, "argv", ["sektron_mcp.py", "--manifest", str(bad)]):
                with self.assertRaises(SystemExit) as ctx:
                    sektron_mcp.main()
            self.assertIn("argv", str(ctx.exception))
            missing = Path(td) / "nope.json"
            with patch.object(sys, "argv", ["sektron_mcp.py", "--manifest", str(missing)]):
                with self.assertRaises(SystemExit) as ctx:
                    sektron_mcp.main()
            self.assertIn("not found", str(ctx.exception))


    def test_wave9_fail_closed_edges_and_resource_cleanup(self):
        self.assertEqual(sektron_mcp.classify_verdict({"result": [1, 2, 3]}), "server_error")

        deep: dict = {}
        cur = deep
        for _ in range(1500):
            nxt: dict = {}
            cur["properties"] = {"a": nxt}
            cur = nxt
        kws: set[str] = set()
        sektron_mcp.collect_schema_keywords(deep, kws)
        self.assertIn("properties", kws)

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                sektron_mcp.evaluate_server(
                    {"name": "a/../../victim", "argv": [sys.executable, "-c", "pass"]},
                    cleat=None,
                    work_dir=Path(td),
                )

            srv = Path(td) / "srv_edges.py"
            srv.write_text(
                "import json, sys\n"
                "for line in sys.stdin:\n"
                "    m = json.loads(line)\n"
                "    if m.get('method') == 'initialize':\n"
                "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'protocolVersion':'2024-11-05','serverInfo':None}}), flush=True)\n"
                "    elif m.get('method') == 'tools/list':\n"
                "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'tools':['not-a-dict', {'name':'ok_tool'}]}}), flush=True)\n",
                encoding="utf-8",
            )
            res = sektron_mcp.evaluate_server(
                {"name": "edges", "argv": [sys.executable, str(srv)], "probes": []},
                cleat=None,
                work_dir=Path(td),
            )
            self.assertEqual(res["server_version"], "?")
            self.assertEqual(res["tool_names"], ["ok_tool"])
            self.assertTrue(any("malformed tool entry" in e for e in res["errors"]))


if __name__ == "__main__":
    unittest.main()
