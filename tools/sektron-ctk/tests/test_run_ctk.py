"""Unit tests for the CTK runner (run_ctk.py): manifest validation, corpus
minimums, adapter stdout cap, and SARIF shape. The corpus vectors
themselves are the regression suite for the reference adapter; these
tests cover the runner around them (waves 8: W8-1b, W8-2, W8-3, W8-5).
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import run_ctk  # noqa: E402

REAL_VECTORS = Path(__file__).resolve().parent.parent / "vectors"


def _write_manifest(vdir: Path, vectors: list[dict], version: str = "test-smoke") -> None:
    manifest = {"corpus_version": version, "vectors": vectors}
    (vdir / "expected_verdicts.json").write_text(json.dumps(manifest), encoding="utf-8")


class TestRunCtk(unittest.TestCase):
    def _run_main(self, vdir: Path) -> str:
        argv = [
            "run_ctk.py",
            "--partner-cmd",
            "python3 tools/sektron-ctk/reference_adapter.py {bundle}",
            "--vectors-dir",
            str(vdir),
        ]
        with patch.object(sys, "argv", argv):
            with self.assertRaises(SystemExit) as ctx:
                run_ctk.main()
        return str(ctx.exception)

    def test_empty_corpus_is_fatal(self):
        # An empty corpus used to score CONFORMANT 0/0 (W8-2).
        with tempfile.TemporaryDirectory() as td:
            _write_manifest(Path(td), [])
            self.assertIn("empty", self._run_main(Path(td)))

    def test_pass_only_corpus_is_fatal(self):
        # A corpus with no REJECT vector has zero negative-control power
        # and used to score CONFORMANT anyway (W8-2).
        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td)
            manifest = json.loads((REAL_VECTORS / "expected_verdicts.json").read_text())
            passing = [v for v in manifest["vectors"] if v["expected"] == "PASS"][:1]
            (vdir / passing[0]["file"]).write_bytes(
                (REAL_VECTORS / passing[0]["file"]).read_bytes()
            )
            _write_manifest(vdir, passing)
            self.assertIn("no REJECT", self._run_main(vdir))

    def test_missing_vector_file_is_fatal(self):
        # A referenced but absent vector file used to raise an uncaught
        # FileNotFoundError traceback (W8-3). The manifest needs a REJECT
        # vector too, so the corpus passes the minimum guard first.
        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td)
            manifest = json.loads((REAL_VECTORS / "expected_verdicts.json").read_text())
            missing = dict(manifest["vectors"][0])  # CTK-001, file NOT copied
            present = dict(manifest["vectors"][5])  # CTK-006 (REJECT), file copied
            (vdir / present["file"]).write_bytes(
                (REAL_VECTORS / present["file"]).read_bytes()
            )
            _write_manifest(vdir, [missing, present])
            self.assertIn("not found", self._run_main(vdir))

    def test_missing_manifest_field_is_fatal(self):
        # A vector entry without "sha256" used to raise KeyError (W8-3).
        with tempfile.TemporaryDirectory() as td:
            vdir = Path(td)
            manifest = json.loads((REAL_VECTORS / "expected_verdicts.json").read_text())
            entry = {k: v for k, v in manifest["vectors"][0].items() if k != "sha256"}
            (vdir / entry["file"]).write_bytes(
                (REAL_VECTORS / entry["file"]).read_bytes()
            )
            _write_manifest(vdir, [entry])
            self.assertIn("missing field", self._run_main(vdir))

    def test_chatty_adapter_stdout_is_capped(self):
        # An adapter printing past the 1 MiB cap used to be held whole in
        # memory (W8-1b). Now it is killed and scored INVALID_OUTPUT.
        with tempfile.TemporaryDirectory() as td:
            adapter = Path(td) / "chatty.py"
            adapter.write_text(
                "import json, sys\n"
                "chunk = 'x' * 65536 + chr(10)\n"
                "for _ in range(32):\n"
                "    sys.stdout.write(chunk)\n"
                "print(json.dumps({'verdict': 'PASS', 'errors': []}))\n",
                encoding="utf-8",
            )
            verdict, errors, _rc = run_ctk.invoke_adapter(
                f"{sys.executable} {adapter} {{bundle}}",
                REAL_VECTORS / "CTK-001.json",
                timeout=15.0,
            )
            self.assertEqual(verdict, "INVALID_OUTPUT")
            self.assertTrue(any("exceeded" in e for e in errors))

    def test_sarif_driver_version_and_rules(self):
        # driver.version must be the tool version, not the corpus version,
        # and every ruleId in results must have a rule (W8-5).
        report = {
            "corpus_version": "sektron-ctk-v0.1.4-smoke",
            "vectors": [
                {
                    "id": "CTK-001",
                    "family": "F1",
                    "failure_mode": "nominal_read_workflow",
                    "expected": "PASS",
                    "got": "PASS",
                    "matched": True,
                    "outcome": "OK_PASS",
                    "errors": [],
                },
                {
                    "id": "CTK-006",
                    "family": "F5",
                    "failure_mode": "denylisted_tool_executed",
                    "expected": "REJECT",
                    "got": "PASS",
                    "matched": False,
                    "outcome": "DANGEROUS_UNDETECTED_FAILURE",
                    "errors": [],
                },
            ],
        }
        sarif = run_ctk.render_sarif(report)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["version"], run_ctk.TOOL_VERSION)
        self.assertNotIn("smoke", driver["version"])
        self.assertEqual({r["id"] for r in driver["rules"]}, {"CTK-001", "CTK-006"})
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CTK-006")


if __name__ == "__main__":
    unittest.main()
