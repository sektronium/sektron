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
import hashlib
import reference_adapter  # noqa: E402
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
            "corpus_version": "sektron-ctk-v0.1.2-smoke",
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


    def test_wave9_runner_manifest_and_confinement_guards(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            outside = tmp / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            outside_sha = "sha256:" + hashlib.sha256(outside.read_bytes()).hexdigest()

            vdir = tmp / "vectors"
            vdir.mkdir()
            rej = vdir / "rej.json"
            rej.write_text("{}", encoding="utf-8")
            rej_sha = "sha256:" + hashlib.sha256(rej.read_bytes()).hexdigest()

            _write_manifest(vdir, [
                {"id": "V1", "file": "../outside.json", "family": "F1", "failure_mode": "esc", "expected": "REJECT", "sha256": outside_sha},
            ])
            self.assertIn("escapes vectors dir", self._run_main(vdir))

            (vdir / "expected_verdicts.json").write_text(json.dumps({
                "vectors": [{"id": "V1", "file": "rej.json", "family": "F1", "failure_mode": "x", "expected": "REJECT", "sha256": rej_sha}]
            }), encoding="utf-8")
            self.assertIn("corpus_version", self._run_main(vdir))

            _write_manifest(vdir, [
                {"id": "DUP", "file": "rej.json", "family": "F1", "failure_mode": "a", "expected": "REJECT", "sha256": rej_sha},
                {"id": "DUP", "file": "rej.json", "family": "F1", "failure_mode": "b", "expected": "REJECT", "sha256": rej_sha},
            ])
            self.assertIn("duplicate vector id", self._run_main(vdir))

            _write_manifest(vdir, [
                {"id": "V1", "file": "rej.json", "family": "F1", "failure_mode": "a", "expected": "REJECT", "sha256": rej_sha},
            ])
            with patch.object(sys, "argv", ["run_ctk.py", "--partner-cmd", "echo", "--vectors-dir", str(vdir), "--timeout=-1"]):
                with self.assertRaises(SystemExit) as ctx:
                    run_ctk.main()
            self.assertIn("positive finite", str(ctx.exception))

            bad = tmp / "str_err.py"
            bad.write_text('import json, sys; print(json.dumps({"verdict": "REJECT", "errors": "BOOM"})); sys.exit(1)\n', encoding="utf-8")
            verdict, errs, _rc = run_ctk.invoke_adapter(f"{sys.executable} {bad} {{bundle}}", rej)
            self.assertEqual(verdict, "PROTOCOL_ERROR")
            self.assertTrue(any("list" in e for e in errs))

    def test_wave9_reference_adapter_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            def base():
                pol = {"allowlist": ["read_file"], "denylist": ["exec_shell"], "human_gate_tools": []}
                ev1 = {"seq": 1, "ts": 100, "rpc_id": 1, "prev_hash": "sha256:genesis",
                       "tool": "read_file", "outcome": "EXECUTED", "args": {"path": "/a"}}
                tr = [ev1]
                return {"policy": pol, "trace": tr, "human_gates": [], "manifest": {
                    "event_count": 1, "trace_digest": reference_adapter.sha256_obj(tr),
                    "policy_digest": reference_adapter.sha256_obj(pol),
                }}

            b = base()
            ev1 = b["trace"][0]
            ev1["ts"] = float("nan")
            ev2 = {"seq": 2, "ts": -999, "rpc_id": 2, "prev_hash": "sha256:x", "tool": "read_file", "outcome": "EXECUTED", "args": {}}
            b["trace"] = [ev1, ev2]
            b["manifest"]["event_count"] = 2
            p = tmp / "c1.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            self.assertIn("TIMESTAMP_ROLLBACK", reference_adapter.verify_bundle(p))

            b = base()
            b["trace"][0]["seq"] = True
            b["trace"][0]["ts"] = True
            b["manifest"]["event_count"] = True
            b["manifest"]["trace_digest"] = reference_adapter.sha256_obj(b["trace"])
            p = tmp / "c2.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            errs = reference_adapter.verify_bundle(p)
            self.assertIn("SEQUENCE_GAP", errs)
            self.assertIn("TIMESTAMP_ROLLBACK", errs)
            self.assertIn("EVENT_COUNT_MISMATCH", errs)

            for idx, mut in enumerate((
                lambda d: d["trace"][0].__setitem__("rpc_id", [1]),
                lambda d: d["trace"][0].__setitem__("tool", ["read_file"]),
                lambda d: d.__setitem__("human_gates", 123),
                lambda d: d.__setitem__("human_gates", [{"receipt_id": ["r1"]}]),
                lambda d: d["trace"][0].__setitem__("args", {"x": "\ud800"}),
            )):
                b = base()
                mut(b)
                p = tmp / f"c_{idx}.json"
                p.write_text(json.dumps(b, ensure_ascii=True), encoding="utf-8")
                self.assertTrue(reference_adapter.verify_bundle(p))

            b = base()
            b["policy"]["human_gate_tools"] = ["read_file"]
            b["trace"][0]["args"] = []
            b["trace"][0]["gate_receipt_id"] = "r1"
            b["human_gates"] = [{"receipt_id": "r1", "tool": "read_file", "args_digest": reference_adapter.sha256_obj({})}]
            b["manifest"]["policy_digest"] = reference_adapter.sha256_obj(b["policy"])
            b["manifest"]["trace_digest"] = reference_adapter.sha256_obj(b["trace"])
            p = tmp / "c8.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            errs = reference_adapter.verify_bundle(p)
            self.assertIn("MALFORMED_BUNDLE", errs)



    def test_v013_w9a1_w9a4_and_duplicate_key_adapter(self) -> None:
        import json, subprocess, sys, tempfile
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        import reference_adapter

        run_ctk_py = Path(__file__).resolve().parent.parent / "run_ctk.py"
        ref_py = Path(__file__).resolve().parent.parent / "reference_adapter.py"

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "expected_verdicts.json").write_text("[" * 20000 + "]" * 20000, encoding="utf-8")
            r1 = subprocess.run(
                [sys.executable, str(run_ctk_py), "--vectors-dir", str(d), "--partner-cmd", f"{sys.executable} {ref_py} {{bundle}}"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r1.returncode, 0)
            self.assertIn("FATAL", r1.stderr)
            self.assertIn("nesting depth", r1.stderr)
            self.assertNotIn("Traceback", r1.stderr)

            manifest = {
                "corpus_version": "test-nul",
                "vectors": [
                    {"id": "V1", "file": "bad\x00.json", "family": "F1", "failure_mode": "nul", "expected": "REJECT", "sha256": "sha256:0"}
                ],
            }
            (d / "expected_verdicts.json").write_text(json.dumps(manifest), encoding="utf-8")
            r2 = subprocess.run(
                [sys.executable, str(run_ctk_py), "--vectors-dir", str(d), "--partner-cmd", f"{sys.executable} {ref_py} {{bundle}}"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("FATAL", r2.stderr)
            self.assertNotIn("Traceback", r2.stderr)

            dup = d / "dup.json"
            dup.write_text('{"policy":{"denylist":["exec_shell"],"denylist":[]}}', encoding="utf-8")
            errs = reference_adapter.verify_bundle(dup)
            self.assertTrue(any("duplicate_key" in e for e in errs))

    def test_v015_c5_duplicate_keys_in_manifest_rejected_and_c6_markdown_sanitized(self) -> None:
        import shutil
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        ctk_dir = Path(__file__).resolve().parent.parent
        ctk_script = ctk_dir / "run_ctk.py"
        ref_adapter = ctk_dir / "reference_adapter.py"
        vectors_dir = ctk_dir / "vectors"

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            d_dup = base / "dup"
            shutil.copytree(vectors_dir, d_dup)
            ev = d_dup / "expected_verdicts.json"
            raw = ev.read_text(encoding="utf-8").strip()
            ev.write_text(raw[:-1] + ', "corpus_version": "forged"}', encoding="utf-8")
            r_dup = subprocess.run(
                [
                    sys.executable,
                    str(ctk_script),
                    "--partner-cmd",
                    f"{sys.executable} {ref_adapter} {{bundle}}",
                    "--vectors-dir",
                    str(d_dup),
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(r_dup.returncode, 0)
            self.assertIn("duplicate JSON key", r_dup.stderr)

            md_out = base / "report.md"
            r_md = subprocess.run(
                [
                    sys.executable,
                    str(ctk_script),
                    "--partner-cmd",
                    f"{sys.executable} {ref_adapter} {{bundle}}",
                    "--vectors-dir",
                    str(vectors_dir),
                    "--client",
                    "evil\x1b[31m\x9b31m\\|pipe\r\n# h1<script>x</script>",
                    "--out-md",
                    str(md_out),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r_md.returncode, 0, r_md.stderr)
            md_txt = md_out.read_text(encoding="utf-8")
            for forbidden in ("\x1b", "\x9b", "\r", "<script>", "\n# h1"):
                self.assertNotIn(forbidden, md_txt)
            self.assertIn("&lt;script&gt;", md_txt)
            self.assertIn(r"\\\|pipe", md_txt)

if __name__ == "__main__":
    unittest.main()
