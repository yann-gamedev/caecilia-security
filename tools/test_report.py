"""M6 dry-run: source is scanned as data, never compiled or executed."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import caecilia
from core.report import generate
from core.workflow import RunLedger, contained

ROOT = Path(__file__).resolve().parents[1]


class ReportTests(unittest.TestCase):
    def analyze(self, root):
        source = root / "target-01/input/vuln_app.c"
        source.parent.mkdir(parents=True)
        source.write_bytes((ROOT / "tools/fixtures/vuln_app.c").read_bytes())
        workspace = root / "workspace"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(caecilia.analyze(source, workspace=workspace,
                                             target_id="target-01", timeout=30), 0)
        ledger_path = workspace / "target-01/ledger.json"
        run = json.loads(ledger_path.read_text())["runs"][0]
        return workspace, ledger_path, run

    def test_analyze_improve_test_reports_preserve_history_and_claims(self):
        for mode in ("completed", "improve_complete", "test_complete"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as scratch:
                root = Path(scratch)
                workspace, ledger_path, run = self.analyze(root)
                run_id = run["run_id"]
                analysis = "# AI claim\n![remote](https://invalid.test/img)\n<script>bad</script>\n```\n"
                report = root / "analysis.md"
                report.write_text(analysis, encoding="utf-8")
                patch, poc = root / "patch.txt", root / "poc.py"
                patch.write_text("patch data only")
                poc.write_text("PoC data only; never execute")
                if mode != "completed":
                    with RunLedger(workspace, "target-01", run_id) as ledger:
                        ledger.submit("improve", {"report": report, "patch": patch})
                if mode == "test_complete":
                    with RunLedger(workspace, "target-01", run_id) as ledger:
                        ledger.submit("test", {"poc": poc}, "confirmed")
                before = ledger_path.read_bytes()
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(caecilia.main(["generate-report", "target-01", "--run", run_id,
                                                    "--workspace", str(workspace)]), 0)
                output = workspace / "target-01" / f"final_report_{run_id}.md"
                text = output.read_text(encoding="utf-8")
                for heading in ("## Executive Summary", "## 1. Target Identity",
                                "## 2. Security Posture Summary", "## 3. AI Findings & Analysis",
                                "## 4. PoC / Verification Status", "## 5. Provenance & Limitations"):
                    self.assertIn(heading, text)
                self.assertIn("vuln\\_app", text)
                self.assertIn("rules\\_total", text)
                self.assertIn("**needs_validation**", text)
                self.assertNotIn("PoC data only", text)
                self.assertEqual(ledger_path.read_bytes(), before)
                if mode != "completed":
                    self.assertIn("````markdown\n" + analysis, text)  # longer fence, no active AI links
                if mode == "test_complete":
                    self.assertIn("Submitted verdict: confirmed", text)
                    self.assertIn("submitter\\_assertion", text)
                    self.assertIn("not proof of execution", text)
                with self.assertRaises(FileExistsError):
                    generate(workspace, "target-01", run_id)
                self.assertEqual(ledger_path.read_bytes(), before)

    def test_runtime_verification_is_recomputed_from_paired_logs(self):
        import hashlib
        from core.runtime import submit, SCHEMA
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            workspace, ledger_path, run = self.analyze(root)
            report, patch, poc = root / "analysis.md", root / "patch.txt", root / "poc.py"
            report.write_text("claim")
            patch.write_bytes(b"patch")
            poc.write_bytes(b"poc")
            with RunLedger(workspace, "target-01", run["run_id"]) as ledger:
                ledger.submit("improve", {"report": report, "patch": patch})
            with RunLedger(workspace, "target-01", run["run_id"]) as ledger:
                ledger.submit("test", {"poc": poc}, "confirmed")
                tool = ledger.run["phases"][0]["tools"][0]
                original_hash = json.loads((ledger.workspace / tool["target_id"] / "reports/triage.json").read_text())["metrics"]["sha256"]
            common = {"schema": SCHEMA, "target_id": "target-01", "run_id": run["run_id"],
                      "poc_sha256": hashlib.sha256(b"poc").hexdigest(),
                      "patch_sha256": hashlib.sha256(b"patch").hexdigest(),
                      "test_case_id": "case-1", "expected": {"exploit_exit_code": 42}}
            original = {**common, "variant": "original", "target_sha256": original_hash,
                        "observation": {"outcome": "exit", "exit_code": 42, "signal": None, "completed": True}}
            patched = {**common, "variant": "patched", "target_sha256": "a" * 64,
                       "observation": {"outcome": "exit", "exit_code": 0, "signal": None, "completed": True}}
            before, after = root / "original.json", root / "patched.json"
            before.write_text(json.dumps(original))
            after.write_text(json.dumps(patched))
            submit(workspace, "target-01", run["run_id"], before, after)
            output = generate(workspace, "target-01", run["run_id"])
            self.assertIn("**verified**", output.read_text(encoding="utf-8"))
            output.unlink()
            patched["observation"]["exit_code"] = 42
            after.write_text(json.dumps(patched))
            submit(workspace, "target-01", run["run_id"], before, after)
            # Forging only cached status fields cannot override failed differential.
            data = json.loads(ledger_path.read_text())
            latest = data["runs"][0]["runtime_submissions"][-1]
            latest.update(verification_status="verified", differential_satisfied=True)
            ledger_path.write_text(json.dumps(data))
            output = generate(workspace, "target-01", run["run_id"])
            self.assertIn("**needs_validation**", output.read_text(encoding="utf-8"))

    def test_rejects_unknown_run_incomplete_and_tampered_artifacts(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            workspace, path, run = self.analyze(root)
            args = ["generate-report", "target-01", "--run", "unknown", "--workspace", str(workspace)]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(caecilia.main(args), 2)
            data = json.loads(path.read_text())
            data["runs"][0]["state"] = "pending"
            path.write_text(json.dumps(data))
            args[3] = run["run_id"]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(caecilia.main(args), 2)
            data["runs"][0]["state"] = "completed"
            data["runs"][0]["phases"][1]["status"] = "partial"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "completed Dissect and Analyze"):
                generate(workspace, "target-01", run["run_id"])
            data["runs"][0]["phases"][1]["status"] = "ok"
            path.write_text(json.dumps(data))
            report, patch = root / "analysis.md", root / "patch.txt"
            report.write_text("original")
            patch.write_text("patch")
            with RunLedger(workspace, "target-01", run["run_id"]) as ledger:
                entry = ledger.submit("improve", {"report": report, "patch": patch})
                artifact = contained(contained(ledger.workspace, "target-01"), entry["artifacts"]["report"]["ref"])
            artifact.write_text("tampered")
            with self.assertRaisesRegex(ValueError, "size/hash mismatch"):
                generate(workspace, "target-01", run["run_id"])
            self.assertFalse(list((workspace / "target-01").glob("final_report*")))
            current = json.loads(path.read_text())
            del current["runs"][0]["phases"][2]["artifacts"]["patch"]
            path.write_text(json.dumps(current))
            with self.assertRaisesRegex(ValueError, "submission artifacts"):
                generate(workspace, "target-01", run["run_id"])
            with self.assertRaises(ValueError):
                generate(workspace, "../escape", run["run_id"])
            with self.assertRaises(ValueError):
                generate(workspace, "target-01", "../escape")

    def test_legacy_identity_envelope_validation_and_bounds(self):
        with tempfile.TemporaryDirectory() as scratch:
            workspace, path, run = self.analyze(Path(scratch))
            data = json.loads(path.read_text())
            tool = data["runs"][0]["phases"][0]["tools"][0]
            del tool["artifact_name"]
            path.write_text(json.dumps(data))
            envelope_path = workspace / "target-01" / run["workspace"] / "target-01/reports/triage.json"
            envelope = json.loads(envelope_path.read_text())
            envelope["summary"] = "hostile | row <img src=x> [click](https://invalid.test)"
            envelope_path.write_text(json.dumps(envelope))
            output = generate(workspace, "target-01", run["run_id"])
            text = output.read_text(encoding="utf-8")
            self.assertIn("Not recorded", text)
            self.assertIn("&lt;img", text)
            self.assertIn(r"\[click\]", text)
            output.unlink()
            envelope["target_id"] = "wrong"
            envelope_path.write_text(json.dumps(envelope))
            with self.assertRaisesRegex(ValueError, "identity/phase/status"):
                generate(workspace, "target-01", run["run_id"])
            envelope_path.write_bytes(b" " * (1024 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "budget"):
                generate(workspace, "target-01", run["run_id"])


if __name__ == "__main__":
    unittest.main()
