"""Orchestrator CLI checks: both phases run, envelopes merge, exit codes hold.

The orchestrator only shells out to the wrappers, so these tests assert the
snapshot contract, not analysis quality. Nothing is compiled or executed.

Run: python -B -m unittest tools.test_orchestrator -v
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "caecilia.py"


def run_cli(*args, timeout=120):
    return subprocess.run([sys.executable, "-B", str(CLI), *args],
                          capture_output=True, text=True, timeout=timeout,
                          check=False)


class OrchestratorTests(unittest.TestCase):
    def _workspace_with(self, scratch, target_id, fixture):
        workspace = Path(scratch) / "workspace"
        input_dir = workspace / target_id / "input"
        input_dir.mkdir(parents=True)
        (input_dir / fixture.name).write_bytes(fixture.read_bytes())
        return workspace, input_dir

    def test_analyze_directory_merges_both_envelopes(self):
        with tempfile.TemporaryDirectory(prefix="caecilia-cli-") as scratch:
            workspace, input_dir = self._workspace_with(
                scratch, "target-02-web-idor", ROOT / "tools" / "fixtures" / "server.js")
            result = run_cli("analyze", str(input_dir), "--workspace", str(workspace))
            self.assertEqual(result.returncode, 0, result.stderr)
            out = result.stdout
            self.assertIn("Security Posture Snapshot - target-02-web-idor", out)
            self.assertIn("triage       ok", out)
            self.assertIn("static_audit ok", out)
            self.assertIn("Findings (1)", out)
            self.assertIn("rule=generic-api-key", out)
            self.assertIn("Snapshot: ok - 2 tool run(s)", out)
            key = (ROOT / "tools" / "fixtures" / "server.js").read_text(
                encoding="utf-8").split('API_KEY = "', 1)[1].split('"', 1)[0]
            self.assertNotIn(key, out)
            ledger = json.loads((workspace / "target-02-web-idor" / "ledger.json").read_text())
            run = ledger["runs"][-1]
            self.assertEqual(run["state"], "completed")
            self.assertEqual([p["status"] for p in run["phases"]], ["ok", "ok"])
            reports = workspace / "target-02-web-idor" / run["workspace"] / "target-02-web-idor" / "reports"
            for name in ("triage.json", "static_audit.json", "security_graph.json"):
                self.assertTrue((reports / name).is_file(), name)
            for name in ("triage.json", "static_audit.json"):
                envelope = json.loads((reports / name).read_text(encoding="utf-8"))
                self.assertEqual(len(envelope), 10)

    def test_multiple_artifacts_get_distinct_report_ids(self):
        with tempfile.TemporaryDirectory(prefix="caecilia-cli-") as scratch:
            workspace = Path(scratch) / "workspace"
            input_dir = workspace / "target-multi" / "input"
            input_dir.mkdir(parents=True)
            # Same stem, different extension: a stem-only id would collide and
            # the second envelope would overwrite the first.
            source = (ROOT / "tools" / "fixtures" / "vuln_app.c").read_bytes()
            for name in ("app.c", "app.txt"):
                (input_dir / name).write_bytes(source)
            result = run_cli("analyze", str(input_dir), "--workspace", str(workspace))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("triage of   2 file(s)", result.stdout)
            # Two triage runs plus one audit run.
            self.assertEqual(result.stdout.count("triage       ok"), 2)
            ledger = json.loads((workspace / "target-multi" / "ledger.json").read_text())
            run_workspace = workspace / "target-multi" / ledger["runs"][-1]["workspace"]
            for artifact_id in ("a1-target-multi-app.c", "a2-target-multi-app.txt"):
                self.assertTrue(
                    (run_workspace / artifact_id / "reports" / "triage.json").is_file(), artifact_id)
            self.assertTrue(
                (run_workspace / "target-multi" / "reports" / "static_audit.json").is_file())
            result = run_cli("get-evidence", "target-multi", "reports/triage.json#metrics.size_bytes",
                             "--workspace", str(workspace), "--run", ledger["runs"][-1]["run_id"],
                             "--artifact", "a1-target-multi-app.c")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), len(source))

    def test_missing_target_and_empty_directory_are_invocation_errors(self):
        with tempfile.TemporaryDirectory(prefix="caecilia-cli-") as scratch:
            missing = run_cli("analyze", str(Path(scratch) / "nope"))
            self.assertEqual(missing.returncode, 2)
            self.assertIn("not found", missing.stderr)
            self.assertEqual(missing.stdout, "")

            empty = Path(scratch) / "empty"
            empty.mkdir()
            result = run_cli("analyze", str(empty), "--workspace", str(scratch))
            self.assertEqual(result.returncode, 2)
            self.assertIn("no regular files", result.stderr)

    def test_history_preserved_and_drilldown(self):
        with tempfile.TemporaryDirectory() as scratch:
            workspace, source = self._workspace_with(
                scratch, "web", ROOT / "tools/fixtures/server.js")
            legacy = workspace / "web/reports"
            legacy.mkdir()
            (legacy / "keep.txt").write_text("old evidence")
            def analyze():
                result = run_cli("analyze", str(source), "--workspace", str(workspace))
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads((workspace / "web/ledger.json").read_text())["runs"]
            first = analyze()[0]
            report = workspace / "web" / first["workspace"] / "web/reports/static_audit.raw"
            original = report.read_bytes()
            runs = analyze()
            self.assertEqual(len(runs), 2)
            self.assertNotEqual(runs[0]["run_id"], runs[1]["run_id"])
            self.assertEqual(original, report.read_bytes())
            self.assertEqual((legacy / "keep.txt").read_text(), "old evidence")
            result = run_cli("get-evidence", "web", "reports/static_audit.raw#server.js:6",
                             "--run", first["run_id"], "--workspace", str(workspace))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('const API_KEY = "<redacted>";', result.stdout)
            self.assertLess(len(result.stdout), 16384)

    def test_phase_gate_failure_and_lock(self):
        from core.workflow import RunLedger
        with tempfile.TemporaryDirectory() as scratch:
            with RunLedger(Path(scratch), "gate") as ledger:
                with self.assertRaises(ValueError):
                    ledger.start("analyze")
                with self.assertRaises(FileExistsError):
                    with RunLedger(Path(scratch), "gate"):
                        pass
                ledger.start("dissect")
                self.assertFalse(ledger.finish("dissect", [{"tool": "triage", "exit_code": 1,
                    "envelope": None, "error": "timeout"}]))
                with self.assertRaises(ValueError):
                    ledger.start("analyze")
            self.assertFalse((Path(scratch) / "gate/.analyze.lock").exists())
            (Path(scratch) / "gate/ledger.json").write_text("broken")
            with self.assertRaises(ValueError):
                with RunLedger(Path(scratch), "gate"):
                    pass
            self.assertEqual((Path(scratch) / "gate/ledger.json").read_text(), "broken")

    def test_prefix_scan_blocks_next_phase(self):
        from core.workflow import RunLedger
        with tempfile.TemporaryDirectory() as scratch:
            with RunLedger(Path(scratch), "prefix") as ledger:
                ledger.start("dissect")
                self.assertFalse(ledger.finish("dissect", [{"tool": "triage", "exit_code": 0,
                    "error": None, "envelope": {"status": "ok", "target_id": "prefix",
                    "metrics": {"size_bytes": 9000000, "bytes_scanned": 8388608}}}]))
                self.assertEqual(ledger.run["state"], "blocked")
                self.assertTrue(ledger.run["phases"][-1]["incomplete_scan"])

    def test_large_ledger_and_capacity_preserve_history(self):
        from core.workflow import RunLedger, atomic_json, MAX_LEDGER_BYTES, LEDGER_RUN_RESERVE
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            target = root / "history"
            target.mkdir()
            ledger = target / "ledger.json"
            atomic_json(ledger, {"schema": "caecilia.ledger/1", "target_id": "history",
                                "runs": [], "padding": "x" * (1024 * 1024 + 1)})
            with RunLedger(root, "history") as current:
                self.assertEqual(len(current.data["runs"]), 1)
            data = json.loads(ledger.read_text())
            data["padding"] = "x" * (MAX_LEDGER_BYTES - LEDGER_RUN_RESERVE)
            atomic_json(ledger, data)
            original = ledger.read_bytes()
            with self.assertRaisesRegex(ValueError, "capacity"):
                with RunLedger(root, "history"):
                    pass
            self.assertEqual(ledger.read_bytes(), original)

    def test_evidence_selectors_and_containment(self):
        from core.workflow import evidence
        with tempfile.TemporaryDirectory() as scratch:
            workspace = Path(scratch)
            reports = workspace / "sample/reports"
            reports.mkdir(parents=True)
            (reports / "rows.json").write_text('[{"id": 1}, {"id": 2}]')
            self.assertEqual(json.loads(evidence(workspace, "sample", "reports/rows.json#1")), {"id": 2})
            self.assertEqual(evidence(workspace, "sample", "reports/rows.json#/0/id"), "1")
            (reports / "text.raw").write_text("\n".join(str(i) for i in range(1, 31)))
            text = evidence(workspace, "sample", "reports/text.raw#L10")
            self.assertEqual(len(text.splitlines()), 11)
            self.assertTrue(text.startswith("5: 5"))
            for ref in ("reports/../../outside#L1", "../outside#L1", "reports/text.raw",
                        "reports/text.raw#missing.js:6", "reports/text.raw#L999"):
                with self.assertRaises(ValueError):
                    evidence(workspace, "sample", ref)
            (reports / "huge.raw").write_text("X" * 20000)
            with self.assertRaises(ValueError):
                evidence(workspace, "sample", "reports/huge.raw#L1")
            try:
                (reports / "link.raw").symlink_to(reports / "text.raw")
            except OSError:
                pass
            else:
                with self.assertRaises(ValueError):
                    evidence(workspace, "sample", "reports/link.raw#L1")

    def test_file_input_audits_only_requested_file(self):
        with tempfile.TemporaryDirectory() as scratch:
            workspace, source = self._workspace_with(
                scratch, "file", ROOT / "tools/fixtures/server.js")
            (source / "sibling.js").write_text('const password = "unrelated";')
            result = run_cli("analyze", str(source / "server.js"), "--workspace", str(workspace))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("files_scanned=1", result.stdout)

    def test_submissions_complete_four_phase_cycle_without_execution(self):
        import hashlib
        with tempfile.TemporaryDirectory() as scratch:
            workspace, source = self._workspace_with(
                scratch, "submit", ROOT / "tools/fixtures/server.js")
            result = run_cli("analyze", str(source), "--workspace", str(workspace))
            self.assertEqual(result.returncode, 0, result.stderr)
            ledger_path = workspace / "submit/ledger.json"
            read = lambda: json.loads(ledger_path.read_text())
            run_id = read()["runs"][0]["run_id"]
            report, patch, poc = [Path(scratch) / name for name in ("analysis.md", "fixed.js", "poc.py")]
            report.write_text("Source-reviewed dummy analysis")
            patch.write_text("// dummy patch\n")
            poc.write_text("raise RuntimeError('must never execute')\n")
            common = ("submit", "--workspace", str(workspace), "--run", run_id)
            original = ledger_path.read_bytes()
            early = run_cli("submit-test", *common, "--poc", str(poc), "--verdict", "confirmed")
            self.assertEqual(early.returncode, 2)
            self.assertEqual(ledger_path.read_bytes(), original)
            missing = run_cli("submit-improve", *common, "--report", str(report), "--patch", str(patch)+"missing")
            self.assertEqual(missing.returncode, 2)
            self.assertEqual(ledger_path.read_bytes(), original)
            improve = run_cli("submit-improve", *common, "--report", str(report), "--patch", str(patch))
            self.assertEqual(improve.returncode, 0, improve.stderr)
            self.assertEqual(read()["runs"][0]["state"], "improve_complete")
            after_improve = ledger_path.read_bytes()
            duplicate = run_cli("submit-improve", *common, "--report", str(report), "--patch", str(patch))
            self.assertEqual(duplicate.returncode, 2)
            self.assertEqual(ledger_path.read_bytes(), after_improve)
            tested = run_cli("submit-test", *common, "--poc", str(poc), "--verdict", "confirmed")
            self.assertEqual(tested.returncode, 0, tested.stderr)
            run = read()["runs"][0]
            self.assertEqual(len(read()["runs"]), 1)
            self.assertEqual(run["state"], "test_complete")
            self.assertEqual([p["phase"] for p in run["phases"]], ["dissect", "analyze", "improve", "test"])
            self.assertEqual(run["phases"][-1]["verdict"], "confirmed")
            for phase in run["phases"][2:]:
                self.assertFalse(phase["executed_by_cli"])
                for role, item in phase["artifacts"].items():
                    data = {"report": report, "patch": patch, "poc": poc}[role].read_bytes()
                    archived = workspace / "submit" / run["workspace"] / "submit" / item["ref"]
                    self.assertEqual(archived.read_bytes(), data)
                    self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
            latest = ledger_path.read_bytes()
            duplicate = run_cli("submit-test", *common, "--poc", str(poc), "--verdict", "disproved")
            self.assertEqual(duplicate.returncode, 2)
            self.assertEqual(ledger_path.read_bytes(), latest)
            unknown = run_cli("submit-test", "submit", "--workspace", str(workspace), "--run", "unknown",
                              "--poc", str(poc), "--verdict", "disproved")
            self.assertEqual(unknown.returncode, 2)
            self.assertEqual(ledger_path.read_bytes(), latest)

    def test_submission_artifact_limits_and_disproved_verdict(self):
        from core.workflow import RunLedger
        with tempfile.TemporaryDirectory() as scratch:
            workspace = Path(scratch)
            with RunLedger(workspace, "negative") as ledger:
                for phase in ("dissect", "analyze"):
                    ledger.start(phase)
                    ledger.finish(phase, [{"tool": "triage", "error": None, "exit_code": 0,
                        "envelope": {"status": "ok", "target_id": "negative", "metrics": {}}}])
                run_id = ledger.run["run_id"]
            report = workspace / "report.md"
            patch = workspace / "fixed.c"
            report.write_text("ok")
            patch.write_bytes(b"")
            path = workspace / "negative/ledger.json"
            original = path.read_bytes()
            with self.assertRaises(ValueError):
                with RunLedger(workspace, "negative", run_id) as ledger:
                    ledger.submit("improve", {"report": report, "patch": patch})
            self.assertEqual(path.read_bytes(), original)
            patch.write_bytes(b"X" * (4 * 1024 * 1024 + 1))
            with self.assertRaises(ValueError):
                with RunLedger(workspace, "negative", run_id) as ledger:
                    ledger.submit("improve", {"report": report, "patch": patch})
            self.assertEqual(path.read_bytes(), original)
            patch.write_text("fixed")
            with RunLedger(workspace, "negative", run_id) as ledger:
                ledger.submit("improve", {"report": report, "patch": patch})
            with RunLedger(workspace, "negative", run_id) as ledger:
                ledger.submit("test", {"poc": patch}, "disproved")
            self.assertEqual(json.loads(path.read_text())["runs"][0]["phases"][-1]["verdict"], "disproved")

    def test_no_subcommand_exits_two(self):
        result = subprocess.run([sys.executable, "-B", str(CLI)],
                                capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage", result.stderr.lower())


if __name__ == "__main__":
    unittest.main()